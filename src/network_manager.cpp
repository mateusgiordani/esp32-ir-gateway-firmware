#include "network_manager.h"

#include <DNSServer.h>
#include <ESPAsyncWebServer.h>
#include <ESPmDNS.h>
#include <IRutils.h>
#include <WiFi.h>
#include <esp_netif.h>
#include <esp_system.h>
#include <esp_wifi.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <atomic>
#include <new>

#include "config.h"
#include "html_templates.h"
#include "ir_service.h"
#include "request_json.h"
#include "send_body.h"
#include "storage_handler.h"
#include "usb_commands.h"

namespace {
AsyncWebServer server(80);
DNSServer dns;
RTC_NOINIT_ATTR uint32_t rtcApRecoveryMagic;
constexpr uint32_t AP_RECOVERY_MAGIC = 0x41505245UL;

std::atomic<unsigned> lastWifiDisconnectReason{0};
std::atomic<bool> staAssociated{false};
std::atomic<unsigned> staAssociatedAt{0};
std::atomic<bool> staRetryPending{false};
std::atomic<bool> bootDiagActive{false};
std::atomic<unsigned> bootDiagStartedMs{0};
constexpr unsigned WIFI_BOOT_RETRY_INTERVAL_MS = 1000;
constexpr unsigned WIFI_DHCP_RETRY_MS = 6000;
constexpr unsigned WIFI_DHCP_GRACE_MS = 5000;
constexpr int8_t WIFI_STA_TX_POWER_QDBM = 44; // 11 dBm: clean OFDM EVM on USB 3.3V rail
constexpr char PANEL_CSP[] =
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

void addSecurityHeaders(AsyncWebServerResponse* response, int code, bool bearerAuth = false) {
  response->addHeader("Cache-Control", "no-store");
  response->addHeader("X-Content-Type-Options", "nosniff");
  response->addHeader("Referrer-Policy", "no-referrer");
  response->addHeader("Content-Security-Policy", PANEL_CSP);
  if (code == 401 && bearerAuth) response->addHeader("WWW-Authenticate", "Bearer");
}

void reply(AsyncWebServerRequest* request, int code, const char* type, const String& body,
           bool bearerAuth = false) {
  auto* response = request->beginResponse(code, type, body);
  addSecurityHeaders(response, code, bearerAuth);
  request->send(response);
}

void replyStatic(AsyncWebServerRequest* request, int code, const char* type, const char* body) {
  auto* response = request->beginResponse_P(
      code, type, reinterpret_cast<const uint8_t*>(body), strlen(body));
  addSecurityHeaders(response, code, false);
  request->send(response);
}

void error(AsyncWebServerRequest* request, int status, const char* reason,
           bool bearerAuth = false) {
  reply(request, status, "application/json", String("{\"error\":\"") + reason + "\"}", bearerAuth);
}

void sendJson(AsyncWebServerRequest* request, const JsonDocument& document, int code = 200) {
  String body;
  serializeJson(document, body);
  reply(request, code, "application/json", body);
}

void writeCapture(JsonObject object, const IRCaptured& capture) {
  char hexBuf[20];
  formatHexValue(capture.value, hexBuf, sizeof(hexBuf));
  object["protocol"] = capture.protocol->name;
  object["value"] = hexBuf;
  object["bits"] = capture.bits;
}

void fillRandomHex(char* out, size_t byteCount) {
  uint8_t bytes[32];
  esp_fill_random(bytes, byteCount);
  constexpr char digits[] = "0123456789abcdef";
  for (size_t index = 0; index < byteCount; ++index) {
    out[index * 2] = digits[bytes[index] >> 4];
    out[index * 2 + 1] = digits[bytes[index] & 0xf];
  }
  out[byteCount * 2] = '\0';
}

String randomHex(size_t count) {
  char hex[65];
  if (count > 32) count = 32;
  fillRandomHex(hex, count);
  return String(hex);
}

void generateSessionHex32(char* out32Hex, void*) {
  fillRandomHex(out32Hex, 16);
}

bool matchesHost(const String& received, const String& expected) {
  return hostMatchesExpected(received.c_str(), received.length(),
                             expected.c_str(), expected.length());
}

uint32_t ipv4Value(const IPAddress& address) {
  return ipv4(address[0], address[1], address[2], address[3]);
}

const char* captureStateName(CaptureState state) {
  switch (state) {
    case CaptureState::Waiting: return "waiting";
    case CaptureState::Captured: return "captured";
    case CaptureState::Timeout: return "timeout";
    case CaptureState::Error: return "error";
    default: return "idle";
  }
}

const char* captureDiagCodeName(CaptureDiagCode code) {
  switch (code) {
    case CaptureDiagCode::NoSignal: return "no_signal";
    case CaptureDiagCode::UnsupportedProtocol: return "unsupported_protocol";
    case CaptureDiagCode::Overflow: return "overflow";
    case CaptureDiagCode::StorageError: return "storage_error";
    default: return "";
  }
}

void writeCaptureStatus(JsonObject obj, const CaptureStatus& st) {
  obj["state"] = captureStateName(st.state);
  obj["remaining_ms"] = st.remainingMs;
  auto cap = obj["captured"].to<JsonObject>();
  cap["valid"] = st.last.valid();
  if (st.last.isDecoded()) {
    cap["kind"] = "decoded";
    writeCapture(cap, st.last);
  } else if (st.last.isRaw()) {
    cap["kind"] = "raw";
    cap["protocol"] = "RAW";
    cap["raw_pulses"] = st.last.rawLength;
    cap["freq_khz"] = st.last.rawFreqKhz;
    if (st.last.detectedProtocol[0] != '\0') {
      cap["detected_protocol"] = st.last.detectedProtocol;
    }
    cap["detected_bits"] = st.last.detectedBits;
  }
  auto diag = obj["diagnostic"].to<JsonObject>();
  diag["code"] = captureDiagCodeName(st.diagnostic.code);
  diag["protocol"] = st.diagnostic.detectedProtocol;
  diag["bits"] = st.diagnostic.detectedBits;
  diag["pulses"] = st.diagnostic.rawLength;
  diag["hw_overflow"] = st.diagnostic.hardwareOverflow;
  diag["rx_buffer"] = IR_RX_BUFFER;
  diag["raw_max_pulses"] = IR_RAW_MAX_LEN;
}

void printUsbCaptureStatus(const CaptureStatus& st) {
  if (st.last.isDecoded()) {
    char hexBuf[20];
    formatHexValue(st.last.value, hexBuf, sizeof(hexBuf));
    Serial.printf("IR captura [%s]: %s 0x%s %u bits\n",
                  captureStateName(st.state), st.last.protocol->name, hexBuf, st.last.bits);
    return;
  }
  if (st.last.isRaw()) {
    const char* det = st.last.detectedProtocol[0] ? st.last.detectedProtocol : "UNKNOWN";
    Serial.printf("IR captura [%s]: RAW (%u pulsos, %u kHz | detectado: %s %u bits)\n",
                  captureStateName(st.state),
                  static_cast<unsigned>(st.last.rawLength),
                  static_cast<unsigned>(st.last.rawFreqKhz),
                  det,
                  static_cast<unsigned>(st.last.detectedBits));
    return;
  }
  const char* det = st.diagnostic.detectedProtocol[0] ? st.diagnostic.detectedProtocol : "UNKNOWN";
  switch (st.diagnostic.code) {
    case CaptureDiagCode::NoSignal:
      Serial.printf("IR captura [%s]: ausencia de sinal (no_signal — nenhum pulso no receptor GPIO %u).\n",
                    captureStateName(st.state), IR_PIN_RECV);
      break;
    case CaptureDiagCode::Overflow:
      Serial.printf("IR captura [%s]: estouro de buffer (overflow — %u pulsos, limite RAW %u / buffer RX %u, hw_overflow=%u, detectado: %s %u bits).\n",
                    captureStateName(st.state),
                    static_cast<unsigned>(st.diagnostic.rawLength),
                    IR_RAW_MAX_LEN, IR_RX_BUFFER,
                    st.diagnostic.hardwareOverflow ? 1U : 0U,
                    det, static_cast<unsigned>(st.diagnostic.detectedBits));
      break;
    case CaptureDiagCode::UnsupportedProtocol:
      Serial.printf("IR captura [%s]: quadro nao suportado (unsupported_protocol — detectado: %s %u bits, %u pulsos).\n",
                    captureStateName(st.state), det,
                    static_cast<unsigned>(st.diagnostic.detectedBits),
                    static_cast<unsigned>(st.diagnostic.rawLength));
      break;
    case CaptureDiagCode::StorageError:
      Serial.printf("IR captura [%s]: falha de armazenamento na NVS (storage_error).\n",
                    captureStateName(st.state));
      break;
    default:
      Serial.printf("IR captura [%s]: nenhum sinal capturado.\n", captureStateName(st.state));
      break;
  }
}

const char* saveSignalError(SaveSignalResult result, int& httpCode) {
  switch (result) {
    case SaveSignalResult::InvalidName: httpCode = 400; return "invalid_name";
    case SaveSignalResult::InvalidSignal: httpCode = 400; return "invalid_command";
    case SaveSignalResult::NoCapture: httpCode = 400; return "no_capture";
    case SaveSignalResult::PayloadTooLarge: httpCode = 400; return "raw_too_large";
    case SaveSignalResult::DuplicateName: httpCode = 409; return "duplicate_name";
    case SaveSignalResult::Full: httpCode = 409; return "storage_full";
    case SaveSignalResult::Busy: httpCode = 503; return "transceiver_busy";
    case SaveSignalResult::StorageError: httpCode = 503; return "storage_error";
    default: httpCode = 200; return "";
  }
}

String friendlyDisconnectReason(unsigned status, unsigned reason) {
  if (reason == 15 || reason == 204) {
    return "Falha de autenticacao Wi-Fi (confira a senha)";
  }
  if (reason == 201) {
    return "Rede Wi-Fi configurada nao encontrada (2,4 GHz)";
  }
  if (status == WL_IDLE_STATUS) {
    return "Associou ao Wi-Fi, mas o DHCP nao respondeu a tempo";
  }
  return String("Nao conectou ao Wi-Fi anterior (status ") + status + ", motivo " + reason + ")";
}

// A trivial handler makes the pinned server skip form decoding for oversized bodies.
class BodyLimit : public AsyncWebHandler {
public:
  bool canHandle(AsyncWebServerRequest* request) override {
    const String url = request->url();
    size_t limit = CONFIG_FORM_MAX;
    if (url == "/send") limit = API_SEND_MAX;
    else if (url == "/login" || url == "/logout" || url.startsWith("/panel/")) limit = PANEL_BODY_MAX;
    return request->contentLength() > limit;
  }

  void handleRequest(AsyncWebServerRequest* request) override {
    error(request, 413, "body_too_large");
  }
};

void accumulatePanelBody(AsyncWebServerRequest* request, uint8_t* data, size_t length,
                         size_t index, size_t total) {
  if (total > PANEL_BODY_MAX || !total ||
      !request->contentType().startsWith("application/json")) return;
  if (index == 0 && !request->_tempObject) {
    void* memory = malloc(sizeof(PanelBody));
    if (memory) request->_tempObject = new (memory) PanelBody{};
  }
  auto* body = static_cast<PanelBody*>(request->_tempObject);
  if (!body) return;
  body->append(data, length, index, total);
}
}

bool NetworkManager::init(StorageHandler& storageHandler, IRService& irService) {
  storage = &storageHandler;
  ir = &irService;
  bootTime = millis();
  provisioning = xSemaphoreCreateMutex();
  panelMutex = xSemaphoreCreateMutex();
  if (!provisioning || !panelMutex) return false;

  char suffix[9];
  snprintf(suffix, sizeof(suffix), "%08lx",
           static_cast<unsigned long>(ESP.getEfuseMac() & 0xffffffffULL));
  hostName = String("esp32ir-") + suffix;
  if (hostName.length() != 16) return false;

  if (!storage->loadAdminAuth(adminAuth)) {
    adminAuth = {};
    adminAuthCorrupted = true;
    Serial.println("ERRO: configuracao de senha admin corrompida na NVS. Painel bloqueado (fail-closed); execute admin reset pela USB.");
  } else {
    adminAuthCorrupted = false;
  }
  storage->loadToken(apiToken);
  if (!storage->loadTrustedSubnets(trustedSubnets)) {
    Serial.println("Lista LAN indisponivel ou invalida; somente sub-rede local.");
  }

  WiFi.persistent(false);
  WiFi.onEvent([](WiFiEvent_t, WiFiEventInfo_t info) {
    staAssociatedAt.store(millis(), std::memory_order_relaxed);
    staAssociated.store(true, std::memory_order_relaxed);
    staRetryPending.store(false, std::memory_order_relaxed);
    if (bootDiagActive.load(std::memory_order_relaxed)) {
      const unsigned dt = millis() - bootDiagStartedMs.load(std::memory_order_relaxed);
      Serial.printf("Wi-Fi: associado (+%ums, ch=%u, auth=%u).\n", dt,
                    static_cast<unsigned>(info.wifi_sta_connected.channel),
                    static_cast<unsigned>(info.wifi_sta_connected.authmode));
    }
  }, ARDUINO_EVENT_WIFI_STA_CONNECTED);
  WiFi.onEvent([](WiFiEvent_t, WiFiEventInfo_t) {
    if (bootDiagActive.load(std::memory_order_relaxed)) {
      const unsigned dt = millis() - bootDiagStartedMs.load(std::memory_order_relaxed);
      Serial.printf("Wi-Fi: IP obtido (+%ums).\n", dt);
    }
  }, ARDUINO_EVENT_WIFI_STA_GOT_IP);
  WiFi.onEvent([](WiFiEvent_t, WiFiEventInfo_t info) {
    static bool firstDisconnect = true;
    const unsigned reason = info.wifi_sta_disconnected.reason;
    staAssociated.store(false, std::memory_order_relaxed);
    lastWifiDisconnectReason.store(reason, std::memory_order_relaxed);
    if (bootDiagActive.load(std::memory_order_relaxed)) {
      const unsigned dt = millis() - bootDiagStartedMs.load(std::memory_order_relaxed);
      Serial.printf("Wi-Fi: desconectado (+%ums, motivo %u).\n", dt, reason);
    }
    // The pinned Arduino core already retries once on the first non-voluntary disconnect.
    if (reason != WIFI_REASON_ASSOC_LEAVE) {
      if (!firstDisconnect) {
        staRetryPending.store(true, std::memory_order_relaxed);
      }
      firstDisconnect = false;
    }
  }, ARDUINO_EVENT_WIFI_STA_DISCONNECTED);
  server.addHandler(new BodyLimit);
  return true;
}

bool NetworkManager::tryConnectFromStorage() {
  if (esp_reset_reason() == ESP_RST_SW && rtcApRecoveryMagic == AP_RECOVERY_MAGIC) {
    rtcApRecoveryMagic = 0;
    apFallbackReason = "Modo AP de recuperacao solicitado";
    Serial.println("Wi-Fi: modo AP de recuperacao solicitado; abrindo portal local.");
    String dummyPass;
    storage->loadCredentials(currentSsid, dummyPass);
    return false;
  }
  rtcApRecoveryMagic = 0;

  String ssid, password;
  if (!storage->loadCredentials(ssid, password)) {
    apFallbackReason = "Sem credenciais Wi-Fi salvas";
    Serial.println("Wi-Fi: credenciais salvas indisponiveis ou invalidas.");
    return false;
  }
  currentSsid = ssid;
  WiFi.setHostname(hostName.c_str());
  WiFi.setSleep(false);
  WiFi.setAutoReconnect(false);
  if (!WiFi.mode(WIFI_STA)) {
    apFallbackReason = "Falha ao iniciar interface Wi-Fi STA";
    Serial.println("Wi-Fi: falha ao iniciar a interface STA.");
    return false;
  }
  esp_wifi_set_ps(WIFI_PS_NONE);
  esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G);
  esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT20);
  esp_wifi_set_max_tx_power(WIFI_STA_TX_POWER_QDBM);
  staAssociated.store(false, std::memory_order_relaxed);
  staRetryPending.store(false, std::memory_order_relaxed);
  const auto started = millis();
  bootDiagStartedMs.store(started, std::memory_order_relaxed);
  bootDiagActive.store(true, std::memory_order_relaxed);
  WiFi.begin(ssid.c_str(), password.c_str());
  auto lastRetry = started;
  unsigned long lastDhcpCheck = 0;
  while (WiFi.status() != WL_CONNECTED) {
    const auto now = millis();
    const unsigned elapsed = now - started;
    const bool associated = staAssociated.load(std::memory_order_relaxed);
    const unsigned deadline =
        associated ? WIFI_CONNECT_TIMEOUT_MS + WIFI_DHCP_GRACE_MS : WIFI_CONNECT_TIMEOUT_MS;
    if (elapsed >= deadline) break;
    if (associated) {
      const auto assocAt = staAssociatedAt.load(std::memory_order_relaxed);
      if (lastDhcpCheck < assocAt) lastDhcpCheck = assocAt;
      if (now - lastDhcpCheck >= WIFI_DHCP_RETRY_MS) {
        lastDhcpCheck = now;
        if (auto* netif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF")) {
          Serial.println("Wi-Fi: DHCP pendente apos associacao; renovando cliente DHCP.");
          esp_netif_dhcpc_stop(netif);
          esp_netif_dhcpc_start(netif);
        }
      }
    }
    if (!associated && now - lastRetry >= WIFI_BOOT_RETRY_INTERVAL_MS &&
        staRetryPending.exchange(false, std::memory_order_relaxed)) {
      lastRetry = now;
      Serial.println("Wi-Fi: nova tentativa de conexao STA.");
      esp_wifi_connect();
    }
    delay(250);
  }
  bootDiagActive.store(false, std::memory_order_relaxed);
  const auto status = WiFi.status();
  if (status != WL_CONNECTED) {
    const unsigned reason = lastWifiDisconnectReason.load(std::memory_order_relaxed);
    apFallbackReason = friendlyDisconnectReason(static_cast<unsigned>(status), reason);
    Serial.printf("Wi-Fi: conexao inicial falhou (status %u, motivo %u).\n",
                  static_cast<unsigned>(status), reason);
  }
  return status == WL_CONNECTED;
}

bool NetworkManager::loadOrEnsureToken() {
  if (apiToken.length() == 64) return true;
  if (storage->loadToken(apiToken) && apiToken.length() == 64) return true;
  const String token = randomHex(32);
  if (token.length() != 64 || !storage->saveToken(token)) return false;
  apiToken = token;
  return true;
}

bool NetworkManager::rotateTokenInMemoryAndNvs(String& outToken) {
  const String token = randomHex(32);
  if (token.length() != 64 || !storage->saveToken(token)) return false;
  apiToken = token;
  outToken = token;
  return true;
}

bool NetworkManager::deriveAdminHash(const char* password, size_t len, const uint8_t* salt,
                                     uint8_t* outHash) const {
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  bool ok = info != nullptr && mbedtls_md_setup(&ctx, info, 1) == 0 &&
            mbedtls_pkcs5_pbkdf2_hmac(&ctx,
                                      reinterpret_cast<const unsigned char*>(password), len,
                                      salt, ADMIN_SALT_LEN, ADMIN_PBKDF2_ITERS,
                                      ADMIN_HASH_LEN, outHash) == 0;
  mbedtls_md_free(&ctx);
  return ok;
}

bool NetworkManager::setAdminPassword(const char* password, size_t len) {
  if (!validAdminPassword(password, len)) return false;
  AdminAuthRecord next{};
  next.enabled = true;
  esp_fill_random(next.salt, ADMIN_SALT_LEN);
  if (!deriveAdminHash(password, len, next.salt, next.hash)) return false;
  if (!storage->saveAdminAuth(next)) return false;
  adminAuth = next;
  adminAuthCorrupted = false;
  loginLimiter.resetAll();
  return true;
}

bool NetworkManager::verifyAdminPassword(const char* password, size_t len) const {
  if (adminAuthCorrupted || !adminAuth.enabled || !password || len == 0 || len > ADMIN_PASSWORD_MAX) {
    return false;
  }
  uint8_t derived[ADMIN_HASH_LEN]{};
  if (!deriveAdminHash(password, len, adminAuth.salt, derived)) return false;
  return sameBytes(derived, adminAuth.hash, ADMIN_HASH_LEN);
}

bool NetworkManager::disableAdminPassword() {
  if (!storage->clearAdminAuth()) return false;
  adminAuth = {};
  adminAuthCorrupted = false;
  loginLimiter.resetAll();
  return true;
}

NetworkManager::SaveResult NetworkManager::saveWifi(const String& ssid, const String& password) {
  if (!validWifi(ssid.c_str(), ssid.length(), password.c_str(), password.length())) {
    return SaveResult::Invalid;
  }
  if (xSemaphoreTake(provisioning, 0) != pdTRUE) return SaveResult::Busy;
  SaveResult result = SaveResult::Busy;
  if (!restartPending) {
    result = SaveResult::StorageError;
    if (storage->saveCredentials(ssid, password)) {
      currentSsid = ssid;
      restartToAp = false;
      restartRequestedAt = millis();
      restartPending = true;
      result = SaveResult::Saved;
    }
  }
  xSemaphoreGive(provisioning);
  return result;
}

bool NetworkManager::scheduleRestart(bool apRecovery) {
  if (xSemaphoreTake(provisioning, 0) != pdTRUE) return false;
  bool scheduled = false;
  if (!restartPending) {
    restartToAp = apRecovery;
    restartRequestedAt = millis();
    restartPending = true;
    scheduled = true;
  }
  xSemaphoreGive(provisioning);
  return scheduled;
}

bool NetworkManager::isTrustedPeer(AsyncWebServerRequest* request) const {
  if (configMode) {
    return matchesHost(request->host(), AP_IP_ADDR);
  }
  if (WiFi.status() != WL_CONNECTED) return false;
  const IPAddress address = WiFi.localIP();
  return request->client()->localIP() == address &&
         trustedSubnets.allows(ipv4Value(request->client()->remoteIP()), ipv4Value(address),
                               ipv4Value(WiFi.subnetMask())) &&
         (matchesHost(request->host(), address.toString()) ||
          matchesHost(request->host(), hostName + ".local"));
}

bool NetworkManager::isValidPanelRequestOrigin(AsyncWebServerRequest* request) const {
  const String host = request->host();
  const auto* originHdr = request->getHeader("Origin");
  const auto* sfsHdr = request->getHeader("Sec-Fetch-Site");
  if (configMode) {
    return validPanelOriginAndFetch(
        host.c_str(), host.length(),
        AP_IP_ADDR, strlen(AP_IP_ADDR),
        "", 0,
        originHdr != nullptr, originHdr ? originHdr->value().c_str() : "",
        originHdr ? originHdr->value().length() : 0,
        sfsHdr != nullptr, sfsHdr ? sfsHdr->value().c_str() : "",
        sfsHdr ? sfsHdr->value().length() : 0);
  }
  const String ipStr = WiFi.localIP().toString();
  const String mdnsStr = hostName + ".local";
  return validPanelOriginAndFetch(
      host.c_str(), host.length(),
      ipStr.c_str(), ipStr.length(),
      mdnsStr.c_str(), mdnsStr.length(),
      originHdr != nullptr, originHdr ? originHdr->value().c_str() : "",
      originHdr ? originHdr->value().length() : 0,
      sfsHdr != nullptr, sfsHdr ? sfsHdr->value().c_str() : "",
      sfsHdr ? sfsHdr->value().length() : 0);
}

void NetworkManager::attachSessionCookie(AsyncWebServerResponse* response, const char* sid,
                                         bool clear) const {
  if (clear) {
    response->addHeader("Set-Cookie", "ir_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
  } else {
    response->addHeader("Set-Cookie",
                        String("ir_sid=") + sid +
                        "; HttpOnly; SameSite=Strict; Path=/; Max-Age=1800");
  }
}

void NetworkManager::sendPanelJson(AsyncWebServerRequest* request, const JsonDocument& doc,
                                   int code, const char* refreshSid) const {
  String body;
  serializeJson(doc, body);
  sendPanelReply(request, code, "application/json", body, refreshSid);
}

void NetworkManager::sendPanelReply(AsyncWebServerRequest* request, int code, const char* type,
                                    const String& body, const char* refreshSid) const {
  auto* response = request->beginResponse(code, type, body);
  addSecurityHeaders(response, code);
  if (refreshSid && refreshSid[0] != '\0') attachSessionCookie(response, refreshSid, false);
  request->send(response);
}

bool NetworkManager::checkPanelAccess(AsyncWebServerRequest* request, bool mutating,
                                      bool requiresAuth, char* outRefreshSid,
                                      size_t outRefreshSidCap, bool respond) {
  if (outRefreshSid && outRefreshSidCap > 0) outRefreshSid[0] = '\0';
  const bool trusted = isTrustedPeer(request);
  const bool originOk = trusted && isValidPanelRequestOrigin(request);
  const bool hasAuth = request->hasHeader("Authorization");

  char sidBuf[40]{};
  const auto* cookieHdr = request->getHeader("Cookie");
  const bool hasCookie = cookieHdr &&
      extractCookieValue(cookieHdr->value().c_str(), cookieHdr->value().length(),
                         "ir_sid", sidBuf, sizeof(sidBuf));

  const auto* csrfHdr = request->getHeader("X-CSRF-Token");
  const char* csrfPtr = csrfHdr ? csrfHdr->value().c_str() : "";
  const size_t csrfLen = csrfHdr ? csrfHdr->value().length() : 0;

  xSemaphoreTake(panelMutex, portMAX_DELAY);
  PanelSession* session = hasCookie ? sessions.find(sidBuf, strlen(sidBuf), millis()) : nullptr;
  const int status = panelAccessStatus(trusted, originOk, hasAuth, mutating,
                                       adminAuth.enabled, requiresAuth,
                                       session, csrfPtr, csrfLen, adminAuthCorrupted);
  if (status == 200 && session && session->authenticated &&
      outRefreshSid && outRefreshSidCap > PanelSession::tokenLen) {
    memcpy(outRefreshSid, session->sid, PanelSession::tokenLen + 1);
  }
  xSemaphoreGive(panelMutex);

  if (status == 200) return true;
  if (respond) {
    if (status == 503) {
      reply(request, 503, "application/json",
            "{\"error\":\"auth_corrupted\","
            "\"message\":\"Configuracao de senha admin corrompida na NVS. Execute admin reset pela USB.\"}");
    } else if (hasAuth && trusted && originOk) {
      reply(request, 403, "application/json",
            "{\"error\":\"use_app_or_panel_login\","
            "\"message\":\"Use o app na API ou entre no painel pela sessao web.\"}");
    } else if (status == 401) {
      error(request, 401, "login_required");
    } else {
      error(request, 403, "forbidden");
    }
  }
  return false;
}

bool NetworkManager::authorize(AsyncWebServerRequest* request, bool respond) const {
  if (configMode) {
    if (respond) error(request, 404, "not_found");
    return false;
  }
  const auto* header = request->getHeader("Authorization");
  xSemaphoreTake(panelMutex, portMAX_DELAY);
  const String tokenCopy = apiToken;
  xSemaphoreGive(panelMutex);

  const int status = apiAccessStatus(isTrustedPeer(request), request->hasHeader("Origin"),
                                     header ? header->value().c_str() : "",
                                     header ? header->value().length() : 0,
                                     tokenCopy.c_str(), tokenCopy.length());
  if (status == 200) return true;
  if (respond) error(request, status, status == 403 ? "forbidden" : "unauthorized", status == 401);
  return false;
}

void NetworkManager::setupPanelRoutes() {
  server.on("/", HTTP_GET, [this](AsyncWebServerRequest* request) {
    if (configMode && !matchesHost(request->host(), AP_IP_ADDR)) {
      request->redirect(String("http://") + AP_IP_ADDR + "/");
      return;
    }
    if (!isTrustedPeer(request)) {
      error(request, 403, "forbidden");
      return;
    }
    if (request->hasHeader("Authorization")) {
      reply(request, 403, "text/plain; charset=utf-8",
            "Use o app na API ou entre no painel pela sessao web.");
      return;
    }
    char sidBuf[40]{};
    const auto* cookieHdr = request->getHeader("Cookie");
    const bool hasCookie = cookieHdr &&
        extractCookieValue(cookieHdr->value().c_str(), cookieHdr->value().length(),
                           "ir_sid", sidBuf, sizeof(sidBuf));
    bool created = false;
    bool emitCookie = false;
    char newSid[33]{};
    xSemaphoreTake(panelMutex, portMAX_DELAY);
    if (!adminAuthCorrupted) {
      PanelSession* sess = sessions.ensure(hasCookie ? sidBuf : "", hasCookie ? strlen(sidBuf) : 0,
                                           millis(), generateSessionHex32, nullptr, created);
      if (sess && (created || sess->authenticated)) {
        memcpy(newSid, sess->sid, sizeof(newSid));
        emitCookie = true;
      }
    }
    xSemaphoreGive(panelMutex);

    auto* response = request->beginResponse_P(
        200, "text/html; charset=utf-8",
        reinterpret_cast<const uint8_t*>(HTML_PANEL), strlen(HTML_PANEL));
    addSecurityHeaders(response, 200);
    if (emitCookie) attachSessionCookie(response, newSid, false);
    request->send(response);
  });

  server.on("/app.css", HTTP_GET, [this](AsyncWebServerRequest* request) {
    if (!isTrustedPeer(request)) {
      error(request, 403, "forbidden");
      return;
    }
    replyStatic(request, 200, "text/css; charset=utf-8", PANEL_CSS);
  });

  server.on("/app.js", HTTP_GET, [this](AsyncWebServerRequest* request) {
    if (!isTrustedPeer(request)) {
      error(request, 403, "forbidden");
      return;
    }
    replyStatic(request, 200, "application/javascript; charset=utf-8", PANEL_JS);
  });

  server.on("/panel/state", HTTP_GET, [this](AsyncWebServerRequest* request) {
    char unusedSid[33]{};
    if (!checkPanelAccess(request, false, false, unusedSid, sizeof(unusedSid))) return;

    char sidBuf[40]{};
    const auto* cookieHdr = request->getHeader("Cookie");
    const bool hasCookie = cookieHdr &&
        extractCookieValue(cookieHdr->value().c_str(), cookieHdr->value().length(),
                           "ir_sid", sidBuf, sizeof(sidBuf));
    const uint32_t peerIp = ipv4Value(request->client()->remoteIP());
    bool created = false;
    bool emitCookie = false;
    char sidCopy[33]{};
    char csrfCopy[33]{};
    bool authEnabled = false;
    bool authCorrupted = false;
    bool authenticated = false;
    bool hasToken = false;
    unsigned retryAfter = 0;

    xSemaphoreTake(panelMutex, portMAX_DELAY);
    authCorrupted = adminAuthCorrupted;
    authEnabled = adminAuth.enabled;
    hasToken = apiToken.length() == 64;
    retryAfter = loginLimiter.retryAfterSeconds(peerIp, millis());
    if (!authCorrupted) {
      PanelSession* sess = sessions.ensure(hasCookie ? sidBuf : "", hasCookie ? strlen(sidBuf) : 0,
                                           millis(), generateSessionHex32, nullptr, created);
      if (sess) {
        memcpy(sidCopy, sess->sid, sizeof(sidCopy));
        memcpy(csrfCopy, sess->csrf, sizeof(csrfCopy));
        authenticated = sess->authenticated;
        emitCookie = created || sess->authenticated;
      }
    }
    xSemaphoreGive(panelMutex);

    JsonDocument doc;
    doc["mode"] = configMode ? "ap" : "sta";
    doc["host_name"] = hostName;
    doc["ip"] = configMode ? String(AP_IP_ADDR) : WiFi.localIP().toString();
    doc["ap_ssid"] = hostName;
    doc["ap_ip"] = AP_IP_ADDR;
    doc["auth_corrupted"] = authCorrupted;
    doc["auth_enabled"] = authCorrupted ? true : authEnabled;
    doc["authenticated"] = authCorrupted ? false : (authEnabled ? authenticated : true);
    if (!authCorrupted) doc["csrf_token"] = csrfCopy;
    doc["retry_after"] = retryAfter;
    auto limits = doc["limits"].to<JsonObject>();
    limits["max_signals"] = IR_SAVED_MAX;
    limits["max_name"] = IR_NAME_MAX;
    limits["rx_buffer"] = IR_RX_BUFFER;
    limits["rx_timeout_ms"] = IR_RX_TIMEOUT_MS;
    limits["raw_max_pulses"] = IR_RAW_MAX_LEN;
    limits["raw_freq_khz"] = IR_RAW_CARRIER_KHZ;
    if (configMode && apFallbackReason.length()) {
      doc["last_disconnect_reason"] = apFallbackReason;
    }

    if (!authCorrupted && (!authEnabled || authenticated)) {
      doc["wifi_connected"] = !configMode && WiFi.status() == WL_CONNECTED;
      doc["wifi_ssid"] = currentSsid;
      if (!configMode) {
        doc["rssi"] = WiFi.RSSI();
        doc["uptime"] = (millis() - bootTime) / 1000;
      }
      doc["has_token"] = hasToken;
      doc["trusted_lan_count"] = trustedSubnets.count;

      auto protos = doc["protocols"].to<JsonArray>();
      for (const auto& p : PROTOCOLS) protos.add(p.name);

      writeCaptureStatus(doc["capture"].to<JsonObject>(), ir->captureStatus(millis()));

      SavedIRSignal list[IR_SAVED_MAX];
      const size_t count = ir->listSignals(list, IR_SAVED_MAX);
      auto arr = doc["signals"].to<JsonArray>();
      for (size_t i = 0; i < count; ++i) {
        auto item = arr.add<JsonObject>();
        item["name"] = list[i].name;
        if (list[i].isRaw()) {
          item["kind"] = "raw";
          item["protocol"] = "RAW";
          item["raw_pulses"] = list[i].rawLength;
          item["freq_khz"] = list[i].rawFreqKhz;
        } else {
          char hexBuf[20];
          formatHexValue(list[i].value, hexBuf, sizeof(hexBuf));
          item["kind"] = "decoded";
          item["protocol"] = list[i].protocol->name;
          item["value"] = hexBuf;
          item["bits"] = list[i].bits;
        }
      }
    }

    sendPanelJson(request, doc, 200, emitCookie ? sidCopy : "");
  });

  server.on("/login", HTTP_POST, [this](AsyncWebServerRequest* request) {
    char unusedSid[33]{};
    if (!checkPanelAccess(request, true, false, unusedSid, sizeof(unusedSid))) return;
    if (!request->contentType().startsWith("application/json")) {
      error(request, 415, "json_required");
      return;
    }
    const auto* body = static_cast<PanelBody*>(request->_tempObject);
    if (!body || !body->complete(request->contentLength())) {
      error(request, 400, "incomplete_body");
      return;
    }
    JsonDocument doc;
    JsonString pwd;
    if (!readPasswordObject(body->data, body->received, doc, pwd)) {
      error(request, 400, "invalid_password");
      return;
    }

    char sidBuf[40]{};
    const auto* cookieHdr = request->getHeader("Cookie");
    const bool hasCookie = cookieHdr &&
        extractCookieValue(cookieHdr->value().c_str(), cookieHdr->value().length(),
                           "ir_sid", sidBuf, sizeof(sidBuf));
    const uint32_t peerIp = ipv4Value(request->client()->remoteIP());

    xSemaphoreTake(panelMutex, portMAX_DELAY);
    if (!adminAuth.enabled) {
      xSemaphoreGive(panelMutex);
      reply(request, 200, "application/json", "{\"authenticated\":true}");
      return;
    }

    const unsigned retry = loginLimiter.retryAfterSeconds(peerIp, millis());
    if (retry > 0) {
      xSemaphoreGive(panelMutex);
      JsonDocument errDoc;
      errDoc["error"] = "rate_limited";
      errDoc["retry_after"] = retry;
      String errBody;
      serializeJson(errDoc, errBody);
      auto* response = request->beginResponse(429, "application/json", errBody);
      addSecurityHeaders(response, 429);
      response->addHeader("Retry-After", String(retry));
      request->send(response);
      return;
    }

    const bool ok = verifyAdminPassword(pwd.c_str(), pwd.size());
    if (!ok) {
      loginLimiter.recordFailure(peerIp, millis());
      const unsigned nextRetry = loginLimiter.retryAfterSeconds(peerIp, millis());
      xSemaphoreGive(panelMutex);
      JsonDocument errDoc;
      errDoc["error"] = "wrong_password";
      errDoc["retry_after"] = nextRetry;
      String errBody;
      serializeJson(errDoc, errBody);
      auto* response = request->beginResponse(401, "application/json", errBody);
      addSecurityHeaders(response, 401);
      if (nextRetry > 0) response->addHeader("Retry-After", String(nextRetry));
      request->send(response);
      return;
    }

    loginLimiter.recordSuccess(peerIp);
    PanelSession* rotated = sessions.rotateAndAuthenticate(
        hasCookie ? sidBuf : "", hasCookie ? strlen(sidBuf) : 0, millis(),
        generateSessionHex32, nullptr);
    char newSid[33]{};
    char newCsrf[33]{};
    memcpy(newSid, rotated->sid, sizeof(newSid));
    memcpy(newCsrf, rotated->csrf, sizeof(newCsrf));
    xSemaphoreGive(panelMutex);

    JsonDocument okDoc;
    okDoc["authenticated"] = true;
    okDoc["csrf_token"] = newCsrf;
    sendPanelJson(request, okDoc, 200, newSid);
  }, nullptr, accumulatePanelBody);

  server.on("/logout", HTTP_POST, [this](AsyncWebServerRequest* request) {
    char unusedSid[33]{};
    if (!checkPanelAccess(request, true, false, unusedSid, sizeof(unusedSid))) return;
    char sidBuf[40]{};
    const auto* cookieHdr = request->getHeader("Cookie");
    if (cookieHdr && extractCookieValue(cookieHdr->value().c_str(), cookieHdr->value().length(),
                                        "ir_sid", sidBuf, sizeof(sidBuf))) {
      xSemaphoreTake(panelMutex, portMAX_DELAY);
      sessions.invalidate(sidBuf, strlen(sidBuf));
      xSemaphoreGive(panelMutex);
    }

    auto* response = request->beginResponse(200, "application/json", "{\"authenticated\":false}");
    addSecurityHeaders(response, 200);
    attachSessionCookie(response, "", true);
    request->send(response);
  }, nullptr, accumulatePanelBody);

  server.on("/panel/ir/learn/start", HTTP_POST, [this](AsyncWebServerRequest* request) {
    char refreshSid[33]{};
    if (!checkPanelAccess(request, true, true, refreshSid, sizeof(refreshSid))) return;
    if (!ir->startCapture(millis(), IR_CAPTURE_TIMEOUT_MS)) {
      error(request, 503, "transceiver_busy");
      return;
    }
    JsonDocument doc;
    writeCaptureStatus(doc.to<JsonObject>(), ir->captureStatus(millis()));
    sendPanelJson(request, doc, 200, refreshSid);
  }, nullptr, accumulatePanelBody);

  server.on("/panel/ir/learn/cancel", HTTP_POST, [this](AsyncWebServerRequest* request) {
    char refreshSid[33]{};
    if (!checkPanelAccess(request, true, true, refreshSid, sizeof(refreshSid))) return;
    ir->cancelCapture();
    JsonDocument doc;
    writeCaptureStatus(doc.to<JsonObject>(), ir->captureStatus(millis()));
    sendPanelJson(request, doc, 200, refreshSid);
  }, nullptr, accumulatePanelBody);

  server.on("/panel/ir/send", HTTP_POST, [this](AsyncWebServerRequest* request) {
    char refreshSid[33]{};
    if (!checkPanelAccess(request, true, true, refreshSid, sizeof(refreshSid))) return;
    if (!request->contentType().startsWith("application/json")) {
      error(request, 415, "json_required");
      return;
    }
    const auto* body = static_cast<PanelBody*>(request->_tempObject);
    if (!body || !body->complete(request->contentLength())) {
      error(request, 400, "incomplete_body");
      return;
    }
    IRCommand command{};
    if (!readCommand(body->data, body->received, command)) {
      error(request, 400, "invalid_command");
      return;
    }
    switch (ir->send(*command.protocol, command.value, command.bits)) {
      case SendResult::Sent:
        sendPanelReply(request, 200, "application/json", "{\"status\":\"success\"}", refreshSid);
        break;
      case SendResult::Busy: error(request, 503, "transceiver_busy"); break;
      case SendResult::Rejected: error(request, 422, "send_rejected"); break;
    }
  }, nullptr, accumulatePanelBody);

  // Register longer/more-specific paths BEFORE shorter prefixes because ESPAsyncWebServer
  // matches route prefixes in registration order.
  server.on("/panel/ir/signals/send", HTTP_POST, [this](AsyncWebServerRequest* request) {
    char refreshSid[33]{};
    if (!checkPanelAccess(request, true, true, refreshSid, sizeof(refreshSid))) return;
    if (!request->contentType().startsWith("application/json")) {
      error(request, 415, "json_required");
      return;
    }
    const auto* body = static_cast<PanelBody*>(request->_tempObject);
    if (!body || !body->complete(request->contentLength())) {
      error(request, 400, "incomplete_body");
      return;
    }
    char name[IR_NAME_MAX + 1]{};
    if (!readSignalNameObject(body->data, body->received, name, sizeof(name))) {
      error(request, 400, "invalid_name");
      return;
    }
    const auto res = ir->sendSavedSignal(name, strlen(name));
    if (!res.found) {
      error(request, 404, "signal_not_found");
      return;
    }
    switch (res.result) {
      case SendResult::Sent:
        sendPanelReply(request, 200, "application/json", "{\"status\":\"success\"}", refreshSid);
        break;
      case SendResult::Busy: error(request, 503, "transceiver_busy"); break;
      case SendResult::Rejected: error(request, 422, "send_rejected"); break;
    }
  }, nullptr, accumulatePanelBody);

  server.on("/panel/ir/signals/delete", HTTP_POST, [this](AsyncWebServerRequest* request) {
    char refreshSid[33]{};
    if (!checkPanelAccess(request, true, true, refreshSid, sizeof(refreshSid))) return;
    if (!request->contentType().startsWith("application/json")) {
      error(request, 415, "json_required");
      return;
    }
    const auto* body = static_cast<PanelBody*>(request->_tempObject);
    if (!body || !body->complete(request->contentLength())) {
      error(request, 400, "incomplete_body");
      return;
    }
    char name[IR_NAME_MAX + 1]{};
    if (!readSignalNameObject(body->data, body->received, name, sizeof(name))) {
      error(request, 400, "invalid_name");
      return;
    }
    switch (ir->deleteSignal(name, strlen(name))) {
      case DeleteSignalResult::Deleted:
        sendPanelReply(request, 200, "application/json", "{\"status\":\"deleted\"}", refreshSid);
        break;
      case DeleteSignalResult::NotFound: error(request, 404, "signal_not_found"); break;
      case DeleteSignalResult::InvalidName: error(request, 400, "invalid_name"); break;
      case DeleteSignalResult::Busy: error(request, 503, "transceiver_busy"); break;
      case DeleteSignalResult::StorageError: error(request, 503, "storage_error"); break;
    }
  }, nullptr, accumulatePanelBody);

  server.on("/panel/ir/signals", HTTP_POST, [this](AsyncWebServerRequest* request) {
    char refreshSid[33]{};
    if (!checkPanelAccess(request, true, true, refreshSid, sizeof(refreshSid))) return;
    if (!request->contentType().startsWith("application/json")) {
      error(request, 415, "json_required");
      return;
    }
    const auto* body = static_cast<PanelBody*>(request->_tempObject);
    if (!body || !body->complete(request->contentLength())) {
      error(request, 400, "incomplete_body");
      return;
    }
    SaveSignalRequest req{};
    if (!readSaveSignalRequest(body->data, body->received, req)) {
      error(request, 400, "invalid_command");
      return;
    }
    SaveSignalResult res = req.fromCapture
        ? ir->saveLastCaptured(req.name, strlen(req.name), req.overwrite)
        : ir->saveSignal(req.name, strlen(req.name), *req.command.protocol,
                         req.command.value, req.command.bits, req.overwrite);
    if (res == SaveSignalResult::Saved || res == SaveSignalResult::Updated) {
      JsonDocument doc;
      doc["status"] = res == SaveSignalResult::Updated ? "updated" : "saved";
      doc["name"] = req.name;
      doc["count"] = ir->signalCount();
      doc["max"] = IR_SAVED_MAX;
      sendPanelJson(request, doc, res == SaveSignalResult::Saved ? 201 : 200, refreshSid);
      return;
    }
    int code = 400;
    const char* errName = saveSignalError(res, code);
    error(request, code, errName);
  }, nullptr, accumulatePanelBody);

  server.on("/panel/wifi/ap", HTTP_POST, [this](AsyncWebServerRequest* request) {
    char refreshSid[33]{};
    if (!checkPanelAccess(request, true, true, refreshSid, sizeof(refreshSid))) return;
    if (!request->contentType().startsWith("application/json")) {
      error(request, 415, "json_required");
      return;
    }
    const auto* body = static_cast<PanelBody*>(request->_tempObject);
    if (!body || !body->complete(request->contentLength()) ||
        !readConfirmObject(body->data, body->received)) {
      error(request, 400, "confirm_required");
      return;
    }
    if (!scheduleRestart(true)) {
      error(request, 409, "restart_pending");
      return;
    }
    JsonDocument resp;
    resp["status"] = "restarting_ap";
    resp["ap_ssid"] = hostName;
    resp["ap_ip"] = AP_IP_ADDR;
    sendPanelJson(request, resp, 200, refreshSid);
  }, nullptr, accumulatePanelBody);

  server.on("/panel/wifi", HTTP_POST, [this](AsyncWebServerRequest* request) {
    char refreshSid[33]{};
    if (!checkPanelAccess(request, true, true, refreshSid, sizeof(refreshSid))) return;
    if (!request->contentType().startsWith("application/json")) {
      error(request, 415, "json_required");
      return;
    }
    const auto* body = static_cast<PanelBody*>(request->_tempObject);
    if (!body || !body->complete(request->contentLength())) {
      error(request, 400, "incomplete_body");
      return;
    }
    JsonDocument doc;
    JsonString ssid, password;
    if (!readWifiObject(body->data, body->received, doc, ssid, password)) {
      error(request, 400, "invalid_wifi_fields");
      return;
    }
    const String ssidText = ssid.c_str();
    const String passText = password.c_str();
    if (ssidText.length() != ssid.size() || passText.length() != password.size()) {
      error(request, 503, "storage_error");
      return;
    }
    switch (saveWifi(ssidText, passText)) {
      case SaveResult::Saved: {
        JsonDocument resp;
        resp["status"] = "saved";
        resp["restarting"] = true;
        resp["delay_ms"] = RESTART_DELAY_MS;
        resp["host_name"] = hostName;
        resp["mdns"] = String("http://") + hostName + ".local/";
        resp["ap_ssid"] = hostName;
        resp["ap_ip"] = AP_IP_ADDR;
        sendPanelJson(request, resp, 200, refreshSid);
        break;
      }
      case SaveResult::Invalid: error(request, 400, "invalid_wifi_fields"); break;
      case SaveResult::Busy: error(request, 409, "restart_pending"); break;
      case SaveResult::StorageError: error(request, 503, "storage_error"); break;
    }
  }, nullptr, accumulatePanelBody);

  server.on("/panel/auth", HTTP_POST, [this](AsyncWebServerRequest* request) {
    char refreshSid[33]{};
    if (!checkPanelAccess(request, true, true, refreshSid, sizeof(refreshSid))) return;
    if (!request->contentType().startsWith("application/json")) {
      error(request, 415, "json_required");
      return;
    }
    const auto* body = static_cast<PanelBody*>(request->_tempObject);
    if (!body || !body->complete(request->contentLength())) {
      error(request, 400, "incomplete_body");
      return;
    }
    AuthConfigRequest req{};
    if (!readAuthConfigRequest(body->data, body->received, req)) {
      error(request, 400, "invalid_password");
      return;
    }

    xSemaphoreTake(panelMutex, portMAX_DELAY);
    if (adminAuth.enabled) {
      if (!req.hasCurrent || !verifyAdminPassword(req.currentPassword, strlen(req.currentPassword))) {
        xSemaphoreGive(panelMutex);
        error(request, 401, "wrong_password");
        return;
      }
    }

    if (req.disable) {
      const bool ok = disableAdminPassword();
      xSemaphoreGive(panelMutex);
      if (!ok) {
        error(request, 503, "storage_error");
        return;
      }
      reply(request, 200, "application/json", "{\"auth_enabled\":false}");
      return;
    }

    const bool ok = setAdminPassword(req.newPassword, strlen(req.newPassword));
    if (!ok) {
      xSemaphoreGive(panelMutex);
      error(request, 503, "storage_error");
      return;
    }
    sessions.invalidateAll();
    PanelSession* rotated = sessions.rotateAndAuthenticate(
        "", 0, millis(), generateSessionHex32, nullptr);
    char newSid[33]{};
    char newCsrf[33]{};
    memcpy(newSid, rotated->sid, sizeof(newSid));
    memcpy(newCsrf, rotated->csrf, sizeof(newCsrf));
    xSemaphoreGive(panelMutex);

    JsonDocument resp;
    resp["auth_enabled"] = true;
    resp["authenticated"] = true;
    resp["csrf_token"] = newCsrf;
    sendPanelJson(request, resp, 200, newSid);
  }, nullptr, accumulatePanelBody);

  server.on("/panel/token/rotate", HTTP_POST, [this](AsyncWebServerRequest* request) {
    char refreshSid[33]{};
    if (!checkPanelAccess(request, true, true, refreshSid, sizeof(refreshSid))) return;
    if (!request->contentType().startsWith("application/json")) {
      error(request, 415, "json_required");
      return;
    }
    const auto* body = static_cast<PanelBody*>(request->_tempObject);
    if (!body || !body->complete(request->contentLength()) ||
        !readConfirmObject(body->data, body->received)) {
      error(request, 400, "confirm_required");
      return;
    }
    String newToken;
    xSemaphoreTake(panelMutex, portMAX_DELAY);
    const bool ok = rotateTokenInMemoryAndNvs(newToken);
    xSemaphoreGive(panelMutex);
    if (!ok) {
      error(request, 503, "storage_error");
      return;
    }
    JsonDocument resp;
    resp["status"] = "rotated";
    resp["token"] = newToken;
    resp["one_time"] = true;
    sendPanelJson(request, resp, 200, refreshSid);
  }, nullptr, accumulatePanelBody);
}

void NetworkManager::setupConfigModeRoutes() {
  const String portal = String("http://") + AP_IP_ADDR;
  setupPanelRoutes();

  server.onNotFound([portal](AsyncWebServerRequest* request) {
    if (request->method() == HTTP_GET && !matchesHost(request->host(), AP_IP_ADDR)) {
      request->redirect(portal + "/");
      return;
    }
    error(request, 404, "not_found");
  });
}

void NetworkManager::setupNormalModeRoutes() {
  setupPanelRoutes();

  server.on("/status", HTTP_GET, [this](AsyncWebServerRequest* request) {
    if (!authorize(request)) return;
    JsonDocument response;
    response["api_version"] = 1;
    response["connected"] = WiFi.status() == WL_CONNECTED;
    response["ip"] = WiFi.localIP().toString();
    response["rssi"] = WiFi.RSSI();
    response["uptime"] = (millis() - bootTime) / 1000;
    const auto last = ir->capture(false);
    const auto object = response["last_captured"].to<JsonObject>();
    object["valid"] = last.isDecoded();
    if (last.isDecoded()) writeCapture(object, last);
    sendJson(request, response);
  });

  server.on("/learn", HTTP_GET, [this](AsyncWebServerRequest* request) {
    if (!authorize(request)) return;
    const auto last = ir->capture(true);
    if (!last.isDecoded()) {
      reply(request, 204, "application/json", "");
      return;
    }
    JsonDocument response;
    writeCapture(response.to<JsonObject>(), last);
    sendJson(request, response);
  });

  server.on("/protocols", HTTP_GET, [this](AsyncWebServerRequest* request) {
    if (!authorize(request)) return;
    JsonDocument response;
    const auto list = response.to<JsonArray>();
    for (const auto& protocol : PROTOCOLS) list.add(protocol.name);
    sendJson(request, response);
  });

  server.on("/send", HTTP_POST, [this](AsyncWebServerRequest* request) {
    if (!authorize(request)) return;
    if (request->contentType() != "application/json") {
      error(request, 415, "json_required");
      return;
    }
    const auto* body = static_cast<SendBody*>(request->_tempObject);
    if (!body || !body->complete(request->contentLength())) {
      error(request, 400, "incomplete_body");
      return;
    }
    IRCommand command{};
    if (!readCommand(body->data, body->received, command)) {
      error(request, 400, "invalid_command");
      return;
    }
    switch (ir->send(*command.protocol, command.value, command.bits)) {
      case SendResult::Sent:
        reply(request, 200, "application/json", "{\"status\":\"success\"}");
        break;
      case SendResult::Busy: error(request, 503, "transceiver_busy"); break;
      case SendResult::Rejected: error(request, 422, "send_rejected"); break;
    }
  }, nullptr, [this](AsyncWebServerRequest* request, uint8_t* data, size_t length,
                     size_t index, size_t total) {
    if (total > API_SEND_MAX || !total || request->contentType() != "application/json" ||
        !authorize(request, false)) return;
    if (index == 0 && !request->_tempObject) {
      // The server frees this buffer when the request ends, even on disconnect.
      void* memory = malloc(sizeof(SendBody));
      if (memory) request->_tempObject = new (memory) SendBody{};
    }
    auto* body = static_cast<SendBody*>(request->_tempObject);
    if (!body) return;
    body->append(data, length, index, total);
  });

  server.onNotFound([](AsyncWebServerRequest* request) { error(request, 404, "not_found"); });
}

void NetworkManager::startConfigMode() {
  configMode = true;
  Serial.println("Modo configuracao. Envie help para ver o menu USB ou use o painel no AP.");
  if (!WiFi.mode(WIFI_AP)) {
    Serial.println("AP indisponivel; use a USB.");
    return;
  }
  const String password = randomHex(12);
  const IPAddress address(192, 168, 4, 1);
  if (password.length() != 24 ||
      !WiFi.softAPConfig(address, address, IPAddress(255, 255, 255, 0)) ||
      !WiFi.softAP(hostName.c_str(), password.c_str(), 1, false, 1) ||
      esp_wifi_deauth_sta(0) != ESP_OK) {
    WiFi.mode(WIFI_OFF);
    Serial.println("AP indisponivel; use a USB.");
    return;
  }
  Serial.printf("AP: %s | senha desta sessao: %s | http://%s/\n",
                hostName.c_str(), password.c_str(), AP_IP_ADDR);
  dnsActive = dns.start(53, "*", address);
  setupConfigModeRoutes();
  server.begin();
}

void NetworkManager::startNormalMode() {
  configMode = false;
  WiFi.setAutoReconnect(true);
  lastReconnectAttempt = millis();
  Serial.printf("Wi-Fi conectado. IP: %s\n", WiFi.localIP().toString().c_str());
  if (!loadOrEnsureToken()) {
    Serial.println("API indisponivel: falha ao gravar token. Use rotate pela USB para tentar.");
    return;
  }
  if (MDNS.begin(hostName.c_str())) {
    MDNS.addService("http", "tcp", 80);
  } else {
    Serial.println("mDNS indisponivel; use o IP.");
  }
  setupNormalModeRoutes();
  server.begin();
  Serial.println("Envie pair pela USB para obter o token do app (ou help para o menu USB).");
}

void NetworkManager::printUsbHelp() const {
  Serial.println("=== Menu USB — ESP32 IR Gateway ===");
  Serial.println("  help | menu | ?              Exibe este menu");
  Serial.println("  status                       Exibe estado de rede, login e IR");
  Serial.println("  wifi set {\"ssid\":\"..\",\"password\":\"..\"}  Configura/troca Wi-Fi");
  Serial.println("  wifi ap                      Reinicia em modo AP temporario (recuperacao)");
  Serial.println("  wifi clear                   Limpa credencial Wi-Fi e volta ao AP");
  Serial.println("  admin status                 Mostra estado do login do painel");
  Serial.println("  admin set <senha>            Ativa/altera senha admin (8-64 ASCII)");
  Serial.println("  admin off | admin reset      Desativa senha admin (modo sem senha na LAN)");
  Serial.println("  ir learn                     Inicia captura IR (15 s)");
  Serial.println("  ir last                      Mostra estado/ultimo sinal capturado");
  Serial.println("  ir save <nome>               Salva ultimo sinal capturado (ate 16 chars)");
  Serial.println("  ir add <proto> <hex> <bits> <nome>  Salva comando direto na NVS");
  Serial.println("  ir list                      Lista comandos IR salvos (ate 16)");
  Serial.println("  ir send <nome>               Emite comando salvo pelo driver IR");
  Serial.println("  ir raw <proto> <hex> <bits>  Envia comando IR direto pelo driver IR");
  Serial.println("  ir del <nome>                Remove comando IR salvo");
  Serial.println("  pair                         Exibe IP, mDNS e Bearer token (modo STA)");
  Serial.println("  rotate                       Rotaciona Bearer token e reinicia (modo STA)");
  Serial.println("  lan <CIDR[,CIDR]> | lan clear  Autoriza ou limpa sub-redes LAN (modo STA)");
}

void NetworkManager::printUsbStatus() const {
  xSemaphoreTake(panelMutex, portMAX_DELAY);
  const bool authOn = adminAuth.enabled;
  const bool authCorrupt = adminAuthCorrupted;
  const bool hasTok = apiToken.length() == 64;
  xSemaphoreGive(panelMutex);
  const auto cap = ir->captureStatus(millis());
  Serial.printf("Modo: %s | Host: %s.local | IP: %s\n",
                configMode ? "AP" : "STA",
                hostName.c_str(),
                configMode ? AP_IP_ADDR : WiFi.localIP().toString().c_str());
  if (!configMode) {
    Serial.printf("Wi-Fi: %s | RSSI: %d dBm | Uptime: %lu s\n",
                  WiFi.status() == WL_CONNECTED ? "conectado" : "reconectando",
                  WiFi.RSSI(), (millis() - bootTime) / 1000UL);
  }
  const char* authLabel = authCorrupt
                              ? "BLOQUEADO (NVS corrompida — use admin reset)"
                              : (authOn ? "ATIVADO" : "DESATIVADO (LAN autorizada)");
  const char* diagLabel = captureDiagCodeName(cap.diagnostic.code);
  Serial.printf("Login painel: %s | Token app: %s | Comandos IR: %u/%u | Captura: %s%s%s\n",
                authLabel,
                hasTok ? "ativo" : "ausente",
                static_cast<unsigned>(ir->signalCount()),
                static_cast<unsigned>(IR_SAVED_MAX),
                captureStateName(cap.state),
                diagLabel[0] ? " (" : "",
                diagLabel[0] ? (String(diagLabel) + ")").c_str() : "");
}

void NetworkManager::handleLanCommand(const char* command, size_t length) {
  bool saved;
  if (length == 5 && !memcmp(command, "clear", 5)) {
    saved = storage->clearTrustedSubnets();
  } else {
    TrustedSubnets parsed;
    if (!parseTrustedSubnets(command, length, parsed)) {
      Serial.println("Lista LAN invalida. Use CIDRs privados separados por virgula ou lan clear.");
      return;
    }
    saved = storage->saveTrustedSubnets(command, length);
  }
  if (!saved) {
    Serial.println("Falha ao confirmar lista LAN na NVS.");
    return;
  }
  Serial.println("Lista LAN gravada. Reiniciando.");
  Serial.flush();
  esp_wifi_disconnect();
  delay(100);
  ESP.restart();
}

void NetworkManager::handleSerialLine(const char* line, size_t length) {
  const ParsedUsbCommand cmd = parseUsbCommand(line, length, configMode);
  switch (cmd.kind) {
    case UsbCommandKind::Help:
      printUsbHelp();
      return;

    case UsbCommandKind::Status:
      printUsbStatus();
      return;

    case UsbCommandKind::Pair:
      if (configMode) {
        Serial.println("pair disponivel apenas no modo conectado (STA).");
        return;
      }
      xSemaphoreTake(panelMutex, portMAX_DELAY);
      if (apiToken.length() == 64) {
        Serial.printf("IP http://%s/ | mDNS http://%s.local/\n",
                      WiFi.localIP().toString().c_str(), hostName.c_str());
        Serial.printf("Bearer %s\n", apiToken.c_str());
      } else {
        Serial.println("Token indisponivel.");
      }
      xSemaphoreGive(panelMutex);
      return;

    case UsbCommandKind::Rotate:
      if (configMode || WiFi.status() != WL_CONNECTED) {
        Serial.println("Rotacao falhou; confira Wi-Fi e NVS.");
        return;
      }
      xSemaphoreTake(panelMutex, portMAX_DELAY);
      if (!storage->saveToken(randomHex(32))) {
        xSemaphoreGive(panelMutex);
        Serial.println("Rotacao falhou; confira Wi-Fi e NVS.");
        return;
      }
      xSemaphoreGive(panelMutex);
      Serial.println("Token substituido. Reiniciando; envie pair novamente depois do boot.");
      Serial.flush();
      esp_wifi_disconnect();
      delay(100);
      ESP.restart();
      return;

    case UsbCommandKind::Lan:
      if (configMode) {
        Serial.println("Comando lan disponivel apenas no modo conectado (STA).");
        return;
      }
      handleLanCommand(cmd.arg, cmd.argLen);
      return;

    case UsbCommandKind::WifiSetJson: {
      JsonDocument document;
      JsonString ssid, password;
      if (!readWifiObject(cmd.arg, cmd.argLen, document, ssid, password)) {
        Serial.println("JSON ou campos Wi-Fi invalidos.");
        return;
      }
      const String ssidText = ssid.c_str();
      const String passwordText = password.c_str();
      if (ssidText.length() != ssid.size() || passwordText.length() != password.size()) {
        Serial.println("Memoria insuficiente; tente novamente.");
        return;
      }
      switch (saveWifi(ssidText, passwordText)) {
        case SaveResult::Saved:
          Serial.println("Credenciais gravadas. Reiniciando.");
          break;
        case SaveResult::Invalid: Serial.println("Campos Wi-Fi invalidos."); break;
        case SaveResult::Busy: Serial.println("Gravacao ou reinicio em andamento."); break;
        case SaveResult::StorageError: Serial.println("Falha ao gravar. Nada foi confirmado."); break;
      }
      return;
    }

    case UsbCommandKind::WifiApRecovery:
      Serial.println("Entrando em modo AP de recuperacao (credenciais/token/LAN preservados). Reiniciando.");
      rtcApRecoveryMagic = AP_RECOVERY_MAGIC;
      Serial.flush();
      if (!configMode) {
        esp_wifi_disconnect();
        delay(100);
      }
      ESP.restart();
      return;

    case UsbCommandKind::WifiClear:
      if (!storage->clearCredentials()) {
        Serial.println("Falha ao limpar credenciais Wi-Fi na NVS.");
        return;
      }
      Serial.println("Credenciais Wi-Fi removidas (token/LAN/sinais preservados). Reiniciando em AP.");
      Serial.flush();
      if (!configMode) {
        esp_wifi_disconnect();
        delay(100);
      }
      ESP.restart();
      return;

    case UsbCommandKind::AdminStatus:
      xSemaphoreTake(panelMutex, portMAX_DELAY);
      if (adminAuthCorrupted) {
        Serial.println("Login do painel: BLOQUEADO (NVS corrompida — execute admin reset).");
      } else {
        Serial.println(adminAuth.enabled
                           ? "Login do painel: ATIVADO (senha com hash+sal na NVS)."
                           : "Login do painel: DESATIVADO (modo sem senha na LAN autorizada).");
      }
      xSemaphoreGive(panelMutex);
      return;

    case UsbCommandKind::AdminSet:
      if (!validAdminPassword(cmd.arg, cmd.argLen)) {
        Serial.println("Senha admin invalida. Use 8 a 64 caracteres ASCII visiveis.");
        return;
      }
      xSemaphoreTake(panelMutex, portMAX_DELAY);
      if (setAdminPassword(cmd.arg, cmd.argLen)) {
        sessions.invalidateAll();
        Serial.println("Senha admin gravada com hash+sal na NVS. Sessoes web encerradas.");
      } else {
        Serial.println("Falha ao gravar senha admin na NVS.");
      }
      xSemaphoreGive(panelMutex);
      return;

    case UsbCommandKind::AdminOff:
      xSemaphoreTake(panelMutex, portMAX_DELAY);
      if (disableAdminPassword()) {
        sessions.invalidateAll();
        Serial.println("Senha admin desativada. Painel em modo sem senha na LAN autorizada.");
      } else {
        Serial.println("Falha ao desativar senha admin na NVS.");
      }
      xSemaphoreGive(panelMutex);
      return;

    case UsbCommandKind::IrLearn:
      if (ir->startCapture(millis(), IR_CAPTURE_TIMEOUT_MS)) {
        Serial.printf("IR: captura iniciada (15 s; decodificados ou RAW ate %u pulsos em %u kHz). Aponte o controle e pressione uma tecla.\n",
                      IR_RAW_MAX_LEN, IR_RAW_CARRIER_KHZ);
      } else {
        Serial.println("IR: transceptor ocupado.");
      }
      return;

    case UsbCommandKind::IrLast: {
      const auto st = ir->captureStatus(millis());
      printUsbCaptureStatus(st);
      return;
    }

    case UsbCommandKind::IrSaveCapture: {
      if (cmd.invalidArgs) {
        Serial.println("IR: nome invalido (use 1 a 16 caracteres ASCII sem espacos nas pontas).");
        return;
      }
      const auto res = ir->saveLastCaptured(cmd.name, strlen(cmd.name), false);
      if (res == SaveSignalResult::Saved) {
        Serial.printf("IR: sinal capturado salvo como '%s' (%u/%u).\n",
                      cmd.name, static_cast<unsigned>(ir->signalCount()),
                      static_cast<unsigned>(IR_SAVED_MAX));
      } else {
        int code = 0;
        Serial.printf("IR: falha ao salvar (%s).\n", saveSignalError(res, code));
      }
      return;
    }

    case UsbCommandKind::IrAddSignal: {
      if (cmd.invalidArgs) {
        Serial.println("IR: uso: ir add <PROTO> <HEX> <BITS> <NOME> (nome 1-16 chars).");
        return;
      }
      const auto res = ir->saveSignal(cmd.name, strlen(cmd.name), *cmd.irCommand.protocol,
                                      cmd.irCommand.value, cmd.irCommand.bits, false);
      if (res == SaveSignalResult::Saved) {
        Serial.printf("IR: comando '%s' salvo (%u/%u).\n",
                      cmd.name, static_cast<unsigned>(ir->signalCount()),
                      static_cast<unsigned>(IR_SAVED_MAX));
      } else {
        int code = 0;
        Serial.printf("IR: falha ao salvar (%s).\n", saveSignalError(res, code));
      }
      return;
    }

    case UsbCommandKind::IrList: {
      SavedIRSignal list[IR_SAVED_MAX];
      const size_t count = ir->listSignals(list, IR_SAVED_MAX);
      Serial.printf("IR salvos (%u de %u):\n",
                    static_cast<unsigned>(count), static_cast<unsigned>(IR_SAVED_MAX));
      for (size_t i = 0; i < count; ++i) {
        if (list[i].isRaw()) {
          Serial.printf("  - %s: RAW (%u pulsos, %u kHz)\n",
                        list[i].name,
                        static_cast<unsigned>(list[i].rawLength),
                        static_cast<unsigned>(list[i].rawFreqKhz));
        } else {
          char hexBuf[20];
          formatHexValue(list[i].value, hexBuf, sizeof(hexBuf));
          Serial.printf("  - %s: %s 0x%s %u bits\n",
                        list[i].name, list[i].protocol->name, hexBuf, list[i].bits);
        }
      }
      return;
    }

    case UsbCommandKind::IrSendSaved: {
      if (cmd.invalidArgs) {
        Serial.println("IR: nome invalido.");
        return;
      }
      const auto res = ir->sendSavedSignal(cmd.name, strlen(cmd.name));
      if (!res.found) {
        Serial.printf("IR: comando '%s' nao encontrado.\n", cmd.name);
        return;
      }
      switch (res.result) {
        case SendResult::Sent:
          Serial.printf("IR: comando '%s' enviado pelo driver.\n", cmd.name);
          break;
        case SendResult::Busy: Serial.println("IR: transceptor ocupado."); break;
        case SendResult::Rejected: Serial.println("IR: envio recusado pelo driver."); break;
      }
      return;
    }

    case UsbCommandKind::IrSendRaw: {
      if (cmd.invalidArgs) {
        Serial.println("IR: uso: ir raw <PROTO> <HEX> <BITS> (ex.: ir raw NEC 20DF10EF 32).");
        return;
      }
      switch (ir->send(*cmd.irCommand.protocol, cmd.irCommand.value, cmd.irCommand.bits)) {
        case SendResult::Sent: Serial.println("IR: comando direto enviado pelo driver."); break;
        case SendResult::Busy: Serial.println("IR: transceptor ocupado."); break;
        case SendResult::Rejected: Serial.println("IR: envio recusado pelo driver."); break;
      }
      return;
    }

    case UsbCommandKind::IrDelete: {
      if (cmd.invalidArgs) {
        Serial.println("IR: nome invalido.");
        return;
      }
      switch (ir->deleteSignal(cmd.name, strlen(cmd.name))) {
        case DeleteSignalResult::Deleted:
          Serial.printf("IR: comando '%s' removido.\n", cmd.name);
          break;
        case DeleteSignalResult::NotFound:
          Serial.printf("IR: comando '%s' nao encontrado.\n", cmd.name);
          break;
        default:
          Serial.println("IR: falha ao remover comando.");
          break;
      }
      return;
    }

    case UsbCommandKind::Unknown:
      Serial.println("Comando desconhecido. Envie help para listar os comandos USB.");
      return;
  }
}

void NetworkManager::handleSerial() {
  for (unsigned count = 0; count < sizeof(serialLine) && Serial.available(); ++count) {
    const int byte = Serial.read();
    if (byte == '\n') {
      if (serialOverflow) {
        Serial.println("Linha serial longa demais.");
      } else {
        if (serialLength && serialLine[serialLength - 1] == '\r') --serialLength;
        if (serialLength) handleSerialLine(serialLine, serialLength);
      }
      serialLength = 0;
      serialOverflow = false;
    } else if (serialLength < sizeof(serialLine)) {
      serialLine[serialLength++] = static_cast<char>(byte);
    } else {
      serialOverflow = true;
    }
  }
}

void NetworkManager::loop() {
  handleSerial();
  if (ir) {
    const auto cap = ir->captureStatus(millis());
    const uint8_t curState = static_cast<uint8_t>(cap.state);
    if (lastCaptureState == static_cast<uint8_t>(CaptureState::Waiting) &&
        (cap.state == CaptureState::Captured || cap.state == CaptureState::Error)) {
      printUsbCaptureStatus(cap);
    }
    lastCaptureState = curState;
  }
  if (xSemaphoreTake(provisioning, 0) == pdTRUE) {
    const bool doRestart = restartPending && millis() - restartRequestedAt >= RESTART_DELAY_MS;
    const bool toAp = restartToAp;
    xSemaphoreGive(provisioning);
    if (doRestart) {
      if (toAp) rtcApRecoveryMagic = AP_RECOVERY_MAGIC;
      Serial.flush();
      if (!configMode) {
        esp_wifi_disconnect();
        delay(100);
      }
      ESP.restart();
    }
  }
  if (configMode) {
    if (dnsActive) dns.processNextRequest();
    return;
  }

  const auto now = millis();
  if (WiFi.status() != WL_CONNECTED && now - lastReconnectAttempt >= WIFI_RECONNECT_INTERVAL_MS) {
    lastReconnectAttempt = now;
    WiFi.reconnect();
  }
}
