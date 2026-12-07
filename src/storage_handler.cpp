#include "storage_handler.h"

#include <LittleFS.h>
#include <stdio.h>
#include "config.h"
#include "lan_policy.h"
#include "request_json.h"

namespace {
constexpr char WIFI_KEY[] = "wifi";
constexpr char TOKEN_KEY[] = "pair_token";
constexpr char TRUSTED_SUBNETS_KEY[] = "trusted_lan";
constexpr char ADMIN_AUTH_KEY[] = "admin_auth";
constexpr size_t WIFI_RECORD_MAX = 256;
constexpr size_t TOKEN_LENGTH = 64;
constexpr size_t SIGNAL_RECORD_MAX = 128;

bool validToken(const char* token) {
  for (size_t index = 0; index < TOKEN_LENGTH; ++index) {
    if (hexDigit(token[index]) < 0) return false;
  }
  return true;
}

void slotKey(size_t slot, char* out, size_t outSize) {
  snprintf(out, outSize, "c%u", static_cast<unsigned>(slot));
}
}

bool StorageHandler::begin() {
  ready = preferences.begin("ir_gateway");
  return ready;
}

bool StorageHandler::loadLegacyCredentials(String& ssid, String& password) {
  if (!LittleFS.begin(false)) return false;

  char bytes[WIFI_RECORD_MAX];
  File file = LittleFS.open(LEGACY_CREDENTIALS_PATH, "r");
  const auto size = file ? file.size() : 0;
  const bool complete = size > 0 && size <= sizeof(bytes) && file.readBytes(bytes, size) == size;
  file.close();
  LittleFS.end();
  if (!complete) return false;

  JsonDocument document;
  if (!readObject(document, bytes, size)) return false;
  if (document["password"].isNull()) document["password"] = "";
  JsonString storedSsid, storedPassword;
  if (!readWifi(document, storedSsid, storedPassword)) return false;
  ssid = storedSsid.c_str();
  password = storedPassword.c_str();
  return ssid.length() == storedSsid.size() && password.length() == storedPassword.size();
}

bool StorageHandler::loadCredentials(String& ssid, String& password) {
  if (!ready) return false;
  if (!preferences.isKey(WIFI_KEY)) return loadLegacyCredentials(ssid, password);

  char bytes[WIFI_RECORD_MAX];
  const size_t size = preferences.getBytes(WIFI_KEY, bytes, sizeof(bytes));
  JsonDocument document;
  JsonString storedSsid, storedPassword;
  if (!size || !readObject(document, bytes, size) ||
      !readWifi(document, storedSsid, storedPassword)) return false;
  ssid = storedSsid.c_str();
  password = storedPassword.c_str();
  return ssid.length() == storedSsid.size() && password.length() == storedPassword.size();
}

bool StorageHandler::saveCredentials(const String& ssid, const String& password) {
  if (!ready || !validWifi(ssid.c_str(), ssid.length(), password.c_str(), password.length())) {
    return false;
  }
  JsonDocument document;
  document["ssid"] = ssid;
  document["password"] = password;

  char bytes[WIFI_RECORD_MAX];
  const size_t size = measureJson(document);
  if (document.overflowed() || size >= sizeof(bytes) ||
      serializeJson(document, bytes, sizeof(bytes)) != size ||
      preferences.putBytes(WIFI_KEY, bytes, size) != size) return false;

  char confirmed[WIFI_RECORD_MAX];
  return preferences.getBytes(WIFI_KEY, confirmed, sizeof(confirmed)) == size &&
         memcmp(bytes, confirmed, size) == 0;
}

bool StorageHandler::clearCredentials() {
  return ready && (!preferences.isKey(WIFI_KEY) ||
      (preferences.remove(WIFI_KEY) && !preferences.isKey(WIFI_KEY)));
}

bool StorageHandler::loadToken(String& token) {
  char bytes[TOKEN_LENGTH + 1] = {};
  if (!ready || preferences.getBytesLength(TOKEN_KEY) != TOKEN_LENGTH ||
      preferences.getBytes(TOKEN_KEY, bytes, TOKEN_LENGTH) != TOKEN_LENGTH ||
      !validToken(bytes)) return false;
  token = bytes;
  return token.length() == TOKEN_LENGTH;
}

bool StorageHandler::saveToken(const String& token) {
  if (!ready || token.length() != TOKEN_LENGTH || !validToken(token.c_str()) ||
      preferences.putBytes(TOKEN_KEY, token.c_str(), TOKEN_LENGTH) != TOKEN_LENGTH) return false;
  String confirmed;
  return loadToken(confirmed) && confirmed == token;
}

bool StorageHandler::loadTrustedSubnets(TrustedSubnets& subnets) {
  subnets = {};
  if (!ready) return false;
  if (!preferences.isKey(TRUSTED_SUBNETS_KEY)) return true;
  char text[TrustedSubnets::textLimit];
  const size_t length = preferences.getBytes(TRUSTED_SUBNETS_KEY, text, sizeof(text));
  return parseTrustedSubnets(text, length, subnets);
}

bool StorageHandler::saveTrustedSubnets(const char* text, size_t length) {
  char confirmed[TrustedSubnets::textLimit];
  if (!ready || !length || length > sizeof(confirmed) ||
      preferences.putBytes(TRUSTED_SUBNETS_KEY, text, length) != length) return false;
  return preferences.getBytes(TRUSTED_SUBNETS_KEY, confirmed, sizeof(confirmed)) == length &&
      memcmp(text, confirmed, length) == 0;
}

bool StorageHandler::clearTrustedSubnets() {
  return ready && (!preferences.isKey(TRUSTED_SUBNETS_KEY) ||
      (preferences.remove(TRUSTED_SUBNETS_KEY) && !preferences.isKey(TRUSTED_SUBNETS_KEY)));
}

bool StorageHandler::loadAdminAuth(AdminAuthRecord& record) {
  record = {};
  if (!ready) return false;
  if (!preferences.isKey(ADMIN_AUTH_KEY)) return true;
  uint8_t bytes[ADMIN_RECORD_SIZE];
  if (preferences.getBytesLength(ADMIN_AUTH_KEY) != ADMIN_RECORD_SIZE ||
      preferences.getBytes(ADMIN_AUTH_KEY, bytes, sizeof(bytes)) != ADMIN_RECORD_SIZE) {
    return false;
  }
  return parseAdminAuthBlob(bytes, sizeof(bytes), record);
}

bool StorageHandler::saveAdminAuth(const AdminAuthRecord& record) {
  if (!ready) return false;
  uint8_t bytes[ADMIN_RECORD_SIZE];
  encodeAdminAuthBlob(record, bytes);
  if (preferences.putBytes(ADMIN_AUTH_KEY, bytes, sizeof(bytes)) != ADMIN_RECORD_SIZE) {
    return false;
  }
  uint8_t confirmed[ADMIN_RECORD_SIZE];
  return preferences.getBytes(ADMIN_AUTH_KEY, confirmed, sizeof(confirmed)) == ADMIN_RECORD_SIZE &&
         memcmp(bytes, confirmed, sizeof(bytes)) == 0;
}

bool StorageHandler::clearAdminAuth() {
  return ready && (!preferences.isKey(ADMIN_AUTH_KEY) ||
      (preferences.remove(ADMIN_AUTH_KEY) && !preferences.isKey(ADMIN_AUTH_KEY)));
}

bool StorageHandler::loadSlot(size_t slot, SavedIRSignal& out) {
  out = {};
  if (!ready || slot >= IR_SAVED_MAX) return false;
  char key[8];
  slotKey(slot, key, sizeof(key));
  if (!preferences.isKey(key)) return false;

  const size_t expectedLen = preferences.getBytesLength(key);
  if (!expectedLen || expectedLen > sizeof(slotIoBuf)) return false;
  const size_t size = preferences.getBytes(key, slotIoBuf, expectedLen);
  if (size != expectedLen) return false;

  // New compact binary RAW blob format ("IRW1"); legacy JSON always starts with '{'.
  if (size >= sizeof(IR_RAW_MAGIC) &&
      memcmp(slotIoBuf, IR_RAW_MAGIC, sizeof(IR_RAW_MAGIC)) == 0) {
    return parseRawSignalBlob(slotIoBuf, size, out, nullptr, 0);
  }

  if (size > SIGNAL_RECORD_MAX) return false;
  JsonDocument doc;
  if (!readObject(doc, reinterpret_cast<const char*>(slotIoBuf), size) || doc.size() != 4 ||
      !doc["n"].is<const char*>() || !doc["p"].is<const char*>() ||
      !doc["v"].is<const char*>() || !doc["b"].is<unsigned>()) {
    return false;
  }
  const JsonString name = doc["n"].as<JsonString>();
  const JsonString protoName = doc["p"].as<JsonString>();
  const JsonString hex = doc["v"].as<JsonString>();
  const unsigned bits = doc["b"].as<unsigned>();
  const Protocol* proto = findProtocol(protoName.c_str(), protoName.size());
  uint64_t val = 0;
  if (!validSignalName(name.c_str(), name.size()) || !proto || !proto->accepts(bits) ||
      !parseHex(hex.c_str(), hex.size(), bits, val)) {
    return false;
  }
  memcpy(out.name, name.c_str(), name.size());
  out.name[name.size()] = '\0';
  out.kind = SignalKind::Decoded;
  out.protocol = proto;
  out.value = val;
  out.bits = bits;
  return true;
}

bool StorageHandler::loadSlotRaw(size_t slot, uint16_t* outRaw, size_t maxLen,
                                 uint16_t& outLen, uint16_t& outFreqKhz) {
  outLen = 0;
  outFreqKhz = 0;
  if (!ready || slot >= IR_SAVED_MAX || !outRaw) return false;
  char key[8];
  slotKey(slot, key, sizeof(key));
  if (!preferences.isKey(key)) return false;

  const size_t expectedLen = preferences.getBytesLength(key);
  if (expectedLen < IR_RAW_BLOB_HEADER_SIZE || expectedLen > sizeof(slotIoBuf)) return false;
  const size_t size = preferences.getBytes(key, slotIoBuf, expectedLen);
  if (size != expectedLen) return false;

  SavedIRSignal meta{};
  if (!parseRawSignalBlob(slotIoBuf, size, meta, outRaw, maxLen)) return false;
  outLen = meta.rawLength;
  outFreqKhz = meta.rawFreqKhz;
  return true;
}

bool StorageHandler::saveSlot(size_t slot, const SavedIRSignal& signal, const uint16_t* rawData) {
  if (!ready || slot >= IR_SAVED_MAX || !signal.valid()) return false;
  char key[8];
  slotKey(slot, key, sizeof(key));

  if (signal.isRaw()) {
    const size_t size = encodeRawSignalBlob(signal, rawData, slotIoBuf, sizeof(slotIoBuf));
    if (!size || preferences.putBytes(key, slotIoBuf, size) != size) return false;
    return preferences.getBytesLength(key) == size &&
           preferences.getBytes(key, slotConfirmBuf, size) == size &&
           memcmp(slotIoBuf, slotConfirmBuf, size) == 0;
  }

  char hexBuf[20];
  if (!formatHexValue(signal.value, hexBuf, sizeof(hexBuf))) return false;

  JsonDocument doc;
  doc["n"] = signal.name;
  doc["p"] = signal.protocol->name;
  doc["v"] = hexBuf;
  doc["b"] = signal.bits;

  char bytes[SIGNAL_RECORD_MAX];
  const size_t size = measureJson(doc);
  if (doc.overflowed() || size >= sizeof(bytes) ||
      serializeJson(doc, bytes, sizeof(bytes)) != size ||
      preferences.putBytes(key, bytes, size) != size) {
    return false;
  }
  char confirmed[SIGNAL_RECORD_MAX];
  return preferences.getBytes(key, confirmed, sizeof(confirmed)) == size &&
         memcmp(bytes, confirmed, size) == 0;
}

bool StorageHandler::removeSlot(size_t slot) {
  if (!ready || slot >= IR_SAVED_MAX) return false;
  char key[8];
  slotKey(slot, key, sizeof(key));
  return !preferences.isKey(key) ||
         (preferences.remove(key) && !preferences.isKey(key));
}
