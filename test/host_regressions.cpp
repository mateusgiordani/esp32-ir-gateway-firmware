#include "request_json.h"
#include "send_body.h"
#include "lan_policy.h"
#include "ir_store.h"
#include "panel_security.h"
#include "usb_commands.h"

#include <cstdlib>
#include <iostream>
#include <cstdio>

namespace {
int checks = 0;

void check(bool ok, const char* description) {
  ++checks;
  if (!ok) {
    std::cerr << "FAIL: " << description << '\n';
    std::exit(1);
  }
}

bool parse(const char* json, IRCommand& command) {
  return readCommand(json, strlen(json), command);
}

bool wifi(const char* json) {
  JsonDocument document;
  JsonString ssid, password;
  return readObject(document, json, strlen(json)) && readWifi(document, ssid, password);
}

void append(SendBody& body, const char* text, size_t length, size_t offset, size_t total) {
  body.append(reinterpret_cast<const uint8_t*>(text), length, offset, total);
}

class MemoryPersistence : public SignalPersistence {
public:
  SavedIRSignal data[IR_SAVED_MAX]{};
  uint16_t rawBufs[IR_SAVED_MAX][IR_RAW_MAX_LEN]{};
  uint16_t rawLens[IR_SAVED_MAX]{};
  uint16_t rawFreqs[IR_SAVED_MAX]{};
  bool present[IR_SAVED_MAX]{};
  bool failSave = false;
  bool failRemove = false;

  bool loadSlot(size_t slot, SavedIRSignal& out) override {
    if (slot >= IR_SAVED_MAX || !present[slot]) return false;
    out = data[slot];
    return true;
  }

  bool loadSlotRaw(size_t slot, uint16_t* outRaw, size_t maxLen,
                   uint16_t& outLen, uint16_t& outFreqKhz) override {
    if (slot >= IR_SAVED_MAX || !present[slot] || !data[slot].isRaw() || !outRaw ||
        rawLens[slot] > maxLen) {
      return false;
    }
    memcpy(outRaw, rawBufs[slot], rawLens[slot] * sizeof(uint16_t));
    outLen = rawLens[slot];
    outFreqKhz = rawFreqs[slot];
    return true;
  }

  bool saveSlot(size_t slot, const SavedIRSignal& signal, const uint16_t* rawData) override {
    if (failSave || slot >= IR_SAVED_MAX) return false;
    if (signal.isRaw()) {
      uint8_t blob[IR_RAW_BLOB_MAX]{};
      const size_t encoded = encodeRawSignalBlob(signal, rawData, blob, sizeof(blob));
      if (!encoded) return false;
      SavedIRSignal roundTripMeta{};
      uint16_t roundTripRaw[IR_RAW_MAX_LEN]{};
      if (!parseRawSignalBlob(blob, encoded, roundTripMeta, roundTripRaw, IR_RAW_MAX_LEN)) {
        return false;
      }
      data[slot] = roundTripMeta;
      memcpy(rawBufs[slot], roundTripRaw, roundTripMeta.rawLength * sizeof(uint16_t));
      rawLens[slot] = roundTripMeta.rawLength;
      rawFreqs[slot] = roundTripMeta.rawFreqKhz;
      present[slot] = true;
      return true;
    }
    data[slot] = signal;
    rawLens[slot] = 0;
    rawFreqs[slot] = 0;
    present[slot] = true;
    return true;
  }

  bool removeSlot(size_t slot) override {
    if (failRemove || slot >= IR_SAVED_MAX) return false;
    present[slot] = false;
    data[slot] = {};
    rawLens[slot] = 0;
    rawFreqs[slot] = 0;
    return true;
  }
};

void seqGenHex32(char* out32Hex, void* ctx) {
  unsigned* counter = static_cast<unsigned*>(ctx);
  ++(*counter);
  snprintf(out32Hex, 33, "%032x", *counter);
}

void checkLanPolicy() {
  TrustedSubnets trusted;
  constexpr auto gateway = ipv4(10, 23, 4, 1);
  constexpr auto mask = ipv4(255, 255, 255, 0);
  constexpr auto sameSubnet = ipv4(10, 23, 4, 30);
  constexpr auto routed = ipv4(172, 21, 6, 14);
  constexpr auto denied = ipv4(172, 21, 7, 14);
  check(trusted.allows(sameSubnet, gateway, mask), "direct peer works without an allowlist");
  check(!trusted.allows(routed, gateway, mask), "routed peer denied by default");
  const char* list = "172.21.6.0/24,10.60.3.7/32";
  check(parseTrustedSubnets(list, strlen(list), trusted), "two private CIDRs accepted");
  check(trusted.allows(routed, gateway, mask), "configured routed peer accepted");
  check(trusted.allows(ipv4(10, 60, 3, 7), gateway, mask), "single configured host accepted");
  check(!trusted.allows(ipv4(10, 60, 3, 8), gateway, mask), "neighbor of /32 denied");
  check(!trusted.allows(denied, gateway, mask), "neighboring routed subnet denied");
  check(!trusted.allows(routed, gateway, 0), "invalid station mask denies access");
  check(!trusted.allows(0, gateway, mask), "unspecified source denied");

  constexpr const char* invalidCidrs[] = {
      "", "0.0.0.0/0", "10.0.0.0/7", "172.16.0.0/11", "192.168.0.0/15",
      "172.32.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
      "224.0.0.0/4", "203.0.113.0/24", "10.23.4.2/24", "10.23.4.0/33",
      "10.256.4.0/24", "010.23.4.0/24", "10.23.4.0/+24", "10.23.4.0/024",
      "10.23.4.0/24 ", "10.23.4.0/24,", "10.23.4.0", "2001:db8::/32",
      "10.1.0.0/16,10.2.0.0/16,10.3.0.0/16,10.4.0.0/16,10.5.0.0/16",
  };
  for (const char* cidr : invalidCidrs) {
    check(!parseTrustedSubnets(cidr, strlen(cidr), trusted), cidr);
  }
  check(trusted.count == 2 && trusted.allows(routed, gateway, mask),
        "failed replacement leaves the previous policy intact");
  const char* boundaries = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,172.31.6.0/24";
  check(parseTrustedSubnets(boundaries, strlen(boundaries), trusted) &&
        trusted.count == TrustedSubnets::capacity &&
        trusted.allows(ipv4(172, 31, 255, 254), gateway, mask) &&
        !trusted.allows(ipv4(172, 32, 0, 1), gateway, mask), "private range boundary");
  check(!trusted.allows(routed, gateway, 0), "station still required with maximum allowlist");
  check(parseTrustedSubnets(list, strlen(list), trusted), "reload the test policy");

  auto status = [&](uint32_t peer, bool origin, const char* header) {
    return apiAccessStatus(trusted.allows(peer, gateway, mask), origin, header, strlen(header),
                           "test-secret", 11);
  };
  check(status(routed, false, "Bearer test-secret") == 200, "valid token on trusted route");
  check(status(routed, false, "") == 401, "missing token on trusted route");
  check(status(routed, false, "Bearer wrong") == 401, "wrong token on trusted route");
  check(status(routed, true, "Bearer test-secret") == 403, "Origin rejected with valid token");
  check(status(denied, false, "Bearer test-secret") == 403, "denied route with valid token");
  check(status(sameSubnet, false, "Bearer test-secret") == 200, "original LAN client allowed");
  trusted = {};
  check(status(routed, false, "Bearer test-secret") == 403, "revoked route denied");
}

void checkSignalStore() {
  check(validSignalName("TV Power", 8), "valid signal name with inner space");
  check(validSignalName("1234567890123456", 16), "16-char max signal name accepted");
  check(!validSignalName("", 0), "empty signal name rejected");
  check(!validSignalName("12345678901234567", 17), "17-char signal name rejected");
  check(!validSignalName(" TV", 3), "leading space rejected");
  check(!validSignalName("TV ", 3), "trailing space rejected");
  check(!validSignalName("TV\n1", 4), "control char in signal name rejected");
  check(sameNameIgnoreCase("TV Power", 8, "tv power", 8), "case-insensitive signal name match");

  char hexBuf[20];
  check(formatHexValue(0, hexBuf, sizeof(hexBuf)) == 1 && strcmp(hexBuf, "0") == 0, "formatHex 0");
  check(formatHexValue(0x20df10efULL, hexBuf, sizeof(hexBuf)) == 8 &&
        strcmp(hexBuf, "20DF10EF") == 0, "formatHex 32-bit");
  check(formatHexValue(0xffffffffffffULL, hexBuf, sizeof(hexBuf)) == 12 &&
        strcmp(hexBuf, "FFFFFFFFFFFF") == 0, "formatHex 48-bit");

  MemoryPersistence mem;
  IRSignalStore store;
  store.bind(&mem);
  store.reload();
  check(store.count() == 0, "fresh signal store is empty");

  check(store.save("TV Power", 8, PROTOCOLS[0], 0x20DF10EFULL, 32, false) ==
        SaveSignalResult::Saved, "save first signal");
  check(store.save("tv power", 8, PROTOCOLS[0], 0x11223344ULL, 32, false) ==
        SaveSignalResult::DuplicateName, "duplicate signal name rejected case-insensitively");
  check(store.save("tv power", 8, PROTOCOLS[0], 0x11223344ULL, 32, true) ==
        SaveSignalResult::Updated, "overwrite updates existing signal");
  SavedIRSignal found{};
  check(store.find("TV POWER", 8, found) && found.value == 0x11223344ULL,
        "updated signal value persisted");
  check(store.save("BadBits", 7, PROTOCOLS[0], 0x1, 16, false) ==
        SaveSignalResult::InvalidSignal, "incompatible bits rejected in store");
  check(store.save("BadVal", 6, PROTOCOLS[2], 0x1000, 12, false) ==
        SaveSignalResult::InvalidSignal, "value exceeding bits rejected in store");

  for (size_t i = 1; i < IR_SAVED_MAX; ++i) {
    char nm[16];
    snprintf(nm, sizeof(nm), "Cmd_%u", static_cast<unsigned>(i));
    check(store.save(nm, strlen(nm), PROTOCOLS[0], i, 32, false) == SaveSignalResult::Saved,
          "fill store up to 16 entries");
  }
  check(store.count() == IR_SAVED_MAX, "store reaches exact max capacity 16");
  check(store.save("Overflow17", 10, PROTOCOLS[0], 99, 32, false) == SaveSignalResult::Full,
        "17th signal rejected when full");

  mem.failRemove = true;
  check(store.remove("Cmd_1", 5) == DeleteSignalResult::StorageError,
        "storage error on remove preserves state");
  check(store.count() == IR_SAVED_MAX, "count intact after failed remove");
  mem.failRemove = false;

  check(store.remove("Cmd_1", 5) == DeleteSignalResult::Deleted, "delete existing signal");
  check(store.remove("Cmd_1", 5) == DeleteSignalResult::NotFound, "delete missing returns NotFound");
  check(store.count() == IR_SAVED_MAX - 1, "count decremented after delete");

  mem.failSave = true;
  check(store.save("RetrySlot", 9, PROTOCOLS[2], 0xA90, 12, false) ==
        SaveSignalResult::StorageError, "storage error on save does not corrupt store");
  check(store.count() == IR_SAVED_MAX - 1, "count intact after failed save");
  mem.failSave = false;

  check(store.save("RetrySlot", 9, PROTOCOLS[2], 0xA90, 12, false) == SaveSignalResult::Saved,
        "freed slot reused after delete");

  IRSignalStore reloaded;
  reloaded.bind(&mem);
  reloaded.reload();
  check(reloaded.count() == IR_SAVED_MAX, "reloaded store recovers all persisted signals");
  check(reloaded.find("RetrySlot", 9, found) && found.bits == 12 && found.value == 0xA90,
        "reloaded signal retains protocol, value, and bits");

  // RAW binary blob codec, bounds, and coexistence with legacy decoded entries
  uint16_t acRaw[IR_RAW_MAX_LEN]{};
  for (uint16_t i = 0; i < IR_RAW_MAX_LEN; ++i) {
    acRaw[i] = static_cast<uint16_t>(450 + ((i % 2) ? 1200 : 0));
  }
  SavedIRSignal rawMeta{};
  memcpy(rawMeta.name, "AC 22C", 6);
  rawMeta.kind = SignalKind::Raw;
  rawMeta.rawLength = IR_RAW_MAX_LEN;
  rawMeta.rawFreqKhz = IR_RAW_CARRIER_KHZ;
  uint8_t blob[IR_RAW_BLOB_MAX]{};
  const size_t blobLen = encodeRawSignalBlob(rawMeta, acRaw, blob, sizeof(blob));
  check(blobLen == IR_RAW_BLOB_HEADER_SIZE + 6 + IR_RAW_MAX_LEN * 2,
        "max-length 448-pulse RAW blob encodes cleanly");
  SavedIRSignal parsedMeta{};
  uint16_t parsedRaw[IR_RAW_MAX_LEN]{};
  check(parseRawSignalBlob(blob, blobLen, parsedMeta, parsedRaw, IR_RAW_MAX_LEN) &&
        parsedMeta.isRaw() && strcmp(parsedMeta.name, "AC 22C") == 0 &&
        parsedMeta.rawLength == IR_RAW_MAX_LEN && parsedMeta.rawFreqKhz == 38 &&
        parsedRaw[0] == 450 && parsedRaw[IR_RAW_MAX_LEN - 1] == 1650,
        "max-length RAW blob round-trips identically");
  check(!parseRawSignalBlob(blob, blobLen - 1, parsedMeta, parsedRaw, IR_RAW_MAX_LEN),
        "truncated RAW blob rejected");
  blob[0] = '{';
  check(!parseRawSignalBlob(blob, blobLen, parsedMeta), "JSON magic rejected by RAW blob parser");
  blob[0] = 'I';
  blob[5] = 56;
  check(!parseRawSignalBlob(blob, blobLen, parsedMeta), "non-38kHz RAW blob rejected");
  acRaw[10] = 0;
  check(encodeRawSignalBlob(rawMeta, acRaw, blob, sizeof(blob)) == 0,
        "zero-duration pulse rejected by RAW encoder");
  acRaw[10] = 500;

  // Store RAW alongside existing decoded commands, test overwrite, reload, and limits
  check(reloaded.remove("Cmd_2", 5) == DeleteSignalResult::Deleted, "free one slot for RAW test");
  check(reloaded.saveRaw("TooLong", 7, acRaw, IR_RAW_MAX_LEN + 1, 38, false) ==
        SaveSignalResult::PayloadTooLarge, "RAW pulse count above IR_RAW_MAX_LEN rejected");
  check(reloaded.saveRaw("TooShort", 8, acRaw, IR_RAW_MIN_LEN - 1, 38, false) ==
        SaveSignalResult::InvalidSignal, "RAW pulse count below IR_RAW_MIN_LEN rejected");
  check(reloaded.saveRaw("AC 22C", 6, acRaw, 220, 38, false) == SaveSignalResult::Saved,
        "long 220-pulse RAW AC signal saved alongside decoded commands");
  check(reloaded.saveRaw("ac 22c", 6, acRaw, 300, 38, false) == SaveSignalResult::DuplicateName,
        "duplicate RAW signal name rejected case-insensitively");
  check(reloaded.saveRaw("ac 22c", 6, acRaw, 300, 38, true) == SaveSignalResult::Updated,
        "RAW signal overwrite succeeds");

  IRSignalStore reloadedMixed;
  reloadedMixed.bind(&mem);
  reloadedMixed.reload();
  SavedIRSignal loadedDecoded{}, loadedRaw{};
  uint16_t rawOut[IR_RAW_MAX_LEN]{};
  check(reloadedMixed.find("RetrySlot", 9, loadedDecoded) && !loadedDecoded.isRaw() &&
        loadedDecoded.bits == 12 && loadedDecoded.value == 0xA90,
        "legacy decoded entry coexists intact after reload");
  check(reloadedMixed.loadRaw("AC 22C", 6, loadedRaw, rawOut, IR_RAW_MAX_LEN) &&
        loadedRaw.isRaw() && loadedRaw.rawLength == 300 && loadedRaw.rawFreqKhz == 38 &&
        rawOut[0] == 450 && rawOut[299] == 1650,
        "RAW entry coexists and loads exact timings after reload");
}

void checkPanelSecurityAndSessions() {
  check(validAdminPassword("12345678", 8), "8-char admin password accepted");
  check(!validAdminPassword("1234567", 7), "7-char admin password rejected");
  check(!validAdminPassword("bad\npass!", 9), "control char in admin password rejected");

  char cookieOut[40]{};
  const char* cookieHdr = "foo=1; ir_sid=0123456789abcdef0123456789abcdef; bar=2";
  check(extractCookieValue(cookieHdr, strlen(cookieHdr), "ir_sid", cookieOut, sizeof(cookieOut)) &&
        strcmp(cookieOut, "0123456789abcdef0123456789abcdef") == 0,
        "extractCookieValue parses middle cookie");
  check(!extractCookieValue("other=abc", 9, "ir_sid", cookieOut, sizeof(cookieOut)),
        "extractCookieValue rejects missing cookie");

  const char* ip = "192.168.1.50";
  const char* mdns = "esp32ir-12345678.local";
  check(validPanelOriginAndFetch(ip, strlen(ip), ip, strlen(ip), mdns, strlen(mdns),
                                 true, "http://192.168.1.50", 19, true, "same-origin", 11),
        "same-origin IP request accepted");
  check(validPanelOriginAndFetch("esp32ir-12345678.local:80", 25, ip, strlen(ip), mdns, strlen(mdns),
                                 true, "http://esp32ir-12345678.local:80", 32, true, "none", 4),
        "same-origin mDNS:80 accepted");
  check(!validPanelOriginAndFetch("esp32ir-12345678.local.", 23, ip, strlen(ip), mdns, strlen(mdns),
                                  false, "", 0, false, "", 0),
        "trailing dot host rejected");
  check(!validPanelOriginAndFetch(ip, strlen(ip), ip, strlen(ip), mdns, strlen(mdns),
                                  true, "http://evil.example", 19, true, "same-origin", 11),
        "cross-origin Origin header rejected");
  check(!validPanelOriginAndFetch(ip, strlen(ip), ip, strlen(ip), mdns, strlen(mdns),
                                  false, "", 0, true, "cross-site", 10),
        "Sec-Fetch-Site cross-site rejected");

  PanelSessionManager mgr;
  unsigned genCounter = 0;
  bool created = false;
  PanelSession* s1 = mgr.ensure("", 0, 1000, seqGenHex32, &genCounter, created);
  check(created && s1 != nullptr && !s1->authenticated, "new anonymous session created");

  // Explicit no-password mode (trusted LAN only + CSRF on mutations)
  check(panelAccessStatus(true, true, false, false, false, true, s1, "", 0) == 200,
        "no-password GET allowed on trusted LAN");
  check(panelAccessStatus(false, true, false, false, false, true, s1, "", 0) == 403,
        "no-password GET denied off trusted LAN");
  check(panelAccessStatus(true, true, false, true, false, true, s1, "", 0) == 403,
        "no-password POST without CSRF denied");
  check(panelAccessStatus(true, true, false, true, false, true, s1, s1->csrf, 32) == 200,
        "no-password POST with valid session+CSRF allowed");
  // Strict Bearer isolation on panel routes
  check(panelAccessStatus(true, true, true, false, false, false, s1, "", 0) == 403,
        "Authorization header rejected on panel even in no-password mode");
  check(panelAccessStatus(true, true, true, true, true, true, s1, s1->csrf, 32) == 403,
        "Authorization header rejected on authenticated panel mutation");

  // Login enabled mode
  check(panelAccessStatus(true, true, false, false, true, false, s1, "", 0) == 200,
        "bootstrap state GET allowed before login");
  check(panelAccessStatus(true, true, false, false, true, true, s1, "", 0) == 401,
        "protected panel route returns 401 before login");
  check(panelAccessStatus(true, true, false, true, true, false, s1, s1->csrf, 32) == 200,
        "login POST allowed with pre-auth CSRF token");

  char oldSid[33];
  memcpy(oldSid, s1->sid, 33);
  PanelSession* authed = mgr.rotateAndAuthenticate(oldSid, 32, 2000, seqGenHex32, &genCounter);
  check(authed && authed->authenticated && strcmp(authed->sid, oldSid) != 0,
        "login rotates sid and marks authenticated");
  check(mgr.find(oldSid, 32, 2100) == nullptr, "old pre-auth sid invalidated after login");
  check(panelAccessStatus(true, true, false, true, true, true, authed, authed->csrf, 32) == 200,
        "authenticated panel POST with valid CSRF allowed");
  check(panelAccessStatus(true, true, false, true, true, true, authed, "wrong", 5) == 403,
        "authenticated panel POST with bad CSRF rejected");

  // Session expiration
  check(mgr.find(authed->sid, 32, 2000 + SESSION_TIMEOUT_MS + 1) == nullptr,
        "idle session expires after SESSION_TIMEOUT_MS");

  // Eviction priority: anonymous GET flood must NEVER evict an active authenticated admin session
  PanelSessionManager evictMgr;
  unsigned evictGen = 100;
  PanelSession* adminSess = evictMgr.rotateAndAuthenticate("", 0, 5000, seqGenHex32, &evictGen);
  char adminSid[33];
  memcpy(adminSid, adminSess->sid, 33);
  for (size_t i = 0; i < SESSION_MAX_COUNT * 2; ++i) {
    bool c = false;
    PanelSession* anon = evictMgr.ensure("", 0, 5000 + static_cast<unsigned long>(i + 1) * 10,
                                         seqGenHex32, &evictGen, c);
    check(c && anon != nullptr && !anon->authenticated, "anonymous session allocated");
  }
  PanelSession* stillAdmin = evictMgr.find(adminSid, 32, 6000);
  check(stillAdmin != nullptr && stillAdmin->authenticated,
        "authenticated admin session survives anonymous session flood");

  // Fail-closed NVS admin_auth blob validation and panelAccessStatus
  AdminAuthRecord rec{};
  rec.enabled = true;
  for (size_t i = 0; i < ADMIN_SALT_LEN; ++i) rec.salt[i] = static_cast<uint8_t>(i + 1);
  for (size_t i = 0; i < ADMIN_HASH_LEN; ++i) rec.hash[i] = static_cast<uint8_t>(i + 0x40);
  uint8_t blob[ADMIN_RECORD_SIZE]{};
  encodeAdminAuthBlob(rec, blob);
  AdminAuthRecord decoded{};
  check(parseAdminAuthBlob(blob, sizeof(blob), decoded) && decoded.enabled &&
        sameBytes(decoded.salt, rec.salt, ADMIN_SALT_LEN) &&
        sameBytes(decoded.hash, rec.hash, ADMIN_HASH_LEN),
        "valid admin_auth blob round-trips");
  check(!parseAdminAuthBlob(blob, sizeof(blob) - 1, decoded), "truncated admin_auth blob rejected");
  blob[0] = 99;
  check(!parseAdminAuthBlob(blob, sizeof(blob), decoded), "unknown version byte rejected");
  blob[0] = ADMIN_RECORD_VERSION;
  blob[1] = 2;
  check(!parseAdminAuthBlob(blob, sizeof(blob), decoded), "invalid enabled flag byte rejected");
  check(panelAccessStatus(true, true, false, true, false, true, stillAdmin, stillAdmin->csrf, 32,
                          true) == 503,
        "corrupted NVS auth fails closed (503) on mutations");
  check(panelAccessStatus(true, true, false, false, false, true, stillAdmin, "", 0, true) == 503,
        "corrupted NVS auth fails closed (503) on protected reads");
  check(panelAccessStatus(true, true, false, false, false, false, nullptr, "", 0, true) == 200,
        "corrupted NVS auth still allows unauthenticated bootstrap state read");

  // Rate limiter progressive backoff isolated per peer IP
  LoginRateLimiter rl;
  constexpr uint32_t peerA = ipv4(192, 168, 1, 10);
  constexpr uint32_t peerB = ipv4(192, 168, 1, 20);
  check(rl.retryAfterSeconds(peerA, 1000) == 0, "rate limiter starts open");
  rl.recordFailure(peerA, 1000);
  check(rl.retryAfterSeconds(peerA, 1000) == 2, "1st fail peerA -> 2s backoff");
  check(rl.retryAfterSeconds(peerB, 1000) == 0, "peerA backoff does not block peerB");
  check(rl.retryAfterSeconds(peerA, 3000) == 0, "1st backoff expires after 2s");
  rl.recordFailure(peerA, 3000);
  check(rl.retryAfterSeconds(peerA, 3000) == 4, "2nd fail -> 4s backoff");
  rl.recordFailure(peerA, 7000);
  check(rl.retryAfterSeconds(peerA, 7000) == 8, "3rd fail -> 8s backoff");
  rl.recordFailure(peerA, 15000);
  check(rl.retryAfterSeconds(peerA, 15000) == 16, "4th fail -> 16s backoff");
  rl.recordFailure(peerA, 31000);
  check(rl.retryAfterSeconds(peerA, 31000) == 30, "5th fail -> 30s capped backoff");
  rl.recordFailure(peerB, 31000);
  check(rl.retryAfterSeconds(peerB, 31000) == 2, "peerB has independent 1st fail backoff");
  rl.recordSuccess(peerA);
  check(rl.retryAfterSeconds(peerA, 31000) == 0 && rl.failureCount(peerA) == 0 &&
        rl.retryAfterSeconds(peerB, 31000) == 2,
        "successful login clears only peerA");
  rl.resetAll();
  check(rl.retryAfterSeconds(peerB, 31000) == 0 && rl.failureCount(peerB) == 0,
        "resetAll clears all peers");
}

void checkPanelJsonAndUsbCommands() {
  SaveSignalRequest sreq{};
  const char* capSave = R"({"name":"TV Power","from_capture":true,"overwrite":true})";
  check(readSaveSignalRequest(capSave, strlen(capSave), sreq) &&
        sreq.fromCapture && sreq.overwrite && strcmp(sreq.name, "TV Power") == 0,
        "parse save from capture JSON");
  const char* dirSave = R"({"name":"Som","protocol":"SONY","value":"0xA90","bits":12})";
  check(readSaveSignalRequest(dirSave, strlen(dirSave), sreq) &&
        !sreq.fromCapture && sreq.command.bits == 12 && sreq.command.value == 0xA90,
        "parse direct signal save JSON");
  const char* badSave = R"({"name":"12345678901234567","from_capture":true})";
  check(!readSaveSignalRequest(badSave, strlen(badSave), sreq), "reject 17-char name in JSON");

  AuthConfigRequest areq{};
  const char* setPwd = R"({"action":"set","new_password":"Password123"})";
  check(readAuthConfigRequest(setPwd, strlen(setPwd), areq) &&
        !areq.disable && areq.hasNew && !areq.hasCurrent, "parse initial admin password set");
  const char* disPwd = R"({"action":"disable","current_password":"Password123"})";
  check(readAuthConfigRequest(disPwd, strlen(disPwd), areq) &&
        areq.disable && areq.hasCurrent, "parse admin password disable");
  const char* shortPwd = R"({"action":"set","new_password":"short"})";
  check(!readAuthConfigRequest(shortPwd, strlen(shortPwd), areq), "reject short admin password");

  check(readConfirmObject(R"({"confirm":true})", 16), "confirm true accepted");
  check(!readConfirmObject(R"({"confirm":false})", 17), "confirm false rejected");

  // USB serial command parser
  check(parseUsbCommand("help", 4, false).kind == UsbCommandKind::Help, "usb help");
  check(parseUsbCommand("menu", 4, true).kind == UsbCommandKind::Help, "usb menu");
  check(parseUsbCommand("status", 6, false).kind == UsbCommandKind::Status, "usb status");
  check(parseUsbCommand("pair", 4, false).kind == UsbCommandKind::Pair, "usb pair");
  check(parseUsbCommand("rotate", 6, false).kind == UsbCommandKind::Rotate, "usb rotate");
  auto lanCmd = parseUsbCommand("lan 10.0.0.0/24", 15, false);
  check(lanCmd.kind == UsbCommandKind::Lan && lanCmd.argLen == 11, "usb lan");
  auto wifiSet = parseUsbCommand(R"(wifi set {"ssid":"A","password":""})", 34, false);
  check(wifiSet.kind == UsbCommandKind::WifiSetJson && wifiSet.arg[0] == '{', "usb wifi set in STA");
  check(parseUsbCommand(R"({"ssid":"A","password":""})", 25, true).kind ==
        UsbCommandKind::WifiSetJson, "raw JSON wifi accepted in AP mode");
  check(parseUsbCommand(R"({"ssid":"A","password":""})", 25, false).kind ==
        UsbCommandKind::Unknown, "raw JSON wifi ignored in STA mode");
  check(parseUsbCommand("wifi ap", 7, false).kind == UsbCommandKind::WifiApRecovery, "usb wifi ap");
  check(parseUsbCommand("wifi clear", 10, false).kind == UsbCommandKind::WifiClear, "usb wifi clear");
  check(parseUsbCommand("admin status", 12, false).kind == UsbCommandKind::AdminStatus,
        "usb admin status");
  auto adminSet = parseUsbCommand("admin set Secret1234", 20, false);
  check(adminSet.kind == UsbCommandKind::AdminSet && adminSet.argLen == 10, "usb admin set");
  check(parseUsbCommand("admin reset", 11, false).kind == UsbCommandKind::AdminOff, "usb admin reset");
  check(parseUsbCommand("admin off", 9, false).kind == UsbCommandKind::AdminOff, "usb admin off");
  check(parseUsbCommand("ir learn", 8, false).kind == UsbCommandKind::IrLearn, "usb ir learn");
  check(parseUsbCommand("ir last", 7, false).kind == UsbCommandKind::IrLast, "usb ir last");
  check(parseUsbCommand("ir list", 7, false).kind == UsbCommandKind::IrList, "usb ir list");
  auto irSave = parseUsbCommand("ir save TV Power", 16, false);
  check(irSave.kind == UsbCommandKind::IrSaveCapture && !irSave.invalidArgs &&
        strcmp(irSave.name, "TV Power") == 0, "usb ir save with space");
  auto irSaveBad = parseUsbCommand("ir save 12345678901234567", 25, false);
  check(irSaveBad.kind == UsbCommandKind::IrSaveCapture && irSaveBad.invalidArgs,
        "usb ir save rejects >16 chars");
  auto irAdd = parseUsbCommand("ir add NEC 20DF10EF 32 TV Power", 31, false);
  check(irAdd.kind == UsbCommandKind::IrAddSignal && !irAdd.invalidArgs &&
        irAdd.irCommand.bits == 32 && irAdd.irCommand.value == 0x20DF10EFULL &&
        strcmp(irAdd.name, "TV Power") == 0, "usb ir add");
  auto irSend = parseUsbCommand("ir send TV Power", 16, false);
  check(irSend.kind == UsbCommandKind::IrSendSaved && !irSend.invalidArgs &&
        strcmp(irSend.name, "TV Power") == 0, "usb ir send");
  auto irRaw = parseUsbCommand("ir raw SONY 0xA90 12", 20, false);
  check(irRaw.kind == UsbCommandKind::IrSendRaw && !irRaw.invalidArgs &&
        irRaw.irCommand.bits == 12 && irRaw.irCommand.value == 0xA90, "usb ir raw");
  auto irRawBad = parseUsbCommand("ir raw NEC 1 16", 15, false);
  check(irRawBad.kind == UsbCommandKind::IrSendRaw && irRawBad.invalidArgs,
        "usb ir raw rejects incompatible bits");
  auto irDel = parseUsbCommand("ir del TV Power", 15, false);
  check(irDel.kind == UsbCommandKind::IrDelete && !irDel.invalidArgs &&
        strcmp(irDel.name, "TV Power") == 0, "usb ir del");
}
}

int main() {
  checkLanPolicy();
  checkSignalStore();
  checkPanelSecurityAndSessions();
  checkPanelJsonAndUsbCommands();

  IRCommand command{};
  check(parse(R"({"protocol":"NEC","value":"0x00aBCDef","bits":32})", command),
        "prefix and both hex cases");
  check(command.value == 0x00abcdef && command.bits == 32, "numeric decode");
  check(parse("{\"protocol\":\"NEC\",\"value\":\"0\",\"bits\":32} \r\n\t", command),
        "zero payload and trailing whitespace");
  check(command.value == 0, "zero survives parsing");
  check(parse(R"({"protocol":"PANASONIC","value":"FFFFFFFFFFFF","bits":48})", command),
        "text value above 32 bits");
  check(command.value == 0xffffffffffffULL, "48-bit value survives parsing");

  const char* invalid[] = {
      "",
      " ",
      "{}",
      "[]",
      R"({"protocol":"nec","value":"1","bits":32})",
      R"({"protocol":"NEC\u0000x","value":"1","bits":32})",
      R"({"protocol":"DAIKIN","value":"1","bits":32})",
      R"({"protocol":"NEC","value":"1"})",
      R"({"protocol":"NEC","value":"1","bits":0})",
      R"({"protocol":"NEC","value":"1","bits":-1})",
      R"({"protocol":"NEC","value":"1","bits":16})",
      R"({"protocol":"NEC","value":"1","bits":32.0})",
      R"({"protocol":"NEC","value":"1","bits":"32"})",
      R"({"protocol":"NEC","value":"1","bits":true})",
      R"({"protocol":"NEC","value":"1","bits":4294967328})",
      R"({"protocol":"NEC","value":1,"bits":32})",
      R"({"protocol":"NEC","value":"12xyz","bits":32})",
      R"({"protocol":"NEC","value":"12\u0000abc","bits":32})",
      R"({"protocol":"NEC","value":"+12","bits":32})",
      R"({"protocol":"NEC","value":" 12","bits":32})",
      R"({"protocol":"NEC","value":"12 ","bits":32})",
      R"({"protocol":"NEC","value":"0x","bits":32})",
      R"({"protocol":"NEC","value":"","bits":32})",
      R"({"protocol":"NEC","value":"100000000","bits":32})",
      R"({"protocol":"NEC","value":"00000000000000001","bits":32})",
      R"({"protocol":"NEC","value":"1","bits":32,"repeat":1})",
      R"({"protocol":"NEC","value":"1","bits":32} {"x":1})",
      R"({"protocol":"NEC","value":"1","bits":32}garbage)",
      R"({"protocol":"NEC","value":"1","bits":32)",
  };
  for (const char* json : invalid) check(!parse(json, command), json);

  constexpr char bodyWithNull[] = "{\"protocol\":\"NEC\",\"value\":\"1\",\"bits\":32}\0x";
  check(!readCommand(bodyWithNull, sizeof(bodyWithNull) - 1, command), "raw NUL after JSON");
  check(findProtocol("SONY", 4)->accepts(12), "Sony 12");
  check(findProtocol("SONY", 4)->accepts(15), "Sony 15");
  check(findProtocol("SONY", 4)->accepts(20), "Sony 20");
  check(!findProtocol("SONY", 4)->accepts(13), "Sony rejects 13");
  check(findProtocol("JVC", 3)->accepts(16), "JVC 16");
  check(findProtocol("SAMSUNG", 7)->accepts(32), "Samsung 32");

  uint64_t value = 0;
  check(parseHex("FFFFFFFFFFFFFFFF", 16, 64, value) && value == UINT64_MAX,
        "no overflow at the 64-bit boundary");
  check(!parseHex("0", 1, 65, value), "reject bit width above 64");

  check(wifi(R"({"ssid":"Rede & A+B=1%","password":"a &b+c=d%!"})"),
        "Wi-Fi fields preserve special characters after decoding");
  check(wifi(R"({"ssid":"Rede \"de\" teste","password":""})"), "open Wi-Fi");
  check(wifi(R"({"ssid":"Rede com caf\u00e9","password":"fixture-pass"})"), "UTF-8 SSID");
  check(!wifi(R"({"ssid":"rede\u0000outra","password":"fixture-pass"})"), "reject embedded NUL");
  check(!wifi(R"({"ssid":"","password":""})"), "reject empty SSID");
  check(!wifi(R"({"ssid":"123456789012345678901234567890123","password":""})"),
        "reject 33-byte SSID");
  check(!wifi(R"({"ssid":"x","password":"fixture"})"), "reject short password");
  check(!wifi(R"({"ssid":"x","password":null})"), "reject non-string password");

  char psk[64];
  memset(psk, 'F', sizeof(psk));
  check(validWifi("rede", 4, psk, sizeof(psk)), "64 hexadecimal PSK bytes accepted");
  psk[63] = 'Z';
  check(!validWifi("rede", 4, psk, sizeof(psk)), "reject 64 nonhexadecimal bytes");

  check(sameSecret("abcd", 4, "abcd", 4), "matching secret");
  check(!sameSecret("ab", 2, "abcd", 4), "reject a secret prefix");
  check(!sameSecret("abcD", 4, "abcd", 4), "case sensitive secret");
  check(!sameSecret("", 0, "", 0), "empty expected secret fails closed");

  const char* nec = R"({"protocol":"NEC","value":"1","bits":32})";
  const char* jvc = R"({"protocol":"JVC","value":"2","bits":16})";
  const size_t necSize = strlen(nec);
  const size_t jvcSize = strlen(jvc);
  SendBody first{}, second{}, incomplete{}, oversized{};
  append(first, nec, 5, 0, necSize);
  append(second, jvc, 8, 0, jvcSize);
  check(!first.complete(necSize) && !second.complete(jvcSize), "partial requests cannot execute");
  append(second, jvc + 8, jvcSize - 8, 8, jvcSize);
  append(first, nec + 5, necSize - 5, 5, necSize);
  check(second.complete(jvcSize) && readCommand(second.data, jvcSize, command) &&
        command.value == 2, "second interleaved request retains its own payload");
  check(first.complete(necSize) && readCommand(first.data, necSize, command) &&
        command.value == 1, "first interleaved request retains its own payload");
  append(incomplete, nec + 1, necSize - 1, 1, necSize);
  append(incomplete, nec, necSize, 0, necSize);
  check(!incomplete.complete(necSize), "gap invalidates request");
  append(oversized, nec, necSize, 0, API_SEND_MAX + 1);
  check(!oversized.complete(necSize), "oversized request rejected");

  std::cout << checks << " checks passed\n";
}
