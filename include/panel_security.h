#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "config.h"
#include "gateway_rules.h"

constexpr uint8_t ADMIN_RECORD_VERSION = 1;
constexpr size_t ADMIN_RECORD_SIZE = 2 + ADMIN_SALT_LEN + ADMIN_HASH_LEN;

struct AdminAuthRecord {
  bool enabled = false;
  uint8_t salt[ADMIN_SALT_LEN]{};
  uint8_t hash[ADMIN_HASH_LEN]{};
};

inline bool parseAdminAuthBlob(const uint8_t* bytes, size_t size, AdminAuthRecord& out) {
  out = {};
  if (!bytes || size != ADMIN_RECORD_SIZE) return false;
  if (bytes[0] != ADMIN_RECORD_VERSION) return false;
  if (bytes[1] != 0 && bytes[1] != 1) return false;
  out.enabled = bytes[1] == 1;
  memcpy(out.salt, bytes + 2, ADMIN_SALT_LEN);
  memcpy(out.hash, bytes + 2 + ADMIN_SALT_LEN, ADMIN_HASH_LEN);
  return true;
}

inline void encodeAdminAuthBlob(const AdminAuthRecord& record, uint8_t* outBytes) {
  outBytes[0] = ADMIN_RECORD_VERSION;
  outBytes[1] = record.enabled ? 1 : 0;
  memcpy(outBytes + 2, record.salt, ADMIN_SALT_LEN);
  memcpy(outBytes + 2 + ADMIN_SALT_LEN, record.hash, ADMIN_HASH_LEN);
}

inline bool equalsIgnoreCase(const char* a, size_t aLen, const char* b, size_t bLen) {
  if (aLen != bLen) return false;
  for (size_t i = 0; i < aLen; ++i) {
    char ca = a[i];
    char cb = b[i];
    if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb - 'A' + 'a');
    if (ca != cb) return false;
  }
  return true;
}

inline bool hostMatchesExpected(const char* received, size_t receivedLen,
                                const char* expected, size_t expectedLen) {
  if (!expectedLen) return false;
  if (equalsIgnoreCase(received, receivedLen, expected, expectedLen)) return true;
  if (receivedLen == expectedLen + 3 &&
      equalsIgnoreCase(received, expectedLen, expected, expectedLen) &&
      memcmp(received + expectedLen, ":80", 3) == 0) {
    return true;
  }
  return false;
}

inline bool originMatchesExpected(const char* origin, size_t originLen,
                                  const char* expectedHost, size_t expectedHostLen) {
  if (!expectedHostLen) return false;
  constexpr char scheme[] = "http://";
  constexpr size_t schemeLen = sizeof(scheme) - 1;
  if (originLen < schemeLen || memcmp(origin, scheme, schemeLen) != 0) return false;
  return hostMatchesExpected(origin + schemeLen, originLen - schemeLen,
                             expectedHost, expectedHostLen);
}

inline bool validPanelOriginAndFetch(const char* host, size_t hostLen,
                                     const char* expectedHost1, size_t expectedHost1Len,
                                     const char* expectedHost2, size_t expectedHost2Len,
                                     bool hasOrigin, const char* origin, size_t originLen,
                                     bool hasSecFetchSite, const char* secFetchSite,
                                     size_t secFetchSiteLen) {
  const bool validHost =
      hostMatchesExpected(host, hostLen, expectedHost1, expectedHost1Len) ||
      (expectedHost2Len > 0 &&
       hostMatchesExpected(host, hostLen, expectedHost2, expectedHost2Len));
  if (!validHost) return false;

  if (hasOrigin) {
    const bool validOrigin =
        originMatchesExpected(origin, originLen, expectedHost1, expectedHost1Len) ||
        (expectedHost2Len > 0 &&
         originMatchesExpected(origin, originLen, expectedHost2, expectedHost2Len));
    if (!validOrigin) return false;
  }

  if (hasSecFetchSite) {
    const bool okFetch =
        equalsIgnoreCase(secFetchSite, secFetchSiteLen, "same-origin", 11) ||
        equalsIgnoreCase(secFetchSite, secFetchSiteLen, "none", 4);
    if (!okFetch) return false;
  }
  return true;
}

inline bool extractCookieValue(const char* cookieHeader, size_t headerLen,
                               const char* cookieName, char* out, size_t outCap) {
  if (!cookieHeader || !headerLen || !cookieName || outCap == 0) return false;
  const size_t nameLen = strlen(cookieName);
  size_t pos = 0;
  while (pos < headerLen) {
    while (pos < headerLen && (cookieHeader[pos] == ' ' || cookieHeader[pos] == '\t' ||
                               cookieHeader[pos] == ';')) {
      ++pos;
    }
    const size_t start = pos;
    while (pos < headerLen && cookieHeader[pos] != ';') ++pos;
    size_t end = pos;
    while (end > start && (cookieHeader[end - 1] == ' ' || cookieHeader[end - 1] == '\t')) --end;

    const size_t pairLen = end - start;
    if (pairLen > nameLen + 1 &&
        memcmp(cookieHeader + start, cookieName, nameLen) == 0 &&
        cookieHeader[start + nameLen] == '=') {
      const size_t valStart = start + nameLen + 1;
      const size_t valLen = end - valStart;
      if (valLen == 0 || valLen >= outCap) return false;
      memcpy(out, cookieHeader + valStart, valLen);
      out[valLen] = '\0';
      return true;
    }
  }
  return false;
}

struct PanelSession {
  static constexpr size_t tokenLen = 32;
  char sid[tokenLen + 1]{};
  char csrf[tokenLen + 1]{};
  bool active = false;
  bool authenticated = false;
  unsigned long lastActivityMs = 0;
};

class PanelSessionManager {
public:
  using TokenGenerator = void (*)(char* out32Hex, void* ctx);

  void pruneExpired(unsigned long nowMs) {
    for (auto& entry : entries) {
      if (entry.active && (nowMs - entry.lastActivityMs >= SESSION_TIMEOUT_MS)) {
        entry = {};
      }
    }
  }

  PanelSession* find(const char* sid, size_t sidLen, unsigned long nowMs) {
    pruneExpired(nowMs);
    if (!sid || sidLen != PanelSession::tokenLen) return nullptr;
    for (auto& entry : entries) {
      if (entry.active &&
          sameSecret(sid, sidLen, entry.sid, PanelSession::tokenLen)) {
        entry.lastActivityMs = nowMs;
        return &entry;
      }
    }
    return nullptr;
  }

  PanelSession* ensure(const char* existingSid, size_t existingSidLen,
                       unsigned long nowMs, TokenGenerator generator, void* ctx,
                       bool& created) {
    created = false;
    if (auto* found = find(existingSid, existingSidLen, nowMs)) return found;
    auto& slot = allocateSlot();
    slot = {};
    generator(slot.sid, ctx);
    slot.sid[PanelSession::tokenLen] = '\0';
    generator(slot.csrf, ctx);
    slot.csrf[PanelSession::tokenLen] = '\0';
    slot.active = true;
    slot.authenticated = false;
    slot.lastActivityMs = nowMs;
    created = true;
    return &slot;
  }

  PanelSession* rotateAndAuthenticate(const char* existingSid, size_t existingSidLen,
                                      unsigned long nowMs, TokenGenerator generator,
                                      void* ctx) {
    PanelSession* slot = find(existingSid, existingSidLen, nowMs);
    if (!slot) slot = &allocateSlot();
    *slot = {};
    generator(slot->sid, ctx);
    slot->sid[PanelSession::tokenLen] = '\0';
    generator(slot->csrf, ctx);
    slot->csrf[PanelSession::tokenLen] = '\0';
    slot->active = true;
    slot->authenticated = true;
    slot->lastActivityMs = nowMs;
    return slot;
  }

  void invalidate(const char* sid, size_t sidLen) {
    if (!sid || sidLen != PanelSession::tokenLen) return;
    for (auto& entry : entries) {
      if (entry.active &&
          sameSecret(sid, sidLen, entry.sid, PanelSession::tokenLen)) {
        entry = {};
      }
    }
  }

  void invalidateAll() {
    for (auto& entry : entries) entry = {};
  }

  static bool validCsrf(const PanelSession* session, const char* candidate, size_t len) {
    if (!session || !session->active || !candidate) return false;
    return sameSecret(candidate, len, session->csrf, PanelSession::tokenLen);
  }

private:
  // Prioritize free slots, then evict oldest unauthenticated session before ever evicting
  // an active authenticated admin session.
  PanelSession& allocateSlot() {
    for (size_t i = 0; i < SESSION_MAX_COUNT; ++i) {
      if (!entries[i].active) return entries[i];
    }
    int oldestAnon = -1;
    for (size_t i = 0; i < SESSION_MAX_COUNT; ++i) {
      if (!entries[i].authenticated) {
        if (oldestAnon < 0 || entries[i].lastActivityMs < entries[oldestAnon].lastActivityMs) {
          oldestAnon = static_cast<int>(i);
        }
      }
    }
    if (oldestAnon >= 0) return entries[oldestAnon];

    size_t oldestAuth = 0;
    for (size_t i = 1; i < SESSION_MAX_COUNT; ++i) {
      if (entries[i].lastActivityMs < entries[oldestAuth].lastActivityMs) oldestAuth = i;
    }
    return entries[oldestAuth];
  }

  PanelSession entries[SESSION_MAX_COUNT]{};
};

class LoginRateLimiter {
public:
  unsigned retryAfterSeconds(uint32_t peerIp, unsigned long nowMs) const {
    const PeerBucket* bucket = findBucket(peerIp);
    if (!bucket || !bucket->locked) return 0;
    const unsigned long elapsed = nowMs - bucket->lockStartMs;
    if (elapsed >= bucket->lockDurationMs) return 0;
    const unsigned long remaining = bucket->lockDurationMs - elapsed;
    return static_cast<unsigned>((remaining + 999) / 1000);
  }

  void recordFailure(uint32_t peerIp, unsigned long nowMs) {
    PeerBucket& bucket = ensureBucket(peerIp, nowMs);
    if (bucket.failures < 10) ++bucket.failures;
    unsigned long delayMs = 2000;
    if (bucket.failures == 2) delayMs = 4000;
    else if (bucket.failures == 3) delayMs = 8000;
    else if (bucket.failures == 4) delayMs = 16000;
    else if (bucket.failures >= 5) delayMs = 30000;
    bucket.locked = true;
    bucket.lockStartMs = nowMs;
    bucket.lockDurationMs = delayMs;
    bucket.lastTouchMs = nowMs;
  }

  void recordSuccess(uint32_t peerIp) {
    for (auto& b : buckets) {
      if (b.active && b.peerIp == peerIp) {
        b = {};
        return;
      }
    }
  }

  void resetAll() {
    for (auto& b : buckets) b = {};
  }

  unsigned failureCount(uint32_t peerIp) const {
    const PeerBucket* bucket = findBucket(peerIp);
    return bucket ? bucket->failures : 0;
  }

private:
  struct PeerBucket {
    bool active = false;
    uint32_t peerIp = 0;
    unsigned failures = 0;
    bool locked = false;
    unsigned long lockStartMs = 0;
    unsigned long lockDurationMs = 0;
    unsigned long lastTouchMs = 0;
  };

  const PeerBucket* findBucket(uint32_t peerIp) const {
    for (const auto& b : buckets) {
      if (b.active && b.peerIp == peerIp) return &b;
    }
    return nullptr;
  }

  PeerBucket& ensureBucket(uint32_t peerIp, unsigned long nowMs) {
    for (auto& b : buckets) {
      if (b.active && b.peerIp == peerIp) return b;
    }
    size_t victim = 0;
    for (size_t i = 0; i < LOGIN_LIMITER_MAX_PEERS; ++i) {
      if (!buckets[i].active) {
        buckets[i] = {};
        buckets[i].active = true;
        buckets[i].peerIp = peerIp;
        buckets[i].lastTouchMs = nowMs;
        return buckets[i];
      }
      if (buckets[i].lastTouchMs < buckets[victim].lastTouchMs) victim = i;
    }
    buckets[victim] = {};
    buckets[victim].active = true;
    buckets[victim].peerIp = peerIp;
    buckets[victim].lastTouchMs = nowMs;
    return buckets[victim];
  }

  PeerBucket buckets[LOGIN_LIMITER_MAX_PEERS]{};
};

inline int panelAccessStatus(bool trustedPeer, bool originAndHostValid,
                             bool hasAuthorizationHeader, bool mutating,
                             bool authEnabled, bool requiresAuth,
                             const PanelSession* session,
                             const char* csrfToken, size_t csrfLen,
                             bool authCorrupted = false) {
  if (!trustedPeer || !originAndHostValid || hasAuthorizationHeader) return 403;
  if (authCorrupted && (mutating || requiresAuth)) return 503;
  if (mutating) {
    if (!PanelSessionManager::validCsrf(session, csrfToken, csrfLen)) return 403;
  }
  if (authEnabled && requiresAuth) {
    if (!session || !session->authenticated) return 401;
  }
  return 200;
}
