#pragma once

#include <stddef.h>
#include <stdint.h>
#include "gateway_rules.h"

constexpr uint32_t ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
  return (uint32_t(a) << 24) | (uint32_t(b) << 16) | (uint32_t(c) << 8) | d;
}

struct PrivateSubnet {
  uint32_t network;
  uint32_t mask;

  bool contains(uint32_t address) const { return (address & mask) == network; }
};

struct TrustedSubnets {
  static constexpr size_t capacity = 4;
  static constexpr size_t textLimit = capacity * 19 - 1;
  PrivateSubnet entries[capacity]{};
  size_t count = 0;

  bool allows(uint32_t peer, uint32_t local, uint32_t localMask) const {
    if (!peer || !local || !localMask) return false;
    if ((peer & localMask) == (local & localMask)) return true;
    for (size_t index = 0; index < count; ++index) {
      if (entries[index].contains(peer)) return true;
    }
    return false;
  }
};

inline bool readDecimal(const char*& cursor, const char* end, unsigned limit, unsigned& value) {
  if (cursor == end || *cursor < '0' || *cursor > '9') return false;
  if (*cursor == '0' && cursor + 1 != end && cursor[1] >= '0' && cursor[1] <= '9') return false;
  value = 0;
  do {
    value = value * 10 + unsigned(*cursor++ - '0');
    if (value > limit) return false;
  } while (cursor != end && *cursor >= '0' && *cursor <= '9');
  return true;
}

inline int apiAccessStatus(bool trustedPeer, bool hasOrigin, const char* authorization,
                           size_t length, const char* token, size_t tokenLength) {
  if (!trustedPeer || hasOrigin) return 403;
  constexpr char prefix[] = "Bearer ";
  constexpr size_t prefixLength = sizeof(prefix) - 1;
  if (length < prefixLength || memcmp(authorization, prefix, prefixLength) != 0 ||
      !sameSecret(authorization + prefixLength, length - prefixLength, token, tokenLength)) {
    return 401;
  }
  return 200;
}

inline bool readPrivateSubnet(const char*& cursor, const char* end, PrivateSubnet& subnet) {
  unsigned octets[4];
  for (size_t index = 0; index < 4; ++index) {
    if (!readDecimal(cursor, end, 255, octets[index]) || cursor == end ||
        *cursor++ != (index == 3 ? '/' : '.')) return false;
  }
  unsigned prefix;
  if (!readDecimal(cursor, end, 32, prefix)) return false;
  const bool privateRange = (octets[0] == 10 && prefix >= 8) ||
      (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31 && prefix >= 12) ||
      (octets[0] == 192 && octets[1] == 168 && prefix >= 16);
  if (!privateRange) return false;
  const uint32_t mask = UINT32_MAX << (32 - prefix);
  const uint32_t network = ipv4(octets[0], octets[1], octets[2], octets[3]);
  if ((network & mask) != network) return false;
  subnet = {network, mask};
  return true;
}

inline bool parseTrustedSubnets(const char* text, size_t length, TrustedSubnets& result) {
  if (!length || length > TrustedSubnets::textLimit) return false;
  TrustedSubnets parsed;
  const char* cursor = text;
  const char* end = text + length;
  for (;;) {
    if (parsed.count == TrustedSubnets::capacity ||
        !readPrivateSubnet(cursor, end, parsed.entries[parsed.count])) return false;
    ++parsed.count;
    if (cursor == end) {
      result = parsed;
      return true;
    }
    if (*cursor++ != ',') return false;
  }
}
