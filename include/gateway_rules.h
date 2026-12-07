#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct Protocol {
  const char* name;
  unsigned lengths[3];

  bool accepts(unsigned bits) const {
    return bits != 0 && (bits == lengths[0] || bits == lengths[1] || bits == lengths[2]);
  }
};

constexpr Protocol PROTOCOLS[] = {
    {"NEC", {32}},
    {"SAMSUNG", {32}},
    {"SONY", {12, 15, 20}},
    {"JVC", {16}},
    {"PANASONIC", {48}},
};

inline const Protocol* findProtocol(const char* name, size_t length) {
  for (const auto& protocol : PROTOCOLS) {
    if (strlen(protocol.name) == length && memcmp(protocol.name, name, length) == 0) {
      return &protocol;
    }
  }
  return nullptr;
}

inline int hexDigit(char digit) {
  if (digit >= '0' && digit <= '9') return digit - '0';
  if (digit >= 'a' && digit <= 'f') return digit - 'a' + 10;
  if (digit >= 'A' && digit <= 'F') return digit - 'A' + 10;
  return -1;
}

inline bool parseHex(const char* text, size_t length, unsigned bits, uint64_t& value) {
  if (bits == 0 || bits > 64) return false;
  if (length >= 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
    text += 2;
    length -= 2;
  }
  if (length == 0 || length > 16) return false;

  uint64_t parsed = 0;
  for (size_t index = 0; index < length; ++index) {
    const int digit = hexDigit(text[index]);
    if (digit < 0) return false;
    parsed = (parsed << 4) | static_cast<unsigned>(digit);
  }
  if (bits < 64 && (parsed >> bits) != 0) return false;
  value = parsed;
  return true;
}

inline bool validWifi(const char* ssid, size_t ssidLength,
                      const char* password, size_t passwordLength) {
  if (ssidLength == 0 || ssidLength > 32 || (passwordLength != 0 && passwordLength < 8)
      || passwordLength > 64) return false;
  for (size_t index = 0; index < ssidLength; ++index) {
    const auto byte = static_cast<unsigned char>(ssid[index]);
    if (byte < 32 || byte == 127) return false;
  }
  for (size_t index = 0; index < passwordLength; ++index) {
    const auto byte = static_cast<unsigned char>(password[index]);
    if (byte < 32 || byte == 127 || (passwordLength == 64 && hexDigit(byte) < 0)) return false;
  }
  return true;
}

inline bool sameSecret(const char* candidate, size_t length, const char* expected,
                       size_t expectedLength) {
  if (length != expectedLength || expectedLength == 0) return false;
  unsigned difference = 0;
  for (size_t index = 0; index < length; ++index) {
    difference |= static_cast<unsigned char>(candidate[index] ^ expected[index]);
  }
  return difference == 0;
}

inline bool sameBytes(const uint8_t* a, const uint8_t* b, size_t length) {
  if (length == 0) return false;
  unsigned difference = 0;
  for (size_t index = 0; index < length; ++index) {
    difference |= static_cast<unsigned>(a[index] ^ b[index]);
  }
  return difference == 0;
}

inline bool validSignalName(const char* name, size_t length) {
  if (length == 0 || length > 16) return false;
  if (name[0] == ' ' || name[length - 1] == ' ') return false;
  for (size_t index = 0; index < length; ++index) {
    const auto byte = static_cast<unsigned char>(name[index]);
    if (byte < 32 || byte >= 127) return false;
  }
  return true;
}

inline bool sameNameIgnoreCase(const char* a, size_t aLength, const char* b, size_t bLength) {
  if (aLength != bLength) return false;
  for (size_t index = 0; index < aLength; ++index) {
    char ca = a[index];
    char cb = b[index];
    if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb - 'A' + 'a');
    if (ca != cb) return false;
  }
  return true;
}

inline bool validAdminPassword(const char* password, size_t length) {
  if (length < 8 || length > 64) return false;
  for (size_t index = 0; index < length; ++index) {
    const auto byte = static_cast<unsigned char>(password[index]);
    if (byte < 32 || byte >= 127) return false;
  }
  return true;
}

inline size_t formatHexValue(uint64_t value, char* out, size_t outSize) {
  if (outSize < 2) return 0;
  constexpr char digits[] = "0123456789ABCDEF";
  char reversed[16];
  size_t count = 0;
  do {
    reversed[count++] = digits[value & 0xFULL];
    value >>= 4;
  } while (value != 0 && count < sizeof(reversed));
  if (count + 1 > outSize) return 0;
  for (size_t index = 0; index < count; ++index) {
    out[index] = reversed[count - 1 - index];
  }
  out[count] = '\0';
  return count;
}
