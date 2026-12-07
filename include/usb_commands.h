#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "gateway_rules.h"
#include "request_json.h"

enum class UsbCommandKind {
  Unknown,
  Help,
  Status,
  Pair,
  Rotate,
  Lan,
  WifiSetJson,
  WifiApRecovery,
  WifiClear,
  AdminStatus,
  AdminSet,
  AdminOff,
  IrLearn,
  IrLast,
  IrSaveCapture,
  IrAddSignal,
  IrList,
  IrSendSaved,
  IrSendRaw,
  IrDelete,
};

struct ParsedUsbCommand {
  UsbCommandKind kind = UsbCommandKind::Unknown;
  const char* arg = nullptr;
  size_t argLen = 0;
  char name[17]{};
  IRCommand irCommand{};
  bool invalidArgs = false;
};

inline bool startsWith(const char* line, size_t len, const char* prefix) {
  const size_t pLen = strlen(prefix);
  return len >= pLen && memcmp(line, prefix, pLen) == 0;
}

inline bool exactCmd(const char* line, size_t len, const char* cmd) {
  const size_t cLen = strlen(cmd);
  return len == cLen && memcmp(line, cmd, cLen) == 0;
}

inline void trimSlice(const char*& text, size_t& len) {
  while (len > 0 && (*text == ' ' || *text == '\t')) {
    ++text;
    --len;
  }
  while (len > 0 && (text[len - 1] == ' ' || text[len - 1] == '\t')) {
    --len;
  }
}

inline bool readToken(const char*& cursor, const char* end, const char*& tok, size_t& tokLen) {
  while (cursor < end && (*cursor == ' ' || *cursor == '\t')) ++cursor;
  if (cursor >= end) return false;
  tok = cursor;
  while (cursor < end && *cursor != ' ' && *cursor != '\t') ++cursor;
  tokLen = static_cast<size_t>(cursor - tok);
  return tokLen > 0;
}

inline bool parseUnsignedToken(const char* tok, size_t len, unsigned& out) {
  if (!len || len > 5) return false;
  unsigned val = 0;
  for (size_t i = 0; i < len; ++i) {
    if (tok[i] < '0' || tok[i] > '9') return false;
    val = val * 10 + static_cast<unsigned>(tok[i] - '0');
  }
  out = val;
  return true;
}

inline bool parseProtocolValueBits(const char*& cursor, const char* end, IRCommand& out) {
  const char* protoTok = nullptr;
  const char* valTok = nullptr;
  const char* bitsTok = nullptr;
  size_t protoLen = 0, valLen = 0, bitsLen = 0;
  if (!readToken(cursor, end, protoTok, protoLen) ||
      !readToken(cursor, end, valTok, valLen) ||
      !readToken(cursor, end, bitsTok, bitsLen)) {
    return false;
  }
  const Protocol* proto = findProtocol(protoTok, protoLen);
  unsigned bits = 0;
  uint64_t val = 0;
  if (!proto || !parseUnsignedToken(bitsTok, bitsLen, bits) || !proto->accepts(bits) ||
      !parseHex(valTok, valLen, bits, val)) {
    return false;
  }
  out = {proto, val, bits};
  return true;
}

inline ParsedUsbCommand parseUsbCommand(const char* line, size_t length, bool configMode) {
  ParsedUsbCommand cmd{};
  trimSlice(line, length);
  if (!length) return cmd;

  if (exactCmd(line, length, "help") || exactCmd(line, length, "menu") ||
      exactCmd(line, length, "?")) {
    cmd.kind = UsbCommandKind::Help;
    return cmd;
  }
  if (exactCmd(line, length, "status")) {
    cmd.kind = UsbCommandKind::Status;
    return cmd;
  }
  if (exactCmd(line, length, "pair")) {
    cmd.kind = UsbCommandKind::Pair;
    return cmd;
  }
  if (exactCmd(line, length, "rotate")) {
    cmd.kind = UsbCommandKind::Rotate;
    return cmd;
  }
  if (startsWith(line, length, "lan ")) {
    cmd.kind = UsbCommandKind::Lan;
    cmd.arg = line + 4;
    cmd.argLen = length - 4;
    return cmd;
  }
  if (startsWith(line, length, "wifi set ")) {
    cmd.kind = UsbCommandKind::WifiSetJson;
    cmd.arg = line + 9;
    cmd.argLen = length - 9;
    trimSlice(cmd.arg, cmd.argLen);
    return cmd;
  }
  if (exactCmd(line, length, "wifi ap")) {
    cmd.kind = UsbCommandKind::WifiApRecovery;
    return cmd;
  }
  if (exactCmd(line, length, "wifi clear")) {
    cmd.kind = UsbCommandKind::WifiClear;
    return cmd;
  }
  if (exactCmd(line, length, "admin status")) {
    cmd.kind = UsbCommandKind::AdminStatus;
    return cmd;
  }
  if (exactCmd(line, length, "admin off") || exactCmd(line, length, "admin reset")) {
    cmd.kind = UsbCommandKind::AdminOff;
    return cmd;
  }
  if (startsWith(line, length, "admin set ")) {
    cmd.kind = UsbCommandKind::AdminSet;
    cmd.arg = line + 10;
    cmd.argLen = length - 10;
    return cmd;
  }
  if (exactCmd(line, length, "ir learn")) {
    cmd.kind = UsbCommandKind::IrLearn;
    return cmd;
  }
  if (exactCmd(line, length, "ir last")) {
    cmd.kind = UsbCommandKind::IrLast;
    return cmd;
  }
  if (exactCmd(line, length, "ir list")) {
    cmd.kind = UsbCommandKind::IrList;
    return cmd;
  }
  if (startsWith(line, length, "ir save ")) {
    cmd.kind = UsbCommandKind::IrSaveCapture;
    const char* namePtr = line + 8;
    size_t nameLen = length - 8;
    trimSlice(namePtr, nameLen);
    if (!validSignalName(namePtr, nameLen)) {
      cmd.invalidArgs = true;
    } else {
      memcpy(cmd.name, namePtr, nameLen);
      cmd.name[nameLen] = '\0';
    }
    return cmd;
  }
  if (startsWith(line, length, "ir send ")) {
    cmd.kind = UsbCommandKind::IrSendSaved;
    const char* namePtr = line + 8;
    size_t nameLen = length - 8;
    trimSlice(namePtr, nameLen);
    if (!validSignalName(namePtr, nameLen)) {
      cmd.invalidArgs = true;
    } else {
      memcpy(cmd.name, namePtr, nameLen);
      cmd.name[nameLen] = '\0';
    }
    return cmd;
  }
  if (startsWith(line, length, "ir del ")) {
    cmd.kind = UsbCommandKind::IrDelete;
    const char* namePtr = line + 7;
    size_t nameLen = length - 7;
    trimSlice(namePtr, nameLen);
    if (!validSignalName(namePtr, nameLen)) {
      cmd.invalidArgs = true;
    } else {
      memcpy(cmd.name, namePtr, nameLen);
      cmd.name[nameLen] = '\0';
    }
    return cmd;
  }
  if (startsWith(line, length, "ir raw ")) {
    cmd.kind = UsbCommandKind::IrSendRaw;
    const char* cursor = line + 7;
    const char* end = line + length;
    if (!parseProtocolValueBits(cursor, end, cmd.irCommand)) {
      cmd.invalidArgs = true;
      return cmd;
    }
    const char* extra = nullptr;
    size_t extraLen = 0;
    if (readToken(cursor, end, extra, extraLen)) cmd.invalidArgs = true;
    return cmd;
  }
  if (startsWith(line, length, "ir add ")) {
    cmd.kind = UsbCommandKind::IrAddSignal;
    const char* cursor = line + 7;
    const char* end = line + length;
    if (!parseProtocolValueBits(cursor, end, cmd.irCommand)) {
      cmd.invalidArgs = true;
      return cmd;
    }
    size_t remLen = static_cast<size_t>(end - cursor);
    trimSlice(cursor, remLen);
    if (!validSignalName(cursor, remLen)) {
      cmd.invalidArgs = true;
    } else {
      memcpy(cmd.name, cursor, remLen);
      cmd.name[remLen] = '\0';
    }
    return cmd;
  }

  // Backward-compatible raw JSON Wi-Fi provisioning in AP config mode.
  if (configMode && line[0] == '{') {
    cmd.kind = UsbCommandKind::WifiSetJson;
    cmd.arg = line;
    cmd.argLen = length;
    return cmd;
  }

  return cmd;
}
