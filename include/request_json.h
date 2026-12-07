#pragma once

#include <ArduinoJson.h>
#include "gateway_rules.h"

class JsonInput {
public:
  JsonInput(const char* data, size_t size) : next(data), remaining(size) {}

  int read() {
    if (!remaining) return -1;
    --remaining;
    return static_cast<unsigned char>(*next++);
  }

  size_t readBytes(char* buffer, size_t count) {
    const size_t copied = count < remaining ? count : remaining;
    memcpy(buffer, next, copied);
    next += copied;
    remaining -= copied;
    return copied;
  }

  bool atEnd() {
    for (int byte = read(); byte != -1; byte = read()) {
      if (byte != ' ' && byte != '\t' && byte != '\r' && byte != '\n') return false;
    }
    return true;
  }

private:
  const char* next;
  size_t remaining;
};

inline bool readObject(JsonDocument& doc, const char* data, size_t size) {
  JsonInput input(data, size);
  return !deserializeJson(doc, input, DeserializationOption::NestingLimit(2))
         && doc.is<JsonObject>() && input.atEnd();
}

struct IRCommand {
  const Protocol* protocol;
  uint64_t value;
  unsigned bits;
};

inline bool readCommand(const char* data, size_t size, IRCommand& out) {
  JsonDocument doc;
  if (!readObject(doc, data, size) || doc.size() != 3 ||
      !doc["bits"].is<unsigned>() || !doc["protocol"].is<const char*>() ||
      !doc["value"].is<const char*>()) return false;

  const JsonString name = doc["protocol"].as<JsonString>();
  const JsonString hex = doc["value"].as<JsonString>();
  const Protocol* protocol = findProtocol(name.c_str(), name.size());
  const unsigned bits = doc["bits"].as<unsigned>();
  uint64_t value = 0;
  if (!protocol || !protocol->accepts(bits) || !parseHex(hex.c_str(), hex.size(), bits, value)) {
    return false;
  }
  out = {protocol, value, bits};
  return true;
}

inline bool readWifi(const JsonDocument& doc, JsonString& ssid, JsonString& password) {
  if (!doc["ssid"].is<const char*>() || !doc["password"].is<const char*>()) return false;
  ssid = doc["ssid"].as<JsonString>();
  password = doc["password"].as<JsonString>();
  return validWifi(ssid.c_str(), ssid.size(), password.c_str(), password.size());
}

inline bool readWifiObject(const char* data, size_t size, JsonDocument& doc,
                           JsonString& ssid, JsonString& password) {
  return readObject(doc, data, size) && doc.size() == 2 && readWifi(doc, ssid, password);
}

inline bool readPasswordObject(const char* data, size_t size, JsonDocument& doc,
                               JsonString& password) {
  if (!readObject(doc, data, size) || doc.size() != 1 || !doc["password"].is<const char*>()) {
    return false;
  }
  password = doc["password"].as<JsonString>();
  return password.size() > 0 && password.size() <= 64;
}

struct SaveSignalRequest {
  char name[17]{};
  bool fromCapture = false;
  bool overwrite = false;
  IRCommand command{};
};

inline bool readSaveSignalRequest(const char* data, size_t size, SaveSignalRequest& out) {
  JsonDocument doc;
  if (!readObject(doc, data, size) || !doc["name"].is<const char*>()) return false;
  const JsonString name = doc["name"].as<JsonString>();
  if (!validSignalName(name.c_str(), name.size())) return false;

  SaveSignalRequest parsed{};
  memcpy(parsed.name, name.c_str(), name.size());
  parsed.name[name.size()] = '\0';

  if (doc["overwrite"].is<bool>()) parsed.overwrite = doc["overwrite"].as<bool>();
  else if (!doc["overwrite"].isNull()) return false;

  if (doc["from_capture"].is<bool>() && doc["from_capture"].as<bool>()) {
    const size_t expectedKeys = doc["overwrite"].isNull() ? 2 : 3;
    if (doc.size() != expectedKeys) return false;
    parsed.fromCapture = true;
    out = parsed;
    return true;
  }

  if (!doc["from_capture"].isNull() && !doc["from_capture"].is<bool>()) return false;
  if (!doc["protocol"].is<const char*>() || !doc["value"].is<const char*>() ||
      !doc["bits"].is<unsigned>()) {
    return false;
  }
  const size_t expectedKeys =
      4 + (doc["overwrite"].isNull() ? 0 : 1) + (doc["from_capture"].isNull() ? 0 : 1);
  if (doc.size() != expectedKeys) return false;

  const JsonString protoName = doc["protocol"].as<JsonString>();
  const JsonString hex = doc["value"].as<JsonString>();
  const Protocol* protocol = findProtocol(protoName.c_str(), protoName.size());
  const unsigned bits = doc["bits"].as<unsigned>();
  uint64_t value = 0;
  if (!protocol || !protocol->accepts(bits) || !parseHex(hex.c_str(), hex.size(), bits, value)) {
    return false;
  }
  parsed.fromCapture = false;
  parsed.command = {protocol, value, bits};
  out = parsed;
  return true;
}

inline bool readSignalNameObject(const char* data, size_t size, char* outName, size_t outCap) {
  JsonDocument doc;
  if (!readObject(doc, data, size) || doc.size() != 1 || !doc["name"].is<const char*>()) {
    return false;
  }
  const JsonString name = doc["name"].as<JsonString>();
  if (!validSignalName(name.c_str(), name.size()) || name.size() + 1 > outCap) return false;
  memcpy(outName, name.c_str(), name.size());
  outName[name.size()] = '\0';
  return true;
}

struct AuthConfigRequest {
  bool disable = false;
  bool hasCurrent = false;
  bool hasNew = false;
  char currentPassword[65]{};
  char newPassword[65]{};
};

inline bool readAuthConfigRequest(const char* data, size_t size, AuthConfigRequest& out) {
  JsonDocument doc;
  if (!readObject(doc, data, size) || !doc["action"].is<const char*>()) return false;
  const JsonString action = doc["action"].as<JsonString>();

  AuthConfigRequest parsed{};
  if (action.size() == 7 && memcmp(action.c_str(), "disable", 7) == 0) {
    parsed.disable = true;
    size_t expectedKeys = 1;
    if (!doc["current_password"].isNull()) {
      if (!doc["current_password"].is<const char*>()) return false;
      const JsonString cur = doc["current_password"].as<JsonString>();
      if (cur.size() > 64) return false;
      memcpy(parsed.currentPassword, cur.c_str(), cur.size());
      parsed.currentPassword[cur.size()] = '\0';
      parsed.hasCurrent = cur.size() > 0;
      ++expectedKeys;
    }
    if (doc.size() != expectedKeys) return false;
    out = parsed;
    return true;
  }

  if (action.size() == 3 && memcmp(action.c_str(), "set", 3) == 0) {
    parsed.disable = false;
    if (!doc["new_password"].is<const char*>()) return false;
    const JsonString np = doc["new_password"].as<JsonString>();
    if (!validAdminPassword(np.c_str(), np.size())) return false;
    memcpy(parsed.newPassword, np.c_str(), np.size());
    parsed.newPassword[np.size()] = '\0';
    parsed.hasNew = true;

    size_t expectedKeys = 2;
    if (!doc["current_password"].isNull()) {
      if (!doc["current_password"].is<const char*>()) return false;
      const JsonString cur = doc["current_password"].as<JsonString>();
      if (cur.size() > 64) return false;
      memcpy(parsed.currentPassword, cur.c_str(), cur.size());
      parsed.currentPassword[cur.size()] = '\0';
      parsed.hasCurrent = cur.size() > 0;
      ++expectedKeys;
    }
    if (doc.size() != expectedKeys) return false;
    out = parsed;
    return true;
  }

  return false;
}

inline bool readConfirmObject(const char* data, size_t size) {
  JsonDocument doc;
  return readObject(doc, data, size) && doc.size() == 1 &&
         doc["confirm"].is<bool>() && doc["confirm"].as<bool>();
}
