#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "lan_policy.h"
#include "panel_security.h"

class StorageHandler;
class IRService;
class AsyncWebServerRequest;
class AsyncWebServerResponse;

class NetworkManager {
public:
  bool init(StorageHandler& storage, IRService& ir);
  bool tryConnectFromStorage();
  void startConfigMode();
  void startNormalMode();
  void loop();

private:
  enum class SaveResult { Saved, Invalid, Busy, StorageError };

  void setupConfigModeRoutes();
  void setupNormalModeRoutes();
  void setupPanelRoutes();

  bool authorize(AsyncWebServerRequest* request, bool respond = true) const;
  bool isTrustedPeer(AsyncWebServerRequest* request) const;
  bool isValidPanelRequestOrigin(AsyncWebServerRequest* request) const;
  bool checkPanelAccess(AsyncWebServerRequest* request, bool mutating, bool requiresAuth,
                        char* outRefreshSid, size_t outRefreshSidCap, bool respond = true);
  void attachSessionCookie(AsyncWebServerResponse* response, const char* sid, bool clear = false) const;
  void sendPanelJson(AsyncWebServerRequest* request, const JsonDocument& doc, int code,
                     const char* refreshSid) const;
  void sendPanelReply(AsyncWebServerRequest* request, int code, const char* type,
                      const String& body, const char* refreshSid) const;

  bool loadOrEnsureToken();
  bool rotateTokenInMemoryAndNvs(String& outToken);
  bool deriveAdminHash(const char* password, size_t len, const uint8_t* salt,
                       uint8_t* outHash) const;
  bool setAdminPassword(const char* password, size_t len);
  bool verifyAdminPassword(const char* password, size_t len) const;
  bool disableAdminPassword();

  SaveResult saveWifi(const String& ssid, const String& password);
  bool scheduleRestart(bool apRecovery);

  void handleSerial();
  void handleSerialLine(const char* line, size_t length);
  void handleLanCommand(const char* command, size_t length);
  void printUsbHelp() const;
  void printUsbStatus() const;

  StorageHandler* storage = nullptr;
  IRService* ir = nullptr;
  SemaphoreHandle_t provisioning = nullptr;
  SemaphoreHandle_t panelMutex = nullptr;
  bool configMode = false;
  bool dnsActive = false;
  bool restartPending = false;
  bool restartToAp = false;
  unsigned long restartRequestedAt = 0;
  unsigned long bootTime = 0;
  unsigned long lastReconnectAttempt = 0;
  String hostName;
  String currentSsid;
  String apFallbackReason;
  String apiToken;
  TrustedSubnets trustedSubnets;
  AdminAuthRecord adminAuth;
  bool adminAuthCorrupted = false;
  PanelSessionManager sessions;
  LoginRateLimiter loginLimiter;
  char serialLine[256];
  size_t serialLength = 0;
  bool serialOverflow = false;
  uint8_t lastCaptureState = 0;
};
