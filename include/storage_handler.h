#pragma once

#include <Arduino.h>
#include <Preferences.h>

#include "ir_store.h"
#include "panel_security.h"

struct TrustedSubnets;

class StorageHandler : public SignalPersistence {
public:
  bool begin();
  bool loadCredentials(String& ssid, String& password);
  bool saveCredentials(const String& ssid, const String& password);
  bool clearCredentials();
  bool loadToken(String& token);
  bool saveToken(const String& token);
  bool loadTrustedSubnets(TrustedSubnets& subnets);
  bool saveTrustedSubnets(const char* text, size_t length);
  bool clearTrustedSubnets();

  bool loadAdminAuth(AdminAuthRecord& record);
  bool saveAdminAuth(const AdminAuthRecord& record);
  bool clearAdminAuth();

  bool loadSlot(size_t slot, SavedIRSignal& out) override;
  bool loadSlotRaw(size_t slot, uint16_t* outRaw, size_t maxLen,
                   uint16_t& outLen, uint16_t& outFreqKhz) override;
  bool saveSlot(size_t slot, const SavedIRSignal& signal,
                const uint16_t* rawData = nullptr) override;
  bool removeSlot(size_t slot) override;

private:
  bool loadLegacyCredentials(String& ssid, String& password);
  Preferences preferences;
  bool ready = false;
  uint8_t slotIoBuf[IR_RAW_BLOB_MAX]{};
  uint8_t slotConfirmBuf[IR_RAW_BLOB_MAX]{};
};
