#pragma once

#include <Arduino.h>
#include <IRrecv.h>
#include <IRsend.h>
#include "config.h"
#include "gateway_rules.h"
#include "ir_store.h"

struct IRCaptured {
  SignalKind kind = SignalKind::Decoded;
  const Protocol* protocol = nullptr;
  uint64_t value = 0;
  unsigned bits = 0;
  uint16_t rawLength = 0;
  uint16_t rawFreqKhz = IR_RAW_CARRIER_KHZ;
  char detectedProtocol[24]{};
  uint16_t detectedBits = 0;

  bool isDecoded() const { return kind == SignalKind::Decoded && protocol != nullptr; }
  bool isRaw() const {
    return kind == SignalKind::Raw && rawLength >= IR_RAW_MIN_LEN &&
           rawLength <= IR_RAW_MAX_LEN && rawFreqKhz == IR_RAW_CARRIER_KHZ;
  }
  bool valid() const { return isDecoded() || isRaw(); }
};

enum class SendResult { Sent, Busy, Rejected };

enum class CaptureState { Idle, Waiting, Captured, Timeout, Error };

enum class CaptureDiagCode : uint8_t {
  None = 0,
  NoSignal,
  UnsupportedProtocol,
  Overflow,
  StorageError,
};

struct CaptureDiagnostic {
  CaptureDiagCode code = CaptureDiagCode::None;
  char detectedProtocol[24]{};
  uint16_t detectedBits = 0;
  uint16_t rawLength = 0;
  bool hardwareOverflow = false;
};

struct CaptureStatus {
  CaptureState state = CaptureState::Idle;
  unsigned remainingMs = 0;
  IRCaptured last{};
  CaptureDiagnostic diagnostic{};
};

struct SendSavedResult {
  bool found = false;
  SendResult result = SendResult::Rejected;
};

class IRService {
public:
  bool begin(SignalPersistence* persistence = nullptr);
  void loop(unsigned long nowMs = 0);
  IRCaptured capture(bool consume);
  SendResult send(const Protocol& protocol, uint64_t value, unsigned bits);

  bool startCapture(unsigned long nowMs, unsigned long timeoutMs = IR_CAPTURE_TIMEOUT_MS);
  void cancelCapture();
  CaptureStatus captureStatus(unsigned long nowMs);

  SaveSignalResult saveSignal(const char* name, size_t nameLength, const Protocol& protocol,
                              uint64_t value, unsigned bits, bool overwrite = false);
  SaveSignalResult saveRawSignal(const char* name, size_t nameLength, const uint16_t* rawData,
                                 uint16_t rawLength, uint16_t freqKhz = IR_RAW_CARRIER_KHZ,
                                 bool overwrite = false);
  SaveSignalResult saveLastCaptured(const char* name, size_t nameLength, bool overwrite = false);
  size_t listSignals(SavedIRSignal* out, size_t maxCount);
  size_t signalCount();
  bool findSignal(const char* name, size_t nameLength, SavedIRSignal& out);
  DeleteSignalResult deleteSignal(const char* name, size_t nameLength);
  SendSavedResult sendSavedSignal(const char* name, size_t nameLength);

private:
  IRsend transmitter{IR_PIN_SEND};
  IRrecv receiver{IR_PIN_RECV, IR_RX_BUFFER, IR_RX_TIMEOUT_MS};
  SemaphoreHandle_t mutex = nullptr;
  IRCaptured captured{};
  uint16_t capturedRaw[IR_RAW_MAX_LEN]{};
  uint16_t txRawBuf[IR_RAW_MAX_LEN]{};
  CaptureState state = CaptureState::Idle;
  CaptureDiagnostic diagnostic{};
  unsigned long captureStartedMs = 0;
  unsigned long captureTimeoutMs = IR_CAPTURE_TIMEOUT_MS;
  IRSignalStore store;
};
