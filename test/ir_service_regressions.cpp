#include "ir_service.h"

#include <cstdlib>
#include <iostream>

FakeMutex fakeMutex;
bool receiverPaused = false;
bool frameReady = false;
decode_results frame{};
bool senderResult = false;
bool senderRanWithReceiverPausedAndMutexHeld = false;
unsigned sendCount = 0;
unsigned rawSendCount = 0;
uint16_t lastRawLen = 0;
uint16_t lastRawFreq = 0;
uint16_t lastRawFirst = 0;
uint16_t lastRawLast = 0;

namespace {
int checks = 0;

void check(bool ok, const char* description) {
  ++checks;
  if (!ok) {
    std::cerr << "FAIL: " << description << '\n';
    std::exit(1);
  }
}

void feed(IRService& service, decode_results result, unsigned long nowMs = 0) {
  frame = result;
  frameReady = true;
  service.loop(nowMs);
}

class FakePersistence : public SignalPersistence {
public:
  SavedIRSignal slots[IR_SAVED_MAX]{};
  uint16_t rawSlots[IR_SAVED_MAX][IR_RAW_MAX_LEN]{};
  uint16_t rawLens[IR_SAVED_MAX]{};
  uint16_t rawFreqs[IR_SAVED_MAX]{};
  bool used[IR_SAVED_MAX]{};
  bool failSave = false;

  bool loadSlot(size_t slot, SavedIRSignal& out) override {
    if (slot >= IR_SAVED_MAX || !used[slot]) return false;
    out = slots[slot];
    return true;
  }

  bool loadSlotRaw(size_t slot, uint16_t* outRaw, size_t maxLen,
                   uint16_t& outLen, uint16_t& outFreqKhz) override {
    if (slot >= IR_SAVED_MAX || !used[slot] || !slots[slot].isRaw() || !outRaw ||
        rawLens[slot] > maxLen) {
      return false;
    }
    memcpy(outRaw, rawSlots[slot], rawLens[slot] * sizeof(uint16_t));
    outLen = rawLens[slot];
    outFreqKhz = rawFreqs[slot];
    return true;
  }

  bool saveSlot(size_t slot, const SavedIRSignal& signal, const uint16_t* rawData) override {
    if (failSave || slot >= IR_SAVED_MAX) return false;
    if (signal.isRaw()) {
      uint8_t blob[IR_RAW_BLOB_MAX]{};
      const size_t sz = encodeRawSignalBlob(signal, rawData, blob, sizeof(blob));
      if (!sz) return false;
      SavedIRSignal meta{};
      uint16_t parsedRaw[IR_RAW_MAX_LEN]{};
      if (!parseRawSignalBlob(blob, sz, meta, parsedRaw, IR_RAW_MAX_LEN)) return false;
      slots[slot] = meta;
      memcpy(rawSlots[slot], parsedRaw, meta.rawLength * sizeof(uint16_t));
      rawLens[slot] = meta.rawLength;
      rawFreqs[slot] = meta.rawFreqKhz;
      used[slot] = true;
      return true;
    }
    slots[slot] = signal;
    rawLens[slot] = 0;
    rawFreqs[slot] = 0;
    used[slot] = true;
    return true;
  }

  bool removeSlot(size_t slot) override {
    if (slot >= IR_SAVED_MAX) return false;
    used[slot] = false;
    slots[slot] = {};
    rawLens[slot] = 0;
    rawFreqs[slot] = 0;
    return true;
  }
};
}

int main() {
  FakePersistence persistence;
  IRService service;
  check(service.begin(&persistence), "service initialization");
  check(service.capture(false).protocol == nullptr, "initial slot is empty");
  feed(service, {false, false, NEC, 0, 32, nullptr, 0});
  const auto zero = service.capture(false);
  check(zero.protocol && strcmp(zero.protocol->name, "NEC") == 0, "capture accepts zero");
  const auto peek = service.capture(false);
  check(peek.protocol && peek.value == 0, "peek is non-destructive");
  feed(service, {false, true, NEC, 0xffffffff, 32, nullptr, 0});
  feed(service, {true, false, SONY, 12, 12, nullptr, 0});
  feed(service, {false, false, UNKNOWN, 1, 32, nullptr, 0});
  feed(service, {false, false, SONY, 1, 13, nullptr, 0});
  const auto preserved = service.capture(true);
  check(preserved.protocol && strcmp(preserved.protocol->name, "NEC") == 0,
        "invalid frames preserve the slot");
  check(service.capture(true).protocol == nullptr, "only the first consumer gets the capture");

  fakeMutex.held = true;
  check(service.send(PROTOCOLS[0], 1, 32) == SendResult::Busy && sendCount == 0,
        "busy transceiver does not start TX");
  fakeMutex.held = false;
  check(service.send(PROTOCOLS[0], 1, 32) == SendResult::Rejected && sendCount == 1,
        "library false is propagated");
  check(senderRanWithReceiverPausedAndMutexHeld && !receiverPaused && !fakeMutex.held,
        "failure restores RX and releases lock");

  senderResult = true;
  check(service.send(PROTOCOLS[0], 1, 32) == SendResult::Sent && sendCount == 2,
        "library true is propagated");
  check(senderRanWithReceiverPausedAndMutexHeld && !receiverPaused && !fakeMutex.held,
        "success restores RX and releases lock");
  feed(service, {false, false, SONY, 41, 15, nullptr, 0});
  check(service.capture(true).value == 41, "RX resumes after send");

  // Capture session lifecycle + shared saved signals persistence (legacy decoded)
  check(service.saveLastCaptured("Empty", 5) == SaveSignalResult::NoCapture,
        "saveLastCaptured fails when capture slot is empty");
  check(service.startCapture(1000, 5000), "startCapture enters waiting state");
  auto st = service.captureStatus(2500);
  check(st.state == CaptureState::Waiting && st.remainingMs == 3500,
        "waiting capture reports remaining ms");
  feed(service, {false, false, NEC, 0x20DF10EFULL, 32, nullptr, 0}, 3000);
  st = service.captureStatus(3100);
  check(st.state == CaptureState::Captured && st.last.isDecoded() &&
        st.last.value == 0x20DF10EFULL, "incoming frame transitions capture to Captured");
  check(service.saveLastCaptured("TV Power", 8) == SaveSignalResult::Saved,
        "saveLastCaptured stores captured signal");
  check(service.signalCount() == 1, "signalCount reflects saved signal");

  senderResult = true;
  senderRanWithReceiverPausedAndMutexHeld = false;
  auto sentSaved = service.sendSavedSignal("tv power", 8);
  check(sentSaved.found && sentSaved.result == SendResult::Sent &&
        senderRanWithReceiverPausedAndMutexHeld && !receiverPaused && !fakeMutex.held,
        "sendSavedSignal uses real driver with RX paused and mutex held");

  senderResult = false;
  auto rejectedSaved = service.sendSavedSignal("TV Power", 8);
  check(rejectedSaved.found && rejectedSaved.result == SendResult::Rejected,
        "sendSavedSignal propagates driver rejection");

  auto missingSaved = service.sendSavedSignal("NoSuch", 6);
  check(!missingSaved.found, "sendSavedSignal reports missing signal");

  // Diagnostic 1: no_signal on timeout without pulses
  check(service.startCapture(10000, 3000), "second capture window started");
  st = service.captureStatus(13000);
  check(st.state == CaptureState::Timeout && st.remainingMs == 0 &&
        st.diagnostic.code == CaptureDiagCode::NoSignal,
        "capture timeout without pulses reports explicit no_signal diagnostic");
  service.cancelCapture();
  check(service.captureStatus(13500).state == CaptureState::Idle &&
        service.captureStatus(13500).diagnostic.code == CaptureDiagCode::None,
        "cancelCapture returns to Idle and clears diagnostic");

  // Long synthetic AC frame captured as limited RAW (within IR_RAW_MAX_LEN = 448)
  uint16_t longTicks[IR_RAW_MAX_LEN + 1]{};
  longTicks[0] = 0;  // kStartOffset dummy
  for (uint16_t i = 1; i <= IR_RAW_MAX_LEN; ++i) {
    longTicks[i] = static_cast<uint16_t>((i % 2) ? 225 : 800);  // 450 us / 1600 us
  }
  check(service.startCapture(20000, 15000), "capture window started for long AC RAW frame");
  feed(service, {false, false, DAIKIN, 0, 216, longTicks, IR_RAW_MAX_LEN + 1}, 20500);
  st = service.captureStatus(20600);
  check(st.state == CaptureState::Captured && st.last.isRaw() &&
        st.last.rawLength == IR_RAW_MAX_LEN && st.last.rawFreqKhz == 38 &&
        strcmp(st.last.detectedProtocol, "DAIKIN") == 0 && st.last.detectedBits == 216 &&
        st.diagnostic.code == CaptureDiagCode::None,
        "long 448-pulse AC frame captured cleanly as RAW with real detected metadata");

  // API v1 capture() must ignore and NOT consume RAW capture
  check(!service.capture(false).valid() && !service.capture(true).valid(),
        "API v1 capture(consume) ignores RAW capture without breaking contract");
  check(service.captureStatus(20700).last.isRaw(),
        "RAW capture remains intact for panel/USB after API v1 /learn poll");

  // Diagnostic 4: storage_error when persistence fails preserves captured RAW slot
  persistence.failSave = true;
  check(service.saveLastCaptured("AC 22C", 6) == SaveSignalResult::StorageError,
        "persistence failure returns StorageError");
  st = service.captureStatus(20800);
  check(st.diagnostic.code == CaptureDiagCode::StorageError && st.last.isRaw(),
        "storage_error diagnostic recorded while preserving captured RAW signal");
  persistence.failSave = false;

  check(service.saveLastCaptured("AC 22C", 6) == SaveSignalResult::Saved,
        "saving captured RAW signal succeeds once storage is healthy");
  check(service.signalCount() == 2, "signalCount reflects decoded + RAW saved signals");

  // Emit saved RAW signal via IRsend::sendRaw at 38 kHz
  senderRanWithReceiverPausedAndMutexHeld = false;
  rawSendCount = 0;
  auto sentRaw = service.sendSavedSignal("ac 22c", 6);
  check(sentRaw.found && sentRaw.result == SendResult::Sent && rawSendCount == 1 &&
        lastRawLen == IR_RAW_MAX_LEN && lastRawFreq == 38 &&
        lastRawFirst == 450 && lastRawLast == 1600 &&
        senderRanWithReceiverPausedAndMutexHeld && !receiverPaused && !fakeMutex.held,
        "sendSavedSignal emits RAW timings via sendRaw at 38 kHz with RX paused and mutex held");

  // Diagnostic 3a: software RAW limit overflow (pulseCount > IR_RAW_MAX_LEN)
  uint16_t tooManyTicks[IR_RAW_MAX_LEN + 20]{};
  for (uint16_t i = 1; i < IR_RAW_MAX_LEN + 20; ++i) tooManyTicks[i] = 300;
  check(service.startCapture(30000, 15000), "capture window for software RAW overflow");
  feed(service, {false, false, DAIKIN, 0, 312, tooManyTicks, IR_RAW_MAX_LEN + 20}, 30500);
  st = service.captureStatus(30600);
  check(st.state == CaptureState::Error && st.diagnostic.code == CaptureDiagCode::Overflow &&
        !st.diagnostic.hardwareOverflow && st.diagnostic.rawLength == IR_RAW_MAX_LEN + 19 &&
        strcmp(st.diagnostic.detectedProtocol, "DAIKIN") == 0,
        "frame exceeding IR_RAW_MAX_LEN reports explicit overflow diagnostic");

  // Diagnostic 3b: hardware IR_RX_BUFFER overflow
  check(service.startCapture(40000, 15000), "capture window for hardware RX overflow");
  feed(service, {true, false, UNKNOWN, 0, 0, tooManyTicks, IR_RX_BUFFER}, 40500);
  st = service.captureStatus(40600);
  check(st.state == CaptureState::Error && st.diagnostic.code == CaptureDiagCode::Overflow &&
        st.diagnostic.hardwareOverflow && st.diagnostic.rawLength == IR_RX_BUFFER - 1,
        "hardware RX buffer overflow reports explicit overflow diagnostic");

  // Diagnostic 2: unsupported_protocol (too-short glitch / uncapturable non-whitelisted frame)
  uint16_t shortTicks[4] = {0, 200, 200, 200};
  check(service.startCapture(50000, 15000), "capture window for unsupported short frame");
  feed(service, {false, false, NEC_LIKE, 0x1234, 32, shortTicks, 4}, 50500);
  st = service.captureStatus(50600);
  check(st.state == CaptureState::Error &&
        st.diagnostic.code == CaptureDiagCode::UnsupportedProtocol &&
        strcmp(st.diagnostic.detectedProtocol, "NEC_LIKE") == 0 && st.diagnostic.rawLength == 3,
        "too-short/non-rawable frame reports explicit unsupported_protocol diagnostic");

  // Reload in a fresh service instance (simulating reboot persistence for BOTH decoded & RAW)
  IRService rebooted;
  check(rebooted.begin(&persistence), "fresh IRService loads persisted decoded + RAW signals");
  check(rebooted.signalCount() == 2, "both decoded and RAW signals survive reboot");
  rawSendCount = 0;
  auto sentAfterReboot = rebooted.sendSavedSignal("AC 22C", 6);
  check(sentAfterReboot.found && sentAfterReboot.result == SendResult::Sent &&
        rawSendCount == 1 && lastRawLen == IR_RAW_MAX_LEN,
        "reloaded RAW signal emits accurately after reboot");
  check(rebooted.deleteSignal("TV Power", 8) == DeleteSignalResult::Deleted &&
        rebooted.deleteSignal("AC 22C", 6) == DeleteSignalResult::Deleted &&
        rebooted.signalCount() == 0, "deleteSignal removes both decoded and RAW entries");

  // --- Synthetic long-frame regressions (MIRAGE 120b 243-pulse + NEC + repeat) ---
  // Deterministic mark/space pattern generated in code; no bench capture is stored here.
  uint16_t mirageTicks[244] = {};
  mirageTicks[1] = 4220;   // header mark -> 8440 us at kRawTick=2
  mirageTicks[243] = 280;  // trailing space -> 560 us
  for (uint16_t i = 2; i < 243; ++i) {
    mirageTicks[i] = (i % 2 == 0) ? static_cast<uint16_t>(900 + (i % 17) * 3)
                                  : static_cast<uint16_t>(450 + (i % 11) * 2);
  }
  uint16_t necRepeatTicks[4] = {0, 4480, 1133, 282};
  uint16_t otherAcTicks[121]{};
  for (uint16_t i = 1; i <= 120; ++i) otherAcTicks[i] = 300;

  // (a) Critical sequence: startCapture -> MIRAGE (243 pulses) -> NEC 0x51A2C3D4 + repeat + RAW
  // must NOT overwrite pending MIRAGE capture before save!
  check(rebooted.startCapture(60000, 15000), "startCapture for synthetic MIRAGE-like 243-pulse sequence");
  feed(rebooted, {false, false, MIRAGE, 0, 120, mirageTicks, 244}, 60500);
  st = rebooted.captureStatus(60600);
  check(st.state == CaptureState::Captured && st.last.isRaw() && st.last.rawLength == 243 &&
        st.last.rawFreqKhz == 38 && strcmp(st.last.detectedProtocol, "MIRAGE") == 0 &&
        st.last.detectedBits == 120 && st.diagnostic.code == CaptureDiagCode::None,
        "MIRAGE 120-bit 243-pulse frame captured as RAW in Captured state");

  // Subsequent NEC frame, NEC repeat, and another RAW frame MUST NOT overwrite MIRAGE
  feed(rebooted, {false, false, NEC, 0x51A2C3D4ULL, 32, nullptr, 72}, 60900);
  feed(rebooted, {false, true, NEC, 0, 0, necRepeatTicks, 4}, 61000);
  feed(rebooted, {false, false, DAIKIN, 0, 64, otherAcTicks, 121}, 61100);
  st = rebooted.captureStatus(61200);
  check(st.state == CaptureState::Captured && st.last.isRaw() && st.last.rawLength == 243 &&
        strcmp(st.last.detectedProtocol, "MIRAGE") == 0 && st.last.detectedBits == 120,
        "subsequent NEC, NEC repeat, and RAW frames do not overwrite pending MIRAGE capture");

  // (b1) API v1 GET /status & GET /learn ignore pending RAW without consuming or destroying it
  check(!rebooted.capture(false).valid() && !rebooted.capture(true).valid(),
        "API v1 capture(consume) returns empty while MIRAGE RAW is pending");
  st = rebooted.captureStatus(61300);
  check(st.state == CaptureState::Captured && st.last.isRaw() && st.last.rawLength == 243,
        "MIRAGE RAW stays pending and intact after API v1 /learn poll");

  // Save MIRAGE to NVS, list, emit via sendRaw at 38 kHz, and verify persistence across reload
  check(rebooted.saveLastCaptured("AC Fixture", 10) == SaveSignalResult::Saved,
        "saveLastCaptured persists protected MIRAGE RAW signal");
  SavedIRSignal savedList[IR_SAVED_MAX]{};
  check(rebooted.listSignals(savedList, IR_SAVED_MAX) == 1 &&
        strcmp(savedList[0].name, "AC Fixture") == 0 && savedList[0].isRaw() &&
        savedList[0].rawLength == 243 && savedList[0].rawFreqKhz == 38,
        "listSignals returns saved MIRAGE RAW metadata");

  senderRanWithReceiverPausedAndMutexHeld = false;
  rawSendCount = 0;
  lastRawLen = 0;
  lastRawFreq = 0;
  lastRawFirst = 0;
  lastRawLast = 0;
  auto sentMirage = rebooted.sendSavedSignal("ac fixture", 10);
  check(sentMirage.found && sentMirage.result == SendResult::Sent && rawSendCount == 1 &&
        lastRawLen == 243 && lastRawFreq == 38 && lastRawFirst == 8440 && lastRawLast == 560 &&
        senderRanWithReceiverPausedAndMutexHeld && !receiverPaused && !fakeMutex.held,
        "sendSavedSignal emits exact MIRAGE 243-pulse timings at 38 kHz");

  IRService afterMirageReboot;
  check(afterMirageReboot.begin(&persistence) && afterMirageReboot.signalCount() == 1,
        "saved MIRAGE RAW signal survives reboot persistence");
  rawSendCount = 0;
  auto sentMirageReload = afterMirageReboot.sendSavedSignal("AC Fixture", 10);
  check(sentMirageReload.found && sentMirageReload.result == SendResult::Sent &&
        rawSendCount == 1 && lastRawLen == 243 && lastRawFirst == 8440 && lastRawLast == 560,
        "reloaded MIRAGE RAW emits intact after reboot");

  // (b2) API v1 compatibility: after saving MIRAGE, state returned to Idle so passive v1 NEC works;
  // and in Waiting->Captured with NEC, another NEC does not overwrite until capture(true) consumes it.
  check(rebooted.captureStatus(61400).state == CaptureState::Idle,
        "successful saveLastCaptured releases Captured state back to Idle");
  feed(rebooted, {false, false, NEC, 0x51A2C3D4ULL, 32, nullptr, 72}, 61500);
  check(rebooted.captureStatus(61550).state == CaptureState::Idle &&
        rebooted.capture(false).isDecoded() && rebooted.capture(false).value == 0x51A2C3D4ULL,
        "passive Idle NEC still populates API v1 /status after saving RAW");
  check(rebooted.capture(true).value == 0x51A2C3D4ULL && !rebooted.capture(false).valid(),
        "API v1 /learn consumes passive Idle NEC normally");

  check(rebooted.startCapture(62000, 15000), "startCapture for decoded NEC pending-protection check");
  feed(rebooted, {false, false, NEC, 0x51A2C3D4ULL, 32, nullptr, 72}, 62100);
  feed(rebooted, {false, false, NEC, 0x51A2C3DEULL, 32, nullptr, 72}, 62200);
  check(rebooted.captureStatus(62300).state == CaptureState::Captured &&
        rebooted.capture(false).value == 0x51A2C3D4ULL,
        "subsequent NEC does not overwrite pending decoded NEC in Captured state");
  check(rebooted.capture(true).value == 0x51A2C3D4ULL &&
        rebooted.captureStatus(62400).state == CaptureState::Idle,
        "API v1 capture(true) consumes pending decoded NEC and returns to Idle");

  // (c) Next capture & cancel: cancelCapture clears pending Captured; startCapture clears and recaptures
  check(rebooted.startCapture(63000, 15000), "startCapture before cancel-while-captured test");
  feed(rebooted, {false, false, MIRAGE, 0, 120, mirageTicks, 244}, 63100);
  check(rebooted.captureStatus(63150).state == CaptureState::Captured, "MIRAGE pending before cancel");
  rebooted.cancelCapture();
  st = rebooted.captureStatus(63200);
  check(st.state == CaptureState::Idle && !st.last.valid(),
        "cancelCapture clears pending Captured signal and returns to Idle");

  check(rebooted.startCapture(64000, 15000), "startCapture after cancel accepts new MIRAGE RAW");
  feed(rebooted, {false, false, MIRAGE, 0, 120, mirageTicks, 244}, 64100);
  check(rebooted.captureStatus(64150).last.isRaw(), "MIRAGE captured before immediate restart");
  check(rebooted.startCapture(65000, 15000), "startCapture while Captured clears old signal cleanly");
  st = rebooted.captureStatus(65050);
  check(st.state == CaptureState::Waiting && !st.last.valid(),
        "new startCapture clears previous Captured slot and re-enters Waiting");
  feed(rebooted, {false, false, NEC, 0x51A2C3DEULL, 32, nullptr, 72}, 65100);
  st = rebooted.captureStatus(65150);
  check(st.state == CaptureState::Captured && st.last.isDecoded() &&
        st.last.value == 0x51A2C3DEULL,
        "restarted capture accepts next NEC frame cleanly");

  check(afterMirageReboot.deleteSignal("AC Fixture", 10) == DeleteSignalResult::Deleted &&
        afterMirageReboot.signalCount() == 0,
        "cleanup deletes persisted MIRAGE RAW signal");

  std::cout << checks << " transceiver checks passed\n";
}
