#include "ir_service.h"

#include <IRutils.h>
#include <string.h>

#if !(SEND_NEC && DECODE_NEC && SEND_SAMSUNG && DECODE_SAMSUNG && SEND_SONY && DECODE_SONY && \
      SEND_JVC && DECODE_JVC && SEND_PANASONIC && DECODE_PANASONIC && SEND_RAW)
#error The configured IR protocols and RAW sender require their send and decode implementations.
#endif

namespace {
void copyLabel(char* dst, size_t dstSize, const char* src, size_t srcLen) {
  if (!dst || !dstSize) return;
  if (!src || !srcLen) {
    dst[0] = '\0';
    return;
  }
  const size_t n = srcLen < (dstSize - 1) ? srcLen : (dstSize - 1);
  memcpy(dst, src, n);
  dst[n] = '\0';
}

uint16_t tickToUsec(uint16_t rawTickVal) {
  const uint32_t usec = static_cast<uint32_t>(rawTickVal) * kRawTick;
  if (usec == 0) return 1;
  return usec > 65535U ? 65535U : static_cast<uint16_t>(usec);
}
}

bool IRService::begin(SignalPersistence* persistence) {
  mutex = xSemaphoreCreateMutex();
  if (!mutex) return false;
  store.bind(persistence);
  store.reload();
  captured = {};
  diagnostic = {};
  state = CaptureState::Idle;
  transmitter.begin();
  receiver.enableIRIn();
  return true;
}

IRCaptured IRService::capture(bool consume) {
  xSemaphoreTake(mutex, portMAX_DELAY);
  // API v1 (/status, /learn) only exposes/consumes decoded v1 commands.
  IRCaptured snapshot{};
  if (captured.isDecoded()) {
    snapshot = captured;
    if (consume) {
      captured = {};
      if (state == CaptureState::Captured) state = CaptureState::Idle;
    }
  }
  xSemaphoreGive(mutex);
  return snapshot;
}

SendResult IRService::send(const Protocol& protocol, uint64_t value, unsigned bits) {
  if (xSemaphoreTake(mutex, 0) != pdTRUE) return SendResult::Busy;
  receiver.pause();
  const bool sent = transmitter.send(strToDecodeType(protocol.name), value, bits);
  receiver.resume();
  xSemaphoreGive(mutex);
  return sent ? SendResult::Sent : SendResult::Rejected;
}

bool IRService::startCapture(unsigned long nowMs, unsigned long timeoutMs) {
  if (!mutex || xSemaphoreTake(mutex, 0) != pdTRUE) return false;
  captured = {};
  diagnostic = {};
  state = CaptureState::Waiting;
  captureStartedMs = nowMs;
  captureTimeoutMs = timeoutMs ? timeoutMs : IR_CAPTURE_TIMEOUT_MS;
  xSemaphoreGive(mutex);
  return true;
}

void IRService::cancelCapture() {
  if (!mutex) return;
  xSemaphoreTake(mutex, portMAX_DELAY);
  if (state == CaptureState::Waiting || state == CaptureState::Captured ||
      state == CaptureState::Timeout || state == CaptureState::Error) {
    if (state == CaptureState::Captured) {
      captured = {};
    }
    state = CaptureState::Idle;
    diagnostic = {};
  }
  xSemaphoreGive(mutex);
}

CaptureStatus IRService::captureStatus(unsigned long nowMs) {
  CaptureStatus result{};
  if (!mutex) return result;
  xSemaphoreTake(mutex, portMAX_DELAY);
  if (state == CaptureState::Waiting) {
    const unsigned long elapsed = nowMs - captureStartedMs;
    if (elapsed >= captureTimeoutMs) {
      state = CaptureState::Timeout;
      if (diagnostic.code == CaptureDiagCode::None) {
        diagnostic.code = CaptureDiagCode::NoSignal;
      }
    } else {
      result.remainingMs = static_cast<unsigned>(captureTimeoutMs - elapsed);
    }
  }
  result.state = state;
  result.last = captured;
  result.diagnostic = diagnostic;
  xSemaphoreGive(mutex);
  return result;
}

SaveSignalResult IRService::saveSignal(const char* name, size_t nameLength,
                                       const Protocol& protocol, uint64_t value,
                                       unsigned bits, bool overwrite) {
  if (!mutex || xSemaphoreTake(mutex, 0) != pdTRUE) return SaveSignalResult::Busy;
  const SaveSignalResult res = store.save(name, nameLength, protocol, value, bits, overwrite);
  xSemaphoreGive(mutex);
  return res;
}

SaveSignalResult IRService::saveRawSignal(const char* name, size_t nameLength,
                                          const uint16_t* rawData, uint16_t rawLength,
                                          uint16_t freqKhz, bool overwrite) {
  if (!mutex || xSemaphoreTake(mutex, 0) != pdTRUE) return SaveSignalResult::Busy;
  const SaveSignalResult res = store.saveRaw(name, nameLength, rawData, rawLength, freqKhz,
                                             overwrite);
  xSemaphoreGive(mutex);
  return res;
}

SaveSignalResult IRService::saveLastCaptured(const char* name, size_t nameLength, bool overwrite) {
  if (!mutex || xSemaphoreTake(mutex, 0) != pdTRUE) return SaveSignalResult::Busy;
  SaveSignalResult res = SaveSignalResult::NoCapture;
  if (captured.isDecoded()) {
    res = store.save(name, nameLength, *captured.protocol, captured.value, captured.bits,
                     overwrite);
  } else if (captured.isRaw()) {
    res = store.saveRaw(name, nameLength, capturedRaw, captured.rawLength, captured.rawFreqKhz,
                        overwrite);
  }
  if (res == SaveSignalResult::Full || res == SaveSignalResult::StorageError ||
      res == SaveSignalResult::PayloadTooLarge) {
    diagnostic.code = CaptureDiagCode::StorageError;
  } else if (res == SaveSignalResult::Saved || res == SaveSignalResult::Updated) {
    if (state == CaptureState::Captured) {
      state = CaptureState::Idle;
    }
    if (diagnostic.code == CaptureDiagCode::StorageError) {
      diagnostic = {};
    }
  }
  xSemaphoreGive(mutex);
  return res;
}

size_t IRService::listSignals(SavedIRSignal* out, size_t maxCount) {
  if (!mutex) return 0;
  xSemaphoreTake(mutex, portMAX_DELAY);
  const size_t count = store.list(out, maxCount);
  xSemaphoreGive(mutex);
  return count;
}

size_t IRService::signalCount() {
  if (!mutex) return 0;
  xSemaphoreTake(mutex, portMAX_DELAY);
  const size_t count = store.count();
  xSemaphoreGive(mutex);
  return count;
}

bool IRService::findSignal(const char* name, size_t nameLength, SavedIRSignal& out) {
  if (!mutex) return false;
  xSemaphoreTake(mutex, portMAX_DELAY);
  const bool found = store.find(name, nameLength, out);
  xSemaphoreGive(mutex);
  return found;
}

DeleteSignalResult IRService::deleteSignal(const char* name, size_t nameLength) {
  if (!mutex || xSemaphoreTake(mutex, 0) != pdTRUE) return DeleteSignalResult::Busy;
  const DeleteSignalResult res = store.remove(name, nameLength);
  xSemaphoreGive(mutex);
  return res;
}

SendSavedResult IRService::sendSavedSignal(const char* name, size_t nameLength) {
  SendSavedResult result{};
  if (!mutex || xSemaphoreTake(mutex, 0) != pdTRUE) {
    result.found = true;
    result.result = SendResult::Busy;
    return result;
  }
  SavedIRSignal signal{};
  if (!store.find(name, nameLength, signal) || !signal.valid()) {
    xSemaphoreGive(mutex);
    return result;
  }
  result.found = true;
  if (signal.isRaw()) {
    SavedIRSignal rawMeta{};
    if (!store.loadRaw(name, nameLength, rawMeta, txRawBuf, IR_RAW_MAX_LEN)) {
      xSemaphoreGive(mutex);
      result.result = SendResult::Rejected;
      return result;
    }
    receiver.pause();
    transmitter.sendRaw(txRawBuf, rawMeta.rawLength, rawMeta.rawFreqKhz);
    receiver.resume();
    xSemaphoreGive(mutex);
    result.result = SendResult::Sent;
    return result;
  }

  receiver.pause();
  const bool sent = transmitter.send(strToDecodeType(signal.protocol->name),
                                     signal.value, signal.bits);
  receiver.resume();
  xSemaphoreGive(mutex);
  result.result = sent ? SendResult::Sent : SendResult::Rejected;
  return result;
}

void IRService::loop(unsigned long nowMs) {
  if (!mutex || xSemaphoreTake(mutex, 0) != pdTRUE) return;
  if (state == CaptureState::Waiting && nowMs != 0 &&
      (nowMs - captureStartedMs) >= captureTimeoutMs) {
    state = CaptureState::Timeout;
    if (diagnostic.code == CaptureDiagCode::None) {
      diagnostic.code = CaptureDiagCode::NoSignal;
    }
  }
  decode_results result{};
  if (receiver.decode(&result)) {
    const uint16_t pulseCount = (result.rawlen > 1) ? static_cast<uint16_t>(result.rawlen - 1) : 0;
    const String detectedName = typeToString(result.decode_type);

    if (result.overflow) {
      if (state == CaptureState::Waiting) {
        diagnostic = {};
        diagnostic.code = CaptureDiagCode::Overflow;
        copyLabel(diagnostic.detectedProtocol, sizeof(diagnostic.detectedProtocol),
                  detectedName.c_str(), detectedName.length());
        diagnostic.detectedBits = result.bits;
        diagnostic.rawLength = pulseCount;
        diagnostic.hardwareOverflow = true;
        state = CaptureState::Error;
      }
    } else if (result.repeat) {
      if (state == CaptureState::Waiting && !captured.valid()) {
        diagnostic = {};
        diagnostic.code = CaptureDiagCode::UnsupportedProtocol;
        copyLabel(diagnostic.detectedProtocol, sizeof(diagnostic.detectedProtocol),
                  detectedName.c_str(), detectedName.length());
        diagnostic.detectedBits = result.bits;
        diagnostic.rawLength = pulseCount;
      }
    } else {
      const Protocol* protocol = findProtocol(detectedName.c_str(), detectedName.length());
      if (protocol && protocol->accepts(result.bits)) {
        if (state != CaptureState::Captured) {
          captured = {};
          captured.kind = SignalKind::Decoded;
          captured.protocol = protocol;
          captured.value = result.value;
          captured.bits = result.bits;
          copyLabel(captured.detectedProtocol, sizeof(captured.detectedProtocol),
                    detectedName.c_str(), detectedName.length());
          captured.detectedBits = result.bits;
          diagnostic = {};
          if (state == CaptureState::Waiting) {
            state = CaptureState::Captured;
          }
        }
      } else if (state == CaptureState::Waiting) {
        if (result.rawbuf != nullptr && pulseCount >= IR_RAW_MIN_LEN &&
            pulseCount <= IR_RAW_MAX_LEN) {
          captured = {};
          captured.kind = SignalKind::Raw;
          captured.rawLength = pulseCount;
          captured.rawFreqKhz = IR_RAW_CARRIER_KHZ;
          copyLabel(captured.detectedProtocol, sizeof(captured.detectedProtocol),
                    detectedName.c_str(), detectedName.length());
          captured.detectedBits = result.bits;
          for (uint16_t i = 0; i < pulseCount; ++i) {
            capturedRaw[i] = tickToUsec(result.rawbuf[i + 1]);
          }
          diagnostic = {};
          state = CaptureState::Captured;
        } else if (pulseCount > IR_RAW_MAX_LEN) {
          diagnostic = {};
          diagnostic.code = CaptureDiagCode::Overflow;
          copyLabel(diagnostic.detectedProtocol, sizeof(diagnostic.detectedProtocol),
                    detectedName.c_str(), detectedName.length());
          diagnostic.detectedBits = result.bits;
          diagnostic.rawLength = pulseCount;
          diagnostic.hardwareOverflow = false;
          state = CaptureState::Error;
        } else {
          diagnostic = {};
          diagnostic.code = CaptureDiagCode::UnsupportedProtocol;
          copyLabel(diagnostic.detectedProtocol, sizeof(diagnostic.detectedProtocol),
                    detectedName.c_str(), detectedName.length());
          diagnostic.detectedBits = result.bits;
          diagnostic.rawLength = pulseCount;
          state = CaptureState::Error;
        }
      }
    }
    receiver.resume();
  }
  xSemaphoreGive(mutex);
}
