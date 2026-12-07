#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "config.h"
#include "gateway_rules.h"

enum class SignalKind : uint8_t {
  Decoded = 0,
  Raw = 1,
};

constexpr uint8_t IR_RAW_MAGIC[4] = {'I', 'R', 'W', '1'};

struct SavedIRSignal {
  char name[IR_NAME_MAX + 1]{};
  SignalKind kind = SignalKind::Decoded;
  const Protocol* protocol = nullptr;
  uint64_t value = 0;
  unsigned bits = 0;
  uint16_t rawLength = 0;
  uint16_t rawFreqKhz = IR_RAW_CARRIER_KHZ;

  bool isRaw() const { return kind == SignalKind::Raw; }

  bool valid() const {
    if (!validSignalName(name, strlen(name))) return false;
    if (kind == SignalKind::Raw) {
      return rawLength >= IR_RAW_MIN_LEN && rawLength <= IR_RAW_MAX_LEN &&
             rawFreqKhz == IR_RAW_CARRIER_KHZ;
    }
    return protocol != nullptr && protocol->accepts(bits) &&
           (bits == 64 || (value >> bits) == 0);
  }
};

inline bool validRawTimings(const uint16_t* rawData, uint16_t rawLength, uint16_t freqKhz) {
  if (!rawData || rawLength < IR_RAW_MIN_LEN || rawLength > IR_RAW_MAX_LEN ||
      freqKhz != IR_RAW_CARRIER_KHZ) {
    return false;
  }
  for (uint16_t i = 0; i < rawLength; ++i) {
    if (rawData[i] == 0) return false;
  }
  return true;
}

inline size_t encodeRawSignalBlob(const SavedIRSignal& signal, const uint16_t* rawData,
                                  uint8_t* out, size_t outCap) {
  if (!out || !signal.isRaw() || !signal.valid() ||
      !validRawTimings(rawData, signal.rawLength, signal.rawFreqKhz)) {
    return 0;
  }
  const size_t nameLen = strlen(signal.name);
  const size_t totalSize =
      IR_RAW_BLOB_HEADER_SIZE + nameLen + (static_cast<size_t>(signal.rawLength) * 2U);
  if (totalSize > outCap || totalSize > IR_RAW_BLOB_MAX) return 0;

  memcpy(out, IR_RAW_MAGIC, sizeof(IR_RAW_MAGIC));
  out[4] = static_cast<uint8_t>(nameLen);
  out[5] = static_cast<uint8_t>(signal.rawFreqKhz);
  out[6] = static_cast<uint8_t>(signal.rawLength & 0xFFU);
  out[7] = static_cast<uint8_t>((signal.rawLength >> 8) & 0xFFU);
  memcpy(out + IR_RAW_BLOB_HEADER_SIZE, signal.name, nameLen);

  size_t offset = IR_RAW_BLOB_HEADER_SIZE + nameLen;
  for (uint16_t i = 0; i < signal.rawLength; ++i) {
    out[offset++] = static_cast<uint8_t>(rawData[i] & 0xFFU);
    out[offset++] = static_cast<uint8_t>((rawData[i] >> 8) & 0xFFU);
  }
  return totalSize;
}

inline bool parseRawSignalBlob(const uint8_t* data, size_t size, SavedIRSignal& outMeta,
                               uint16_t* outRaw = nullptr, size_t outRawCap = 0) {
  outMeta = {};
  if (!data || size < IR_RAW_BLOB_HEADER_SIZE || size > IR_RAW_BLOB_MAX) return false;
  if (memcmp(data, IR_RAW_MAGIC, sizeof(IR_RAW_MAGIC)) != 0) return false;

  const size_t nameLen = data[4];
  const uint16_t freqKhz = data[5];
  const uint16_t rawLen = static_cast<uint16_t>(data[6]) |
                          (static_cast<uint16_t>(data[7]) << 8);
  if (nameLen < IR_NAME_MIN || nameLen > IR_NAME_MAX ||
      freqKhz != IR_RAW_CARRIER_KHZ ||
      rawLen < IR_RAW_MIN_LEN || rawLen > IR_RAW_MAX_LEN) {
    return false;
  }

  const size_t expectedSize =
      IR_RAW_BLOB_HEADER_SIZE + nameLen + (static_cast<size_t>(rawLen) * 2U);
  if (size != expectedSize) return false;

  const char* namePtr = reinterpret_cast<const char*>(data + IR_RAW_BLOB_HEADER_SIZE);
  if (!validSignalName(namePtr, nameLen)) return false;
  if (outRaw && outRawCap < rawLen) return false;

  size_t offset = IR_RAW_BLOB_HEADER_SIZE + nameLen;
  for (uint16_t i = 0; i < rawLen; ++i) {
    const uint16_t val = static_cast<uint16_t>(data[offset]) |
                         (static_cast<uint16_t>(data[offset + 1]) << 8);
    offset += 2;
    if (val == 0) return false;
    if (outRaw) outRaw[i] = val;
  }

  memcpy(outMeta.name, namePtr, nameLen);
  outMeta.name[nameLen] = '\0';
  outMeta.kind = SignalKind::Raw;
  outMeta.protocol = nullptr;
  outMeta.value = 0;
  outMeta.bits = 0;
  outMeta.rawLength = rawLen;
  outMeta.rawFreqKhz = freqKhz;
  return outMeta.valid();
}

enum class SaveSignalResult {
  Saved,
  Updated,
  InvalidName,
  InvalidSignal,
  NoCapture,
  DuplicateName,
  Full,
  PayloadTooLarge,
  StorageError,
  Busy,
};

enum class DeleteSignalResult {
  Deleted,
  NotFound,
  InvalidName,
  StorageError,
  Busy,
};

class SignalPersistence {
public:
  virtual ~SignalPersistence() = default;
  virtual bool loadSlot(size_t slot, SavedIRSignal& out) = 0;
  virtual bool loadSlotRaw(size_t slot, uint16_t* outRaw, size_t maxLen,
                           uint16_t& outLen, uint16_t& outFreqKhz) = 0;
  virtual bool saveSlot(size_t slot, const SavedIRSignal& signal,
                        const uint16_t* rawData = nullptr) = 0;
  virtual bool removeSlot(size_t slot) = 0;
};

class IRSignalStore {
public:
  void bind(SignalPersistence* backend) { persistence = backend; }

  void reload() {
    for (size_t index = 0; index < IR_SAVED_MAX; ++index) {
      occupied[index] = false;
      slots[index] = {};
      if (persistence) {
        SavedIRSignal loaded{};
        if (persistence->loadSlot(index, loaded) && loaded.valid()) {
          slots[index] = loaded;
          occupied[index] = true;
        }
      }
    }
  }

  size_t count() const {
    size_t total = 0;
    for (size_t index = 0; index < IR_SAVED_MAX; ++index) {
      if (occupied[index]) ++total;
    }
    return total;
  }

  size_t list(SavedIRSignal* out, size_t maxCount) const {
    size_t written = 0;
    for (size_t index = 0; index < IR_SAVED_MAX && written < maxCount; ++index) {
      if (occupied[index]) out[written++] = slots[index];
    }
    return written;
  }

  bool find(const char* name, size_t nameLength, SavedIRSignal& out) const {
    if (!validSignalName(name, nameLength)) return false;
    const int index = findSlot(name, nameLength);
    if (index < 0) return false;
    out = slots[index];
    return true;
  }

  bool loadRaw(const char* name, size_t nameLength, SavedIRSignal& outMeta,
               uint16_t* outRaw, size_t maxLen) const {
    if (!validSignalName(name, nameLength) || !outRaw) return false;
    const int index = findSlot(name, nameLength);
    if (index < 0 || !slots[index].isRaw()) return false;
    if (!persistence) return false;
    uint16_t loadedLen = 0;
    uint16_t loadedFreq = 0;
    if (!persistence->loadSlotRaw(static_cast<size_t>(index), outRaw, maxLen,
                                  loadedLen, loadedFreq)) {
      return false;
    }
    if (!validRawTimings(outRaw, loadedLen, loadedFreq)) return false;
    outMeta = slots[index];
    outMeta.rawLength = loadedLen;
    outMeta.rawFreqKhz = loadedFreq;
    return true;
  }

  SaveSignalResult save(const char* name, size_t nameLength, const Protocol& protocol,
                        uint64_t value, unsigned bits, bool overwrite = false) {
    if (!validSignalName(name, nameLength)) return SaveSignalResult::InvalidName;
    if (!protocol.accepts(bits) || (bits < 64 && (value >> bits) != 0)) {
      return SaveSignalResult::InvalidSignal;
    }

    const int existing = findSlot(name, nameLength);
    if (existing >= 0 && !overwrite) return SaveSignalResult::DuplicateName;

    int targetSlot = existing;
    if (targetSlot < 0) {
      for (size_t index = 0; index < IR_SAVED_MAX; ++index) {
        if (!occupied[index]) {
          targetSlot = static_cast<int>(index);
          break;
        }
      }
      if (targetSlot < 0) return SaveSignalResult::Full;
    }

    SavedIRSignal record{};
    memcpy(record.name, name, nameLength);
    record.name[nameLength] = '\0';
    record.kind = SignalKind::Decoded;
    record.protocol = &protocol;
    record.value = value;
    record.bits = bits;

    if (persistence && !persistence->saveSlot(static_cast<size_t>(targetSlot), record, nullptr)) {
      return SaveSignalResult::StorageError;
    }

    slots[targetSlot] = record;
    occupied[targetSlot] = true;
    return existing >= 0 ? SaveSignalResult::Updated : SaveSignalResult::Saved;
  }

  SaveSignalResult saveRaw(const char* name, size_t nameLength, const uint16_t* rawData,
                           uint16_t rawLength, uint16_t freqKhz = IR_RAW_CARRIER_KHZ,
                           bool overwrite = false) {
    if (!validSignalName(name, nameLength)) return SaveSignalResult::InvalidName;
    if (rawLength > IR_RAW_MAX_LEN) return SaveSignalResult::PayloadTooLarge;
    if (!validRawTimings(rawData, rawLength, freqKhz)) {
      return SaveSignalResult::InvalidSignal;
    }

    const int existing = findSlot(name, nameLength);
    if (existing >= 0 && !overwrite) return SaveSignalResult::DuplicateName;

    int targetSlot = existing;
    if (targetSlot < 0) {
      for (size_t index = 0; index < IR_SAVED_MAX; ++index) {
        if (!occupied[index]) {
          targetSlot = static_cast<int>(index);
          break;
        }
      }
      if (targetSlot < 0) return SaveSignalResult::Full;
    }

    SavedIRSignal record{};
    memcpy(record.name, name, nameLength);
    record.name[nameLength] = '\0';
    record.kind = SignalKind::Raw;
    record.rawLength = rawLength;
    record.rawFreqKhz = freqKhz;

    if (persistence && !persistence->saveSlot(static_cast<size_t>(targetSlot), record, rawData)) {
      return SaveSignalResult::StorageError;
    }

    slots[targetSlot] = record;
    occupied[targetSlot] = true;
    return existing >= 0 ? SaveSignalResult::Updated : SaveSignalResult::Saved;
  }

  DeleteSignalResult remove(const char* name, size_t nameLength) {
    if (!validSignalName(name, nameLength)) return DeleteSignalResult::InvalidName;
    const int existing = findSlot(name, nameLength);
    if (existing < 0) return DeleteSignalResult::NotFound;

    if (persistence && !persistence->removeSlot(static_cast<size_t>(existing))) {
      return DeleteSignalResult::StorageError;
    }

    occupied[existing] = false;
    slots[existing] = {};
    return DeleteSignalResult::Deleted;
  }

private:
  int findSlot(const char* name, size_t nameLength) const {
    for (size_t index = 0; index < IR_SAVED_MAX; ++index) {
      if (occupied[index] &&
          sameNameIgnoreCase(slots[index].name, strlen(slots[index].name), name, nameLength)) {
        return static_cast<int>(index);
      }
    }
    return -1;
  }

  SignalPersistence* persistence = nullptr;
  SavedIRSignal slots[IR_SAVED_MAX]{};
  bool occupied[IR_SAVED_MAX]{};
};
