#pragma once

#include "Arduino.h"
#include "IRrecv.h"

#define SEND_NEC 1
#define DECODE_NEC 1
#define SEND_SAMSUNG 1
#define DECODE_SAMSUNG 1
#define SEND_SONY 1
#define DECODE_SONY 1
#define SEND_JVC 1
#define DECODE_JVC 1
#define SEND_PANASONIC 1
#define DECODE_PANASONIC 1
#define SEND_RAW 1

extern bool senderResult;
extern bool senderRanWithReceiverPausedAndMutexHeld;
extern unsigned sendCount;
extern unsigned rawSendCount;
extern uint16_t lastRawLen;
extern uint16_t lastRawFreq;
extern uint16_t lastRawFirst;
extern uint16_t lastRawLast;

class IRsend {
public:
  explicit IRsend(unsigned) {}
  void begin() {}
  bool send(decode_type_t, uint64_t, unsigned) {
    ++sendCount;
    senderRanWithReceiverPausedAndMutexHeld = receiverPaused && fakeMutex.held;
    return senderResult;
  }
  void sendRaw(const uint16_t buf[], uint16_t len, uint16_t hz) {
    ++rawSendCount;
    lastRawLen = len;
    lastRawFreq = hz;
    lastRawFirst = len > 0 ? buf[0] : 0;
    lastRawLast = len > 0 ? buf[len - 1] : 0;
    senderRanWithReceiverPausedAndMutexHeld = receiverPaused && fakeMutex.held;
  }
};
