#pragma once

#include <stdint.h>

constexpr uint16_t kRawTick = 2;

enum decode_type_t {
  UNKNOWN,
  NEC,
  SAMSUNG,
  SONY,
  JVC,
  PANASONIC,
  COOLIX,
  MIDEA,
  DAIKIN,
  MIRAGE,
  NEC_LIKE,
  LG,
};

struct decode_results {
  bool overflow = false;
  bool repeat = false;
  decode_type_t decode_type = UNKNOWN;
  uint64_t value = 0;
  unsigned bits = 0;
  uint16_t* rawbuf = nullptr;
  uint16_t rawlen = 0;
};

extern bool receiverPaused;
extern bool frameReady;
extern decode_results frame;

class IRrecv {
public:
  IRrecv(unsigned, unsigned, uint8_t = 50) {}
  void enableIRIn(bool = false) { resume(); }
  void pause() { receiverPaused = true; }
  void resume() {
    receiverPaused = false;
    frameReady = false;
  }
  bool decode(decode_results* result) {
    if (!frameReady || receiverPaused) return false;
    *result = frame;
    return true;
  }
};
