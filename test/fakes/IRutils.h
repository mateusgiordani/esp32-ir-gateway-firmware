#pragma once

#include "Arduino.h"
#include "IRrecv.h"

inline String typeToString(decode_type_t type) {
  const char* names[] = {
      "UNKNOWN", "NEC",    "SAMSUNG", "SONY",     "JVC", "PANASONIC",
      "COOLIX",  "MIDEA",  "DAIKIN",  "MIRAGE",   "NEC_LIKE", "LG",
  };
  return names[type];
}

inline decode_type_t strToDecodeType(const char* name) {
  for (const auto type : {NEC, SAMSUNG, SONY, JVC, PANASONIC}) {
    if (typeToString(type) == name) return type;
  }
  return UNKNOWN;
}
