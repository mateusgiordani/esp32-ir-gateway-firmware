#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "config.h"

template <size_t Capacity>
struct FixedBody {
  size_t received;
  bool invalid;
  char data[Capacity];

  void append(const uint8_t* bytes, size_t length, size_t index, size_t total) {
    if (invalid || total > sizeof(data) || index != received ||
        index > total || length > total - index) {
      invalid = true;
      return;
    }
    memcpy(data + index, bytes, length);
    received += length;
  }

  bool complete(size_t total) const {
    return !invalid && total > 0 && total == received;
  }
};

using SendBody = FixedBody<API_SEND_MAX>;
using PanelBody = FixedBody<PANEL_BODY_MAX>;
