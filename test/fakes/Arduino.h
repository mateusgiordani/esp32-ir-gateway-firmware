#pragma once

#include <string>

using String = std::string;
struct FakeMutex { bool held = false; };
using SemaphoreHandle_t = FakeMutex*;
constexpr int pdTRUE = 1;
constexpr unsigned portMAX_DELAY = 0xffffffff;
extern FakeMutex fakeMutex;

inline SemaphoreHandle_t xSemaphoreCreateMutex() {
  fakeMutex.held = false;
  return &fakeMutex;
}

inline int xSemaphoreTake(SemaphoreHandle_t mutex, unsigned) {
  if (mutex->held) return 0;
  mutex->held = true;
  return pdTRUE;
}

inline void xSemaphoreGive(SemaphoreHandle_t mutex) { mutex->held = false; }
