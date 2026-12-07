#include <Arduino.h>

#include "config.h"
#include "ir_service.h"
#include "network_manager.h"
#include "storage_handler.h"

StorageHandler storage;
IRService irService;
NetworkManager network;
bool ready = false;

void setup() {
  Serial.begin(SERIAL_BAUD);
  if (!storage.begin()) Serial.println("NVS indisponivel.");
  ready = irService.begin(&storage) && network.init(storage, irService);
  if (!ready) {
    Serial.println("Falha ao iniciar o gateway.");
    return;
  }
  if (network.tryConnectFromStorage()) {
    network.startNormalMode();
  } else {
    network.startConfigMode();
  }
}

void loop() {
  if (ready) {
    network.loop();
    irService.loop(millis());
  }
  delay(1);
}
