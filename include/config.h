#pragma once

#include <stddef.h>

constexpr unsigned IR_PIN_SEND = 4;
constexpr unsigned IR_PIN_RECV = 14;
constexpr unsigned IR_RX_BUFFER = 1024;
constexpr unsigned IR_RX_TIMEOUT_MS = 50;
constexpr unsigned IR_RAW_MIN_LEN = 6;
constexpr unsigned IR_RAW_MAX_LEN = 448;
constexpr unsigned IR_RAW_CARRIER_KHZ = 38;
constexpr size_t IR_RAW_BLOB_HEADER_SIZE = 8;

constexpr unsigned WIFI_CONNECT_TIMEOUT_MS = 20000;
constexpr unsigned WIFI_RECONNECT_INTERVAL_MS = 15000;
constexpr unsigned RESTART_DELAY_MS = 2500;
constexpr unsigned SERIAL_BAUD = 115200;

constexpr char AP_IP_ADDR[] = "192.168.4.1";
constexpr char LEGACY_CREDENTIALS_PATH[] = "/wifi.json";
constexpr unsigned API_SEND_MAX = 256;
constexpr unsigned PANEL_BODY_MAX = 512;
constexpr unsigned CONFIG_FORM_MAX = 1024;

constexpr size_t IR_SAVED_MAX = 16;
constexpr size_t IR_NAME_MIN = 1;
constexpr size_t IR_NAME_MAX = 16;
constexpr size_t IR_RAW_BLOB_MAX =
    IR_RAW_BLOB_HEADER_SIZE + IR_NAME_MAX + (IR_RAW_MAX_LEN * sizeof(uint16_t));
constexpr unsigned IR_CAPTURE_TIMEOUT_MS = 15000;

constexpr size_t ADMIN_PASSWORD_MIN = 8;
constexpr size_t ADMIN_PASSWORD_MAX = 64;
constexpr size_t ADMIN_SALT_LEN = 16;
constexpr size_t ADMIN_HASH_LEN = 32;
constexpr unsigned ADMIN_PBKDF2_ITERS = 10000;
constexpr unsigned SESSION_TIMEOUT_MS = 1800000;
constexpr size_t SESSION_MAX_COUNT = 8;
constexpr size_t LOGIN_LIMITER_MAX_PEERS = 8;
