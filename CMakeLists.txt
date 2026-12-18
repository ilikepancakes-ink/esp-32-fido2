cmake_minimum_required(VERSION 3.16)

# Hardening: build ONLY main, bt (NimBLE BLE transport) and their
# explicit dependencies. Without this,
# ESP-IDF compiles every component in the tree (Wi-Fi, WPA supplicant,
# lwIP, MQTT, HTTP server...) into the build even if unused.
# CONFIG_ESP_WIFI_ENABLED is promptless in IDF 5.5 and cannot be turned
# off in sdkconfig; excluding the component is the real switch.
set(COMPONENTS main bt)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(esp32_fido_key)
