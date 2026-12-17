#pragma once

// BLE transport (CTAP over GATT service 0xFFFD) - LATER milestone.
// Bluetooth is compiled OUT entirely in milestone 1
// (CONFIG_BT_ENABLED=n). When BLE returns it will be NimBLE only,
// never Bluedroid / Bluetooth Classic, advertising only inside a
// button-triggered pairing window.
