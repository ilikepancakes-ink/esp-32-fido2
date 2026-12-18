#pragma once
// BLE transport: CTAP over GATT FIDO service 0xFFFD (NimBLE only).
//
// Pairing policy: new bonding is allowed only in the first 5 minutes
// after plug-in. After that, only already-bonded peers may connect.
// Replug the key to pair a new device. LE Secure Connections with
// bonding; FIDO characteristics require an encrypted link.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void fido_ble_init(void);

// Called by the shared CTAP dispatch (ctap task) with a finished CBOR
// response for the BLE channel; fragmented onto fidoStatus notifies.
void ble_send_response(const uint8_t *data, size_t len);

// Keepalive frame (0x82) with status 1=processing, 2=UP needed.
void ble_send_keepalive(uint8_t status);

// FIDO BLE advertising control (companion app Start/Stop Bluetooth).
// Disabling stops advertising; an existing connection is untouched
// and advertising stays off after disconnect until re-enabled.
void ble_set_advertising_enabled(bool enabled);
bool ble_advertising_enabled(void);
