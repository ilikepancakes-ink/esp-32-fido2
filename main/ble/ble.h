#pragma once
// BLE transport: CTAP over GATT FIDO service 0xFFFD (NimBLE only).
//
// Pairing policy: new bonding is allowed only in the first 5 minutes
// after plug-in. After that, only already-bonded peers may connect.
// Replug the key to pair a new device. LE Secure Connections with
// bonding; FIDO characteristics require an encrypted link.
#include <stddef.h>
#include <stdint.h>

void fido_ble_init(void);

// Called by the shared CTAP dispatch (ctap task) with a finished CBOR
// response for the BLE channel; fragmented onto fidoStatus notifies.
void ble_send_response(const uint8_t *data, size_t len);

// Keepalive frame (0x82) with status 1=processing, 2=UP needed.
void ble_send_keepalive(uint8_t status);
