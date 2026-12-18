#pragma once
// CTAPHID transport (FIDO2 over USB HID), milestone 2.
//
// INIT/PING/WINK handled in transport; CBOR messages are queued to a
// dedicated CTAP task (crypto + user-presence waits never run in the
// TinyUSB callback context). Channel busy/cancel semantics: while a
// CBOR operation is in flight, other channels get CHANNEL_BUSY and
// CTAPHID_CANCEL on the busy channel aborts the user-presence wait.
// Keepalive (UP-needed) is emitted by the CTAP core via callback.
//
// CID handling is spec-clean: channel IDs are big-endian on the wire,
// allocated sequentially from 1, broadcast is 0xFFFFFFFF.
#include <stdbool.h>
#include <stdint.h>

#define CTAPHID_REPORT_SIZE 64
#define CTAPHID_MAX_MESSAGE_SIZE 8192

void ctaphid_init(void);

// Feed one 64-byte HID output report from the host (TinyUSB task ctx).
void ctaphid_on_report(const uint8_t report[CTAPHID_REPORT_SIZE]);

// TinyUSB HID report-complete callback hook: gives the TX task's
// completion semaphore. A dedicated TX task is the only caller of
// tud_hid_report; RX reports are queued out of TinyUSB context too.
// (App-loop/callback pumping behind a spinlock wedged after one
// response; see ctaphid.c.)
void ctaphid_on_tx_complete(void);

// No-op now (TX/RX have their own tasks); kept for app loop.
void ctaphid_task(void);

// Shared CTAP dispatch for non-USB transports. BLE uses a fixed
// pseudo-CID; responses/keepalives for it route to ble_send_*.
#define FIDO_BLE_CID 0xB1E00001u
// Returns false if another operation is in flight (channel busy).
bool ctaphid_submit_cbor(uint32_t cid, const uint8_t *data, uint16_t len);
void ctaphid_cancel(uint32_t cid);
void ctaphid_clear_cancel(void);
