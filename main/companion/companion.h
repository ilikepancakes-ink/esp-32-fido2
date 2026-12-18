#pragma once
// Companion app channel: a SEPARATE custom BLE GATT service, distinct
// from the FIDO 0xFFFD service, for the Android companion app.
//
// Service      8f2e0001-5c3a-4d1e-9a77-2b6f0c1d4e50
// Command      8f2e0002-5c3a-4d1e-9a77-2b6f0c1d4e50  (write, encrypted)
// Response     8f2e0003-5c3a-4d1e-9a77-2b6f0c1d4e50  (notify, encrypted)
// Status       8f2e0004-5c3a-4d1e-9a77-2b6f0c1d4e50  (read/notify, enc)
//
// Pairing model: exactly ONE companion app at a time. Flow:
//  1. Hold BOOT 3 seconds: LED rapidly blinks blue, 120s window.
//  2. App connects over this BLE companion channel and starts pairing
//     (ECDH exchange, tentative auth key, device session id).
//  3. App prompts for the key PIN if one is set.
//  4. User plugs the key into the phone over USB OTG; the app proves
//     possession of the tentative auth key for that exact session id
//     over a custom CTAPHID vendor command (0x41), the key verifies
//     the PIN with the ClientPIN verifier and requires a touch, then
//     stores the companion credential. The USB step binds approval to
//     the specific Bluetooth session that started pairing.
// This is NOT FIDO authentication and NOT WebAuthn/passkey enrollment:
// no MakeCredential/GetAssertion, no resident credential is created.
// It reuses ClientPIN components (P-256 ECDH, HKDF, PIN hash
// verification, HMAC) inside the custom companion protocol. BLE is
// used afterwards for management sessions authenticated with the
// stored credential. If a companion is already paired, the
// BOOT hold is ignored completely: no re-pairing takeover. Unpairing
// requires the paired app, the key PIN (if set) and a touch, or a
// full authenticatorReset, which wipes the companion slot with
// everything else.
//
// Session model: HELLO/AUTH challenge-response with the stored auth
// key (fresh nonces both sides, HMAC proof, replay resistant), then
// every command carries a strictly increasing sequence number and a
// truncated HMAC tag under a per-session key. Management commands
// additionally verify the key PIN through the same verifier and
// retry counter as CTAP ClientPIN and require a physical touch.
// The companion channel is never a PIN bypass.
#include <stdbool.h>
#include <stdint.h>

#include "host/ble_gatt.h"
#include "host/ble_hs.h"

void companion_init(void);

// GATT access callbacks, registered by ble.c.
int companion_access_cmd(uint16_t conn, uint16_t attr,
                         struct ble_gatt_access_ctxt *ctxt, void *arg);
int companion_access_resp(uint16_t conn, uint16_t attr,
                          struct ble_gatt_access_ctxt *ctxt, void *arg);
int companion_access_status(uint16_t conn, uint16_t attr,
                            struct ble_gatt_access_ctxt *ctxt, void *arg);
extern uint16_t companion_resp_handle;
extern uint16_t companion_status_handle;

void companion_on_connect(uint16_t conn, const ble_addr_t *peer_id);
void companion_on_disconnect(void);
bool companion_is_paired(void);
bool companion_pairing_active(void);

// USB pairing approval (CTAPHID vendor command 0x41): payload is
// session_id[16] || proof[32] || pin_len[1] || pin[pin_len], where
// proof = HMAC(tentative_auth_key, "companion-usb-approve-v1" ||
// session_id) from the BLE pairing session. Verifies session binding,
// proof, key PIN (if set) and touch before storing the credential.
// Returns companion status byte.
uint8_t companion_pair_over_usb(uint32_t cid, const uint8_t *payload, size_t len);
