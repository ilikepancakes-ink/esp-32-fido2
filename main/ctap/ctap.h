#pragma once
// CTAP2 authenticator core (milestone 2).
//
// Implemented: authenticatorMakeCredential (0x01),
// authenticatorGetAssertion (0x02), authenticatorGetInfo (0x04),
// authenticatorClientPIN (0x06, pinUvAuthProtocol 2 only),
// authenticatorReset (0x07), authenticatorGetNextAssertion (0x08),
// authenticatorSelection (0x0b).
// Not implemented (honest errors, not advertised): credential
// management (0x0a), large blobs, enterprise attestation, CTAP1/U2F,
// extensions. ES256 only, packed self-attestation.
//
// Credential private keys are HKDF-derived from the device master
// secret + credential-ID nonce + RP ID hash; they are never stored.
// Resident credentials store only metadata, AES-GCM wrapped (storage/).
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Transport callbacks: keepalive while waiting for user presence, and
// cancellation polling (CTAPHID_CANCEL).
typedef struct {
    void (*keepalive)(uint32_t cid, uint8_t status);  // 1=processing 2=UP needed
    bool (*cancelled)(void);
} ctap_transport_cb_t;

void ctap_init(const ctap_transport_cb_t *cb);

// Handle one CTAP CBOR message (command byte + CBOR map). Writes the
// response (status byte + optional CBOR) into resp, sets *resp_len.
// Runs in the CTAP task context; may block on user presence.
void ctap_handle_cbor(uint32_t cid, const uint8_t *data, size_t len,
                      uint8_t *resp, size_t resp_cap, size_t *resp_len);

// --- Companion app helpers (main/companion) -------------------------------
// These reuse the exact PIN verifier, retry counter and user-presence
// path as CTAP ClientPIN. The companion channel is not a PIN bypass:
// management operations verify the key PIN here and require touch.
// Return values are CTAP status bytes (0 = OK).
bool ctap_pin_is_set(void);
uint8_t ctap_companion_set_pin(const uint8_t *pin, size_t pin_len);
uint8_t ctap_companion_verify_pin(const uint8_t *pin, size_t pin_len);
bool ctap_companion_wait_up(void);
bool ctap_companion_wait_up_cid(uint32_t cid);
void ctap_companion_keepalive(uint32_t cid, uint8_t status);
