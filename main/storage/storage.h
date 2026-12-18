#pragma once
// Credential storage in the dedicated "creds" NVS partition.
//
// Dev-stage honesty: the partition is NOT encrypted yet (NVS encryption
// + flash encryption arrive together at production lockdown). What is
// protected today:
//  - Resident credential records are AES-256-GCM wrapped under a key
//    HKDF-derived from the device master secret, so a raw NVS dump does
//    not directly reveal RP/user metadata.
//  - Credential private keys are never stored at all: they are
//    HKDF-derived from the master secret + credential ID + RP ID hash.
//  - The master secret itself and the PIN verifier are stored in NVS
//    plaintext until lockdown. Anyone with flash readout today wins;
//    that is exactly what flash encryption at lockdown closes.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define STORAGE_MAX_RESIDENT 32
#define STORAGE_CRED_ID_LEN 32
#define STORAGE_MAX_RP_ID 128
#define STORAGE_MAX_USER_ID 64
#define STORAGE_MAX_NAME 64

typedef struct {
    uint8_t cred_id[STORAGE_CRED_ID_LEN];
    char rp_id[STORAGE_MAX_RP_ID + 1];
    uint8_t user_id[STORAGE_MAX_USER_ID];
    uint8_t user_id_len;
    char user_name[STORAGE_MAX_NAME + 1];
    char user_display[STORAGE_MAX_NAME + 1];
    uint8_t cred_protect;  // CTAP credProtect level 1..3 (default 1)
} resident_cred_t;

// Authenticator configuration (authenticatorConfig / setMinPINLength).
#define STORAGE_MAX_MINPIN_RPIDS 4
typedef struct {
    uint8_t min_pin_length;   // current floor, default 4, only increases
    bool force_pin_change;
    bool always_uv;
    uint8_t minpin_rpid_count;
    char minpin_rpids[STORAGE_MAX_MINPIN_RPIDS][STORAGE_MAX_RP_ID + 1];
} auth_config_t;

#define STORAGE_LARGE_BLOB_MAX 2048

typedef struct {
    bool pin_set;
    uint8_t salt[16];
    uint8_t verifier[32];  // PBKDF2(LEFT(SHA256(pin),16), salt)
    uint8_t retries;       // remaining, persisted across power cycles
    uint8_t pin_length;    // length only (for minPINLength force-change
                           // checks); 0 = unknown (pre-upgrade PIN)
} pin_config_t;

// Open the creds partition; generate the master secret on first boot.
bool storage_init(void);
// Copy the 32-byte device master secret out. Caller zeroizes.
bool storage_master_secret(uint8_t out[32]);

uint32_t storage_sign_count(void);
// Increment + persist + return the new value (0 on storage failure).
uint32_t storage_sign_count_increment(void);

bool storage_pin_load(pin_config_t *cfg);
bool storage_pin_save(const pin_config_t *cfg);

// Resident credentials. save() replaces an existing record with the
// same (rp_id, user_id) pair per CTAP discoverable-credential rules,
// else takes a free slot; false if the store is full.
bool storage_resident_save(const resident_cred_t *cred);
int storage_resident_count(void);
// Load slot i (0..MAX-1); false if empty/corrupt.
bool storage_resident_load(int slot, resident_cred_t *cred);
bool storage_resident_delete(int slot);
// Overwrite a specific slot (credMgmt updateUserInformation).
bool storage_resident_save_slot(int slot, const resident_cred_t *cred);

bool storage_auth_config_load(auth_config_t *cfg);
bool storage_auth_config_save(const auth_config_t *cfg);

// Serialized large-blob array (CBOR array || LEFT(SHA256,16)), stored
// AES-256-GCM wrapped like resident records. Load returns the default
// empty array (0x80 || hash) when nothing was ever written.
bool storage_large_blob_load(uint8_t *buf, size_t cap, size_t *len);
bool storage_large_blob_save(const uint8_t *buf, size_t len);

// Revocation denylist: credential private keys are derived statelessly,
// so deleting a resident record alone would not stop allowList use.
// Deleted/replaced credential IDs are recorded by SHA-256 hash and
// refused in GetAssertion. Bounded; oldest entries are dropped first
// (documented limit -- reset clears the list with everything else).
#define STORAGE_MAX_REVOKED 64
bool storage_revoke_cred(const uint8_t cred_id[STORAGE_CRED_ID_LEN]);
bool storage_cred_revoked(const uint8_t cred_id[STORAGE_CRED_ID_LEN]);

// Companion app pairing (single slot). auth_key is the ECDH-derived
// companion credential; peer identity is the bonded BLE identity
// address. Stored in the same NVS namespace, so authenticatorReset
// (storage_wipe_all) clears the companion pairing too.
typedef struct {
    bool paired;
    uint8_t auth_key[32];
    uint8_t peer_id_addr[6];
    uint8_t peer_id_type;
    uint8_t app_pub_hash[32];
} companion_config_t;
bool storage_companion_load(companion_config_t *cfg);
bool storage_companion_save(const companion_config_t *cfg);
bool storage_companion_clear(void);

// Wipe everything (master secret, PIN, credentials, counter) and
// regenerate a fresh master secret. authenticatorReset backend.
bool storage_wipe_all(void);
