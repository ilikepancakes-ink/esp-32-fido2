#pragma once
// Crypto primitives for the CTAP core, built only on mbedTLS primitives
// (SHA-256/HMAC, AES, GCM, ECP/ECDSA) plus standard constructions
// implemented here from HMAC: HKDF-SHA256 (RFC 5869) and
// PBKDF2-HMAC-SHA256 (RFC 8018). Hand-rolling those two from the HMAC
// primitive avoids enabling extra mbedTLS modules (HKDF/PKCS5) and keeps
// the audited surface small; both are simple, standard, and covered by
// the host-side test harness indirectly via PIN/credential flows.
//
// Fail-closed rule: any RNG or crypto failure returns false and the
// caller aborts the CTAP operation. No fallback to weak randomness.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Hardware RNG (esp_fill_random) with sanity checks: two independent
// reads must differ and be non-zero. Returns false on any suspicion.
bool crypto_random(uint8_t *buf, size_t len);

void crypto_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *data, size_t data_len, uint8_t out[32]);
// HMAC over two concatenated parts (avoids copying authData||hash).
void crypto_hmac_sha256_2(const uint8_t *key, size_t key_len,
                          const uint8_t *d1, size_t l1,
                          const uint8_t *d2, size_t l2, uint8_t out[32]);

// HKDF-SHA256. salt may be NULL (zeros). info may be NULL if info_len 0.
bool crypto_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                        const uint8_t *salt, size_t salt_len,
                        const uint8_t *info, size_t info_len,
                        uint8_t *out, size_t out_len);

// Optional progress callback invoked periodically during long KDF work
// (PBKDF2), so the caller can send CTAPHID keepalives. NULL = none.
typedef void (*crypto_progress_cb_t)(void);
void crypto_set_progress_cb(crypto_progress_cb_t cb);

// PBKDF2-HMAC-SHA256, single 32-byte block output (all we need).
void crypto_pbkdf2_sha256_32(const uint8_t *password, size_t password_len,
                             const uint8_t *salt, size_t salt_len,
                             uint32_t iterations, uint8_t out[32]);

bool crypto_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);
void crypto_zeroize(void *buf, size_t len);

// --- P-256 ---
// Generate a fresh keypair. priv is the 32-byte scalar.
bool crypto_p256_keygen(uint8_t priv[32], uint8_t pub_x[32], uint8_t pub_y[32]);
// Public key from a private scalar; validates 1 <= d < n.
bool crypto_p256_pub_from_priv(const uint8_t priv[32],
                               uint8_t pub_x[32], uint8_t pub_y[32]);
// ECDSA sign SHA-256(data1||data2); DER signature out, *sig_len in/out.
bool crypto_p256_sign(const uint8_t priv[32],
                      const uint8_t *d1, size_t l1,
                      const uint8_t *d2, size_t l2,
                      uint8_t *sig, size_t *sig_len);
// ECDH: shared secret = X coordinate of priv * peer_pub. Validates the
// peer point is on-curve and not infinity.
bool crypto_p256_ecdh(const uint8_t priv[32],
                      const uint8_t peer_x[32], const uint8_t peer_y[32],
                      uint8_t shared_x[32]);
// Map 48 bytes of key material to a valid scalar in [1, n-1] via
// (x mod (n-1)) + 1, per FIPS 186-4 extra-bits method.
bool crypto_p256_scalar_from_48(const uint8_t in[48], uint8_t priv[32]);

// --- AES-256 ---
// CBC encrypt/decrypt, len must be a multiple of 16. iv is explicit.
bool crypto_aes256_cbc_encrypt(const uint8_t key[32], const uint8_t iv[16],
                               const uint8_t *in, uint8_t *out, size_t len);
bool crypto_aes256_cbc_decrypt(const uint8_t key[32], const uint8_t iv[16],
                               const uint8_t *in, uint8_t *out, size_t len);
// GCM encrypt/decrypt with 16-byte tag appended/expected separately.
bool crypto_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *in, uint8_t *out, size_t len,
                               uint8_t tag[16]);
bool crypto_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *in, uint8_t *out, size_t len,
                               const uint8_t tag[16]);
