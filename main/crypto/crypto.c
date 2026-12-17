#include "crypto.h"

#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <string.h>

#include "esp_random.h"
#include "esp_task_wdt.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/aes.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

bool crypto_random(uint8_t *buf, size_t len)
{
    if (len == 0) return true;
    uint8_t probe_a[16], probe_b[16];
    esp_fill_random(probe_a, sizeof(probe_a));
    esp_fill_random(probe_b, sizeof(probe_b));
    bool a_zero = true, b_zero = true;
    for (size_t i = 0; i < sizeof(probe_a); i++) {
        if (probe_a[i]) a_zero = false;
        if (probe_b[i]) b_zero = false;
    }
    bool same = memcmp(probe_a, probe_b, sizeof(probe_a)) == 0;
    crypto_zeroize(probe_a, sizeof(probe_a));
    crypto_zeroize(probe_b, sizeof(probe_b));
    if (a_zero || b_zero || same) return false;  // RNG stuck: fail closed
    esp_fill_random(buf, len);
    return true;
}

void crypto_zeroize(void *buf, size_t len)
{
    mbedtls_platform_zeroize(buf, len);
}

bool crypto_ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

void crypto_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    mbedtls_sha256(data, len, out, 0);
}

static void hmac_parts(const uint8_t *key, size_t key_len,
                       const uint8_t *d1, size_t l1,
                       const uint8_t *d2, size_t l2, uint8_t out[32])
{
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    // These cannot fail for SHA-256 with valid buffers; if they ever did,
    // out stays zeroed and comparisons against it fail closed.
    memset(out, 0, 32);
    if (mbedtls_md_setup(&ctx, info, 1) != 0) goto done;
    if (mbedtls_md_hmac_starts(&ctx, key, key_len) != 0) goto done;
    if (l1 && mbedtls_md_hmac_update(&ctx, d1, l1) != 0) goto done;
    if (l2 && mbedtls_md_hmac_update(&ctx, d2, l2) != 0) goto done;
    mbedtls_md_hmac_finish(&ctx, out);
done:
    mbedtls_md_free(&ctx);
}

void crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *data, size_t data_len, uint8_t out[32])
{
    hmac_parts(key, key_len, data, data_len, NULL, 0, out);
}

void crypto_hmac_sha256_2(const uint8_t *key, size_t key_len,
                          const uint8_t *d1, size_t l1,
                          const uint8_t *d2, size_t l2, uint8_t out[32])
{
    hmac_parts(key, key_len, d1, l1, d2, l2, out);
}

bool crypto_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                        const uint8_t *salt, size_t salt_len,
                        const uint8_t *info, size_t info_len,
                        uint8_t *out, size_t out_len)
{
    if (out_len > 255 * 32) return false;
    uint8_t zero_salt[32] = {0};
    if (!salt) { salt = zero_salt; salt_len = sizeof(zero_salt); }
    uint8_t prk[32];
    crypto_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    uint8_t t[32];
    size_t done = 0;
    uint8_t counter = 1;
    bool first = true;
    while (done < out_len) {
        // T(i) = HMAC(PRK, T(i-1) || info || i)
        const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
        mbedtls_md_context_t ctx;
        mbedtls_md_init(&ctx);
        bool ok = mbedtls_md_setup(&ctx, md, 1) == 0 &&
                  mbedtls_md_hmac_starts(&ctx, prk, 32) == 0;
        if (ok && !first) ok = mbedtls_md_hmac_update(&ctx, t, 32) == 0;
        if (ok && info_len) ok = mbedtls_md_hmac_update(&ctx, info, info_len) == 0;
        if (ok) ok = mbedtls_md_hmac_update(&ctx, &counter, 1) == 0;
        if (ok) ok = mbedtls_md_hmac_finish(&ctx, t) == 0;
        mbedtls_md_free(&ctx);
        if (!ok) { crypto_zeroize(prk, sizeof(prk)); crypto_zeroize(t, sizeof(t)); return false; }
        first = false;
        size_t chunk = out_len - done < 32 ? out_len - done : 32;
        memcpy(out + done, t, chunk);
        done += chunk;
        counter++;
    }
    crypto_zeroize(prk, sizeof(prk));
    crypto_zeroize(t, sizeof(t));
    return true;
}

static crypto_progress_cb_t s_progress_cb;
void crypto_set_progress_cb(crypto_progress_cb_t cb) { s_progress_cb = cb; }

void crypto_pbkdf2_sha256_32(const uint8_t *password, size_t password_len,
                             const uint8_t *salt, size_t salt_len,
                             uint32_t iterations, uint8_t out[32])
{
    // U1 = HMAC(password, salt || INT32_BE(1)); iterate and XOR.
    uint8_t block[4] = {0, 0, 0, 1};
    uint8_t u[32];
    crypto_hmac_sha256_2(password, password_len, salt, salt_len,
                         block, sizeof(block), u);
    memcpy(out, u, 32);
    for (uint32_t i = 1; i < iterations; i++) {
        // 60k iterations takes seconds; changePIN runs this twice in one
        // CTAP command and blew the 10s task watchdog (panic reboot
        // mid-changePIN). Feed it periodically: this is only ever called
        // from the watchdog-subscribed CTAP task.
        if ((i & 0x7ff) == 0) {
            esp_task_wdt_reset();
            // Also yield: idle-task watchdog is checked on both CPUs,
            // and a core hogged >10s by back-to-back PBKDF2 runs
            // (changePIN) starves idle even if our own wdt is fed.
            vTaskDelay(1);  // 1 tick (10ms at 100Hz); pdMS_TO_TICKS(1)==0 here
            if (s_progress_cb) s_progress_cb();
        }
        crypto_hmac_sha256(password, password_len, u, 32, u);
        for (int j = 0; j < 32; j++) out[j] ^= u[j];
    }
    crypto_zeroize(u, sizeof(u));
}

// --- P-256 -----------------------------------------------------------------

static int rng_cb(void *ctx, unsigned char *out, size_t len)
{
    (void)ctx;
    return crypto_random(out, len) ? 0 : MBEDTLS_ERR_ECP_RANDOM_FAILED;
}

static bool load_keypair(mbedtls_ecp_keypair *kp, const uint8_t priv[32],
                         bool with_public)
{
    mbedtls_ecp_keypair_init(kp);
    if (mbedtls_ecp_group_load(&kp->grp, MBEDTLS_ECP_DP_SECP256R1) != 0) return false;
    if (mbedtls_mpi_read_binary(&kp->d, priv, 32) != 0) return false;
    if (mbedtls_mpi_cmp_int(&kp->d, 1) < 0 ||
        mbedtls_mpi_cmp_mpi(&kp->d, &kp->grp.N) >= 0) return false;
    if (with_public) {
        if (mbedtls_ecp_mul(&kp->grp, &kp->Q, &kp->d, &kp->grp.G,
                            rng_cb, NULL) != 0) return false;
    }
    return true;
}

static bool export_pub(mbedtls_ecp_keypair *kp, uint8_t pub_x[32], uint8_t pub_y[32])
{
    return mbedtls_mpi_write_binary(&kp->Q.X, pub_x, 32) == 0 &&
           mbedtls_mpi_write_binary(&kp->Q.Y, pub_y, 32) == 0;
}

bool crypto_p256_keygen(uint8_t priv[32], uint8_t pub_x[32], uint8_t pub_y[32])
{
    mbedtls_ecp_keypair kp;
    mbedtls_ecp_keypair_init(&kp);
    bool ok = mbedtls_ecp_group_load(&kp.grp, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
              mbedtls_ecp_gen_keypair(&kp.grp, &kp.d, &kp.Q, rng_cb, NULL) == 0 &&
              mbedtls_mpi_write_binary(&kp.d, priv, 32) == 0 &&
              export_pub(&kp, pub_x, pub_y);
    mbedtls_ecp_keypair_free(&kp);
    if (!ok) crypto_zeroize(priv, 32);
    return ok;
}

bool crypto_p256_pub_from_priv(const uint8_t priv[32],
                               uint8_t pub_x[32], uint8_t pub_y[32])
{
    mbedtls_ecp_keypair kp;
    bool ok = load_keypair(&kp, priv, true) && export_pub(&kp, pub_x, pub_y);
    mbedtls_ecp_keypair_free(&kp);
    return ok;
}

bool crypto_p256_sign(const uint8_t priv[32],
                      const uint8_t *d1, size_t l1,
                      const uint8_t *d2, size_t l2,
                      uint8_t *sig, size_t *sig_len)
{
    uint8_t hash[32];
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    mbedtls_sha256_starts(&sha, 0);
    if (l1) mbedtls_sha256_update(&sha, d1, l1);
    if (l2) mbedtls_sha256_update(&sha, d2, l2);
    mbedtls_sha256_finish(&sha, hash);
    mbedtls_sha256_free(&sha);

    mbedtls_ecdsa_context ecdsa;
    mbedtls_ecdsa_init(&ecdsa);
    mbedtls_ecp_keypair kp;
    bool ok = load_keypair(&kp, priv, false);
    if (ok) {
        // Move group+scalar into the ecdsa context.
        ok = mbedtls_ecp_group_copy(&ecdsa.grp, &kp.grp) == 0 &&
             mbedtls_mpi_copy(&ecdsa.d, &kp.d) == 0;
    }
    mbedtls_ecp_keypair_free(&kp);
    if (ok) {
        ok = mbedtls_ecdsa_write_signature(&ecdsa, MBEDTLS_MD_SHA256,
                                           hash, sizeof(hash),
                                           sig, *sig_len, sig_len,
                                           rng_cb, NULL) == 0;
    }
    mbedtls_ecdsa_free(&ecdsa);
    crypto_zeroize(hash, sizeof(hash));
    return ok;
}

bool crypto_p256_ecdh(const uint8_t priv[32],
                      const uint8_t peer_x[32], const uint8_t peer_y[32],
                      uint8_t shared_x[32])
{
    mbedtls_ecp_keypair kp;
    bool ok = load_keypair(&kp, priv, false);
    mbedtls_ecp_point peer, shared;
    mbedtls_ecp_point_init(&peer);
    mbedtls_ecp_point_init(&shared);
    if (ok) ok = mbedtls_mpi_read_binary(&peer.X, peer_x, 32) == 0 &&
                 mbedtls_mpi_read_binary(&peer.Y, peer_y, 32) == 0 &&
                 mbedtls_mpi_lset(&peer.Z, 1) == 0;
    if (ok) ok = mbedtls_ecp_check_pubkey(&kp.grp, &peer) == 0;
    if (ok) ok = mbedtls_ecp_mul(&kp.grp, &shared, &kp.d, &peer,
                                 rng_cb, NULL) == 0;
    if (ok) ok = !mbedtls_ecp_is_zero(&shared) &&
                 mbedtls_mpi_write_binary(&shared.X, shared_x, 32) == 0;
    mbedtls_ecp_point_free(&peer);
    mbedtls_ecp_point_free(&shared);
    mbedtls_ecp_keypair_free(&kp);
    if (!ok) crypto_zeroize(shared_x, 32);
    return ok;
}

bool crypto_p256_scalar_from_48(const uint8_t in[48], uint8_t priv[32])
{
    mbedtls_mpi x, n_minus_1, r;
    mbedtls_mpi_init(&x);
    mbedtls_mpi_init(&n_minus_1);
    mbedtls_mpi_init(&r);
    mbedtls_ecp_group grp;
    mbedtls_ecp_group_init(&grp);
    bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
              mbedtls_mpi_read_binary(&x, in, 48) == 0 &&
              mbedtls_mpi_sub_int(&n_minus_1, &grp.N, 1) == 0 &&
              mbedtls_mpi_mod_mpi(&r, &x, &n_minus_1) == 0 &&
              mbedtls_mpi_add_int(&r, &r, 1) == 0 &&
              mbedtls_mpi_write_binary(&r, priv, 32) == 0;
    mbedtls_mpi_free(&x);
    mbedtls_mpi_free(&n_minus_1);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_group_free(&grp);
    if (!ok) crypto_zeroize(priv, 32);
    return ok;
}

// --- AES-256 ---------------------------------------------------------------

static bool aes_cbc(const uint8_t key[32], const uint8_t iv[16],
                    const uint8_t *in, uint8_t *out, size_t len, bool encrypt)
{
    if (len % 16 != 0) return false;
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    uint8_t iv_copy[16];
    memcpy(iv_copy, iv, 16);
    int rc = encrypt ? mbedtls_aes_setkey_enc(&aes, key, 256)
                     : mbedtls_aes_setkey_dec(&aes, key, 256);
    if (rc == 0) {
        rc = mbedtls_aes_crypt_cbc(&aes,
                                   encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
                                   len, iv_copy, in, out);
    }
    mbedtls_aes_free(&aes);
    crypto_zeroize(iv_copy, sizeof(iv_copy));
    return rc == 0;
}

bool crypto_aes256_cbc_encrypt(const uint8_t key[32], const uint8_t iv[16],
                               const uint8_t *in, uint8_t *out, size_t len)
{
    return aes_cbc(key, iv, in, out, len, true);
}

bool crypto_aes256_cbc_decrypt(const uint8_t key[32], const uint8_t iv[16],
                               const uint8_t *in, uint8_t *out, size_t len)
{
    return aes_cbc(key, iv, in, out, len, false);
}

bool crypto_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *in, uint8_t *out, size_t len,
                               uint8_t tag[16])
{
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    bool ok = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
              mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, len,
                                        nonce, 12, aad, aad_len,
                                        in, out, 16, tag) == 0;
    mbedtls_gcm_free(&gcm);
    return ok;
}

bool crypto_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *in, uint8_t *out, size_t len,
                               const uint8_t tag[16])
{
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    bool ok = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
              mbedtls_gcm_auth_decrypt(&gcm, len, nonce, 12,
                                       aad, aad_len, tag, 16,
                                       in, out) == 0;
    mbedtls_gcm_free(&gcm);
    if (!ok) crypto_zeroize(out, len);
    return ok;
}
