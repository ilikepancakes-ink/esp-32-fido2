#include "ctap.h"
#include "esp_task_wdt.h"

#include <string.h>

#include "cbor.h"
#include "crypto.h"
#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "led.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#include "storage.h"

static const char *TAG = "ctap";

// CTAP status codes used here.
#define CTAP_OK                    0x00
#define CTAP_ERR_INVALID_COMMAND   0x01
#define CTAP_ERR_INVALID_PARAMETER 0x02
#define CTAP_ERR_INVALID_LENGTH    0x03
#define CTAP_ERR_TIMEOUT           0x05
#define CTAP_ERR_CBOR_UNEXPECTED   0x11
#define CTAP_ERR_INVALID_CBOR      0x12
#define CTAP_ERR_MISSING_PARAMETER 0x14
#define CTAP_ERR_LIMIT_EXCEEDED    0x15
#define CTAP_ERR_CREDENTIAL_EXCLUDED 0x19
#define CTAP_ERR_INVALID_CREDENTIAL  0x22
#define CTAP_ERR_UNSUPPORTED_ALG   0x26
#define CTAP_ERR_OPERATION_DENIED  0x27
#define CTAP_ERR_KEY_STORE_FULL    0x28
#define CTAP_ERR_NO_OPERATIONS     0x25
#define CTAP_ERR_UNSUPPORTED_OPTION 0x2b
#define CTAP_ERR_INVALID_OPTION    0x2c
#define CTAP_ERR_KEEPALIVE_CANCEL  0x2d
#define CTAP_ERR_NO_CREDENTIALS    0x2e
#define CTAP_ERR_USER_ACTION_TIMEOUT 0x2f
#define CTAP_ERR_PIN_INVALID       0x31
#define CTAP_ERR_PIN_BLOCKED       0x32
#define CTAP_ERR_PIN_AUTH_INVALID  0x33
#define CTAP_ERR_PIN_AUTH_BLOCKED  0x34
#define CTAP_ERR_PIN_NOT_SET       0x35
#define CTAP_ERR_PIN_REQUIRED      0x36
#define CTAP_ERR_PUAT_REQUIRED     0x36  // CTAP 2.1 name, same wire value
#define CTAP_ERR_PIN_POLICY        0x37
#define CTAP_ERR_UP_REQUIRED       0x3b
#define CTAP_ERR_UNAUTHORIZED_PERM 0x40
#define CTAP_ERR_INTEGRITY_FAILURE 0x3d

#define CMD_MAKE_CREDENTIAL 0x01
#define CMD_GET_ASSERTION   0x02
#define CMD_GET_INFO        0x04
#define CMD_CLIENT_PIN      0x06
#define CMD_RESET           0x07
#define CMD_GET_NEXT_ASSERTION 0x08
#define CMD_SELECTION       0x0b
#define CMD_CRED_MGMT       0x0a
#define CMD_LARGE_BLOBS     0x0c
#define CMD_CONFIG          0x0d

// Dev AAGUID. A production key needs its own registered AAGUID; this
// value is arbitrary and must change before any distribution.
static const uint8_t AAGUID[16] = {
    0x65, 0x73, 0x70, 0x33, 0x32, 0x2d, 0x66, 0x69,
    0x64, 0x6f, 0x2d, 0x6b, 0x65, 0x79, 0x00, 0x01,
};

#define PIN_MAX_RETRIES 8
#define PIN_PBKDF2_ITERATIONS 60000
#define PIN_TOKEN_LIFETIME_US (10LL * 60 * 1000000)
#define UP_TIMEOUT_MS 30000

#define PERM_MAKE_CREDENTIAL 0x01
#define PERM_GET_ASSERTION   0x02
#define PERM_CREDENTIAL_MGMT 0x04
#define PERM_BIO_ENROLL      0x08
#define PERM_LARGE_BLOB      0x10
#define PERM_AUTHENTICATOR_CFG 0x20

static ctap_transport_cb_t s_cb;
// CID of the command currently executing (CTAP task only). Used to send
// processing keepalives during long PIN KDF work; overwritten at every
// command entry before any KDF can run, so no clearing needed.
static uint32_t s_current_cid;
static int64_t s_last_keepalive_us;
static void kdf_progress_cb(void)
{
    int64_t now = esp_timer_get_time();
    if (s_cb.keepalive && s_current_cid &&
        now - s_last_keepalive_us >= 400 * 1000) {
        s_cb.keepalive(s_current_cid, 1);  // processing
        s_last_keepalive_us = now;
    }
}

// Active pinUvAuthToken (RAM only, single token, expires).
static struct {
    bool active;
    uint8_t token[32];
    uint8_t permissions;
    char rp_id[STORAGE_MAX_RP_ID + 1];  // empty = unbound (legacy token)
    int64_t expires_us;
} s_pin_token;

// Ephemeral ECDH keypair for ClientPIN key agreement. Retained until
// the next getKeyAgreement (which zeroizes/replaces it), reset, or
// expiry: platforms (libfido2/systemd) legitimately reuse ONE key
// agreement for PIN-token issuance and the hmac-secret extension in
// the same operation, so single-use zeroization breaks them (0x02).
#define EPHEMERAL_LIFETIME_US (10LL * 60 * 1000000)
static struct {
    bool active;
    uint8_t priv[32];
    int64_t expires_us;
} s_ephemeral;

// Consecutive wrong-PIN attempts this boot (spec: block until power
// cycle after 3). The persistent retry counter is the hard limit.
static int s_pin_consecutive_failures;

// Pending multi-credential assertion state for GetNextAssertion.
#define MAX_PENDING 8
static struct {
    bool active;
    int count;
    int next;
    uint8_t cred_ids[MAX_PENDING][STORAGE_CRED_ID_LEN];
    int resident_slot[MAX_PENDING];  // -1 if not resident
    char rp_id[STORAGE_MAX_RP_ID + 1];
    uint8_t client_data_hash[32];
    bool up;
    bool uv;
    bool large_blob_key;
    int64_t expires_us;
    // hmac-secret: decrypted salts + shared AES key (RAM only) so
    // GetNextAssertion can produce each credential's own output.
    bool hmac_active;
    uint8_t hmac_salts[64];
    int hmac_salt_count;
    uint8_t hmac_aes_key[32];
    bool min_pin_ext;
} s_pending;

// Raw request CBOR (after command byte) for pinUvAuthParam HMACs over
// subCommandParams exactly as sent. CTAP task only.
static const uint8_t *s_req_buf;

void ctap_init(const ctap_transport_cb_t *cb)
{
    if (cb) s_cb = *cb;
    crypto_set_progress_cb(kdf_progress_cb);
    gpio_config_t cfg = {
        .pin_bit_mask = 1ULL << GPIO_NUM_0,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    gpio_config(&cfg);
#if CONFIG_FIDO_DEV_AUTO_UP
    ESP_LOGW(TAG, "DEV BUILD: user presence auto-confirmed "
                  "(CONFIG_FIDO_DEV_AUTO_UP) - never ship this");
#endif
}

// --- User presence -----------------------------------------------------------
// BOOT button on GPIO0, active low. Require a fresh press edge: the
// button must be seen released first (this board once had GPIO0 stuck
// low; a stuck button must not become permanent auto-consent).
// Returns CTAP_OK, CTAP_ERR_USER_ACTION_TIMEOUT or KEEPALIVE_CANCEL.
static uint8_t wait_user_presence(uint32_t cid)
{
    led_up_wait(true);  // solid blue: ready for physical interaction
#if CONFIG_FIDO_DEV_AUTO_UP
    if (s_cb.keepalive) s_cb.keepalive(cid, 2);
    vTaskDelay(pdMS_TO_TICKS(50));
    led_up_wait(false);
    return CTAP_OK;
#else
    int64_t deadline = esp_timer_get_time() + (int64_t)UP_TIMEOUT_MS * 1000;
    int64_t next_keepalive = 0;
    bool saw_released = false;
    int low_stable_ms = 0;
    while (esp_timer_get_time() < deadline) {
        esp_task_wdt_reset();
        if (s_cb.cancelled && s_cb.cancelled()) {
            led_up_wait(false);
            return CTAP_ERR_KEEPALIVE_CANCEL;
        }
        int64_t now = esp_timer_get_time();
        if (s_cb.keepalive && now >= next_keepalive) {
            s_cb.keepalive(cid, 2);  // UP needed
            next_keepalive = now + 400 * 1000;
        }
        int level = gpio_get_level(GPIO_NUM_0);
        if (level == 1) {
            saw_released = true;
            low_stable_ms = 0;
        } else if (saw_released) {
            low_stable_ms += 10;
            if (low_stable_ms >= 30) {
                led_up_wait(false);
                return CTAP_OK;  // debounced press
            }
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    led_up_wait(false);
    return CTAP_ERR_USER_ACTION_TIMEOUT;
#endif
}

// --- Credential key derivation ----------------------------------------------
// cred_id = nonce(16) || tag(16)
// tag = HMAC-SHA256(master, "cred-id-v1" || rp_id_hash || nonce)[0:16]
// priv = scalar(HKDF(master, salt=nonce, info="...es256 v1"||rp_id_hash))
static bool cred_id_tag(const uint8_t master[32], const uint8_t rp_hash[32],
                        const uint8_t nonce[16], uint8_t tag[16])
{
    uint8_t buf[10 + 32 + 16];
    memcpy(buf, "cred-id-v1", 10);
    memcpy(buf + 10, rp_hash, 32);
    memcpy(buf + 42, nonce, 16);
    uint8_t mac[32];
    crypto_hmac_sha256(master, 32, buf, sizeof(buf), mac);
    memcpy(tag, mac, 16);
    crypto_zeroize(mac, sizeof(mac));
    return true;
}

// credProtect policy is bound into the credential ID tag (v2) so it is
// tamper-evident and recoverable for non-resident credentials, which
// have no stored record: tag = HMAC(master, "cred-id-v2" || rp_hash ||
// nonce || policy)[0:16]. Legacy v1 IDs (pre-credProtect) are level 1.
static void cred_id_tag_policy(const uint8_t master[32],
                               const uint8_t rp_hash[32],
                               const uint8_t nonce[16], uint8_t policy,
                               uint8_t tag[16])
{
    uint8_t buf[10 + 32 + 16 + 1];
    memcpy(buf, "cred-id-v2", 10);
    memcpy(buf + 10, rp_hash, 32);
    memcpy(buf + 42, nonce, 16);
    buf[58] = policy;
    uint8_t mac[32];
    crypto_hmac_sha256(master, 32, buf, sizeof(buf), mac);
    memcpy(tag, mac, 16);
    crypto_zeroize(mac, sizeof(mac));
}

// Returns credProtect level 1..3 if the ID is ours for this RP, else 0.
// All tag variants are always computed/compared (no early exit).
static int cred_id_policy(const uint8_t master[32], const uint8_t rp_hash[32],
                          const uint8_t *cred_id, size_t cred_id_len)
{
    if (cred_id_len != STORAGE_CRED_ID_LEN) return 0;
    int policy = 0;
    uint8_t tag[16];
    cred_id_tag(master, rp_hash, cred_id, tag);
    if (crypto_ct_equal(tag, cred_id + 16, 16)) policy = 1;
    for (uint8_t lvl = 1; lvl <= 3; lvl++) {
        cred_id_tag_policy(master, rp_hash, cred_id, lvl, tag);
        if (crypto_ct_equal(tag, cred_id + 16, 16)) policy = lvl;
    }
    crypto_zeroize(tag, sizeof(tag));
    return policy;
}

// Per-credential derived secrets (never stored): largeBlobKey and the
// hmac-secret CredRandom pair, HKDF-bound to master + nonce + RP.
static bool derive_cred_secret(const uint8_t master[32],
                               const uint8_t rp_hash[32],
                               const uint8_t cred_id[STORAGE_CRED_ID_LEN],
                               const char *label, uint8_t out[32])
{
    uint8_t info[48 + 32];
    size_t label_len = strlen(label);
    if (label_len > 47) return false;
    memcpy(info, label, label_len);
    info[label_len] = 0;
    memcpy(info + label_len + 1, rp_hash, 32);
    return crypto_hkdf_sha256(master, 32, cred_id, 16,
                              info, label_len + 1 + 32, out, 32);
}

static bool derive_cred_priv(const uint8_t master[32], const uint8_t rp_hash[32],
                             const uint8_t cred_id[STORAGE_CRED_ID_LEN],
                             uint8_t priv[32])
{
    uint8_t info[24 + 32];
    memcpy(info, "esp32-fido-key es256 v1", 23);
    info[23] = 0;
    memcpy(info + 24, rp_hash, 32);
    uint8_t material[48];
    bool ok = crypto_hkdf_sha256(master, 32, cred_id, 16,
                                 info, sizeof(info),
                                 material, sizeof(material)) &&
              crypto_p256_scalar_from_48(material, priv);
    crypto_zeroize(material, sizeof(material));
    return ok;
}

// --- pinUvAuthToken ----------------------------------------------------------

static void pin_token_clear(void)
{
    crypto_zeroize(&s_pin_token, sizeof(s_pin_token));
    s_pin_token.active = false;
}


// Verify pinUvAuthParam: pinUvAuthProtocol 2 authenticate() is the
// full HMAC-SHA256(token, clientDataHash) (32 bytes; protocol 1 truncates).
// Returns CTAP_OK or an error status.
// CTAP clearPinUvAuthTokenPermissionsExceptLbw: after a UP-tested
// MakeCredential/GetAssertion that used the token, only the
// largeBlobWrite permission survives.
static void pin_token_clear_perms_except_lbw(void)
{
    if (s_pin_token.active) {
        s_pin_token.permissions &= PERM_LARGE_BLOB;
    }
}

static uint8_t pin_token_verify_msg(const uint8_t *param, size_t param_len,
                                    const uint8_t *msg, size_t msg_len,
                                    uint8_t required_perm, const char *rp_id)
{
    if (!s_pin_token.active ||
        esp_timer_get_time() > s_pin_token.expires_us) {
        pin_token_clear();
        return CTAP_ERR_PIN_AUTH_INVALID;
    }
    if (param_len != 32) return CTAP_ERR_PIN_AUTH_INVALID;
    uint8_t mac[32];
    crypto_hmac_sha256(s_pin_token.token, 32, msg, msg_len, mac);
    bool ok = crypto_ct_equal(mac, param, 32);
    crypto_zeroize(mac, sizeof(mac));
    if (!ok) return CTAP_ERR_PIN_AUTH_INVALID;
    if (!(s_pin_token.permissions & required_perm)) {
        return CTAP_ERR_UNAUTHORIZED_PERM;
    }
    // rp_id NULL = caller enforces RP binding itself (credMgmt/config).
    if (rp_id && s_pin_token.rp_id[0] != '\0' &&
        strcmp(s_pin_token.rp_id, rp_id) != 0) {
        return CTAP_ERR_PIN_AUTH_INVALID;
    }
    if (rp_id && s_pin_token.rp_id[0] == '\0') {
        // Legacy unbound token binds to the first RP it is used with.
        strncpy(s_pin_token.rp_id, rp_id, sizeof(s_pin_token.rp_id) - 1);
        s_pin_token.rp_id[sizeof(s_pin_token.rp_id) - 1] = '\0';
    }
    return CTAP_OK;
}

static uint8_t pin_token_verify(const uint8_t *param, size_t param_len,
                                const uint8_t client_data_hash[32],
                                uint8_t required_perm, const char *rp_id)
{
    return pin_token_verify_msg(param, param_len, client_data_hash, 32,
                                required_perm, rp_id);
}

// --- Small parsing helpers ---------------------------------------------------

static bool get_option(const cbor_doc_t *doc, int options_node,
                       const char *name, bool default_val, bool *out)
{
    *out = default_val;
    if (options_node < 0) return true;
    if (doc->nodes[options_node].type != CBOR_MAP) return false;
    int v = cbor_map_get_text(doc, options_node, name);
    if (v < 0) return true;
    return cbor_as_bool(doc, v, out);
}

// --- Extensions --------------------------------------------------------------
// Implemented: credProtect, hmac-secret, hmac-secret-mc, largeBlobKey,
// minPinLength. Unknown extensions are ignored, not errored (Firefox
// sends extensions even to authenticators that do not advertise them;
// 0x16 made its prompt vanish). Known extensions with malformed inputs
// are rejected with CTAP_ERR_INVALID_PARAMETER.

typedef struct {
    bool cred_protect_present;
    uint8_t cred_protect;       // 1..3
    bool hmac_secret_present;
    bool hmac_secret;           // MC: enable; GA uses hmac_node map
    int hmac_node;              // GA hmac-secret input map, or -1
    int hmac_mc_node;           // MC hmac-secret-mc input map, or -1
    bool large_blob_key;        // requested true
    bool min_pin_length;        // requested true
} ext_inputs_t;

// Defined with ClientPIN below; hmac-secret shares the key agreement.
static bool pin_shared_keys(const cbor_doc_t *doc, int key_agreement_node,
                            uint8_t aes_key[32], uint8_t hmac_key[32]);
static bool pin_encrypt(const uint8_t aes_key[32],
                        const uint8_t *plain, size_t plain_len,
                        uint8_t *out, size_t *out_len);
static bool pin_decrypt(const uint8_t aes_key[32],
                        const uint8_t *enc, size_t enc_len,
                        uint8_t *out, size_t out_cap, size_t *out_len);

static uint8_t parse_extensions(const cbor_doc_t *doc, int ext_node,
                                bool is_mc, ext_inputs_t *ext)
{
    memset(ext, 0, sizeof(*ext));
    ext->cred_protect = 1;
    ext->hmac_node = -1;
    ext->hmac_mc_node = -1;
    if (ext_node < 0) return CTAP_OK;
    if (doc->nodes[ext_node].type != CBOR_MAP) return CTAP_ERR_CBOR_UNEXPECTED;

    int n = cbor_map_get_text(doc, ext_node, "credProtect");
    if (n >= 0) {
        int64_t lvl;
        if (!is_mc || !cbor_as_int(doc, n, &lvl) || lvl < 1 || lvl > 3) {
            return CTAP_ERR_INVALID_PARAMETER;
        }
        ext->cred_protect_present = true;
        ext->cred_protect = (uint8_t)lvl;
    }
    n = cbor_map_get_text(doc, ext_node, "hmac-secret");
    if (n >= 0) {
        ext->hmac_secret_present = true;
        if (is_mc) {
            if (!cbor_as_bool(doc, n, &ext->hmac_secret)) {
                return CTAP_ERR_INVALID_PARAMETER;
            }
        } else {
            if (doc->nodes[n].type != CBOR_MAP) {
                return CTAP_ERR_INVALID_PARAMETER;
            }
            ext->hmac_node = n;
        }
    }
    n = cbor_map_get_text(doc, ext_node, "hmac-secret-mc");
    if (n >= 0) {
        if (!is_mc || doc->nodes[n].type != CBOR_MAP) {
            return CTAP_ERR_INVALID_PARAMETER;
        }
        ext->hmac_mc_node = n;
    }
    n = cbor_map_get_text(doc, ext_node, "largeBlobKey");
    if (n >= 0 && !cbor_as_bool(doc, n, &ext->large_blob_key)) {
        return CTAP_ERR_INVALID_PARAMETER;
    }
    n = cbor_map_get_text(doc, ext_node, "minPinLength");
    if (n >= 0 && !cbor_as_bool(doc, n, &ext->min_pin_length)) {
        return CTAP_ERR_INVALID_PARAMETER;
    }
    return CTAP_OK;
}

// Validate + decrypt hmac-secret salts from an extension input map
// {1: keyAgreement, 2: saltEnc, 3: saltAuth, 4: pinUvAuthProtocol}.
// On success salts holds 1-2 x 32-byte salts and aes_key encrypts the
// outputs. Uses the retained ClientPIN ephemeral key (see s_ephemeral).
static uint8_t hmac_prepare(const cbor_doc_t *doc, int node,
                            uint8_t salts[64], int *salt_count,
                            uint8_t aes_key[32])
{
    int ka = cbor_map_get_int(doc, node, 1);
    const uint8_t *salt_enc; size_t salt_enc_len;
    const uint8_t *salt_auth; size_t salt_auth_len;
    if (ka < 0 ||
        !cbor_as_bytes(doc, cbor_map_get_int(doc, node, 2),
                       &salt_enc, &salt_enc_len) ||
        !cbor_as_bytes(doc, cbor_map_get_int(doc, node, 3),
                       &salt_auth, &salt_auth_len)) {
        return CTAP_ERR_MISSING_PARAMETER;
    }
    int64_t proto = 2;
    int proto_node = cbor_map_get_int(doc, node, 4);
    if (proto_node >= 0 && !cbor_as_int(doc, proto_node, &proto)) {
        return CTAP_ERR_INVALID_PARAMETER;
    }
    if (proto != 2) return CTAP_ERR_INVALID_PARAMETER;
    // saltEnc is IV(16) + 1-2 salts; reject any other length before
    // deriving shared keys or decrypting into salts[64].
    if (salt_enc_len != 48 && salt_enc_len != 80) {
        return CTAP_ERR_INVALID_PARAMETER;
    }
    uint8_t hmac_key[32];
    if (!pin_shared_keys(doc, ka, aes_key, hmac_key)) {
        return CTAP_ERR_INVALID_PARAMETER;
    }
    uint8_t mac[32];
    crypto_hmac_sha256(hmac_key, 32, salt_enc, salt_enc_len, mac);
    bool ok = salt_auth_len == 32 && crypto_ct_equal(mac, salt_auth, 32);
    crypto_zeroize(mac, sizeof(mac));
    crypto_zeroize(hmac_key, sizeof(hmac_key));
    if (!ok) return CTAP_ERR_PIN_AUTH_INVALID;
    size_t plain_len = 0;
    if (!pin_decrypt(aes_key, salt_enc, salt_enc_len, salts, 64,
                     &plain_len) ||
        (plain_len != 32 && plain_len != 64)) {
        crypto_zeroize(salts, 64);
        return CTAP_ERR_INVALID_PARAMETER;
    }
    *salt_count = (int)(plain_len / 32);
    return CTAP_OK;
}

// outputN = HMAC-SHA256(CredRandom{With,Without}UV, saltN), encrypted
// under the shared-secret AES key (protocol 2: IV || AES-256-CBC).
static uint8_t hmac_evaluate(const uint8_t master[32],
                             const uint8_t rp_hash[32],
                             const uint8_t cred_id[STORAGE_CRED_ID_LEN],
                             bool uv, const uint8_t salts[64],
                             int salt_count, const uint8_t aes_key[32],
                             uint8_t *out, size_t *out_len)
{
    uint8_t cred_random[32];
    if (!derive_cred_secret(master, rp_hash, cred_id,
                            uv ? "hmac-secret credRandomWithUV v1"
                               : "hmac-secret credRandomWithoutUV v1",
                            cred_random)) {
        return CTAP_ERR_OPERATION_DENIED;
    }
    uint8_t plain[64];
    for (int i = 0; i < salt_count; i++) {
        crypto_hmac_sha256(cred_random, 32, salts + 32 * i, 32,
                           plain + 32 * i);
    }
    crypto_zeroize(cred_random, sizeof(cred_random));
    bool ok = pin_encrypt(aes_key, plain, 32 * (size_t)salt_count,
                          out, out_len);
    crypto_zeroize(plain, sizeof(plain));
    return ok ? CTAP_OK : CTAP_ERR_OPERATION_DENIED;
}

static bool minpin_rp_authorized(const auth_config_t *cfg, const char *rp_id)
{
    for (int i = 0; i < cfg->minpin_rpid_count; i++) {
        if (strcmp(cfg->minpin_rpids[i], rp_id) == 0) return true;
    }
    return false;
}

// Build authenticatorData. attested_cred_id/pubkey only for MakeCredential.
static size_t build_auth_data_ext(uint8_t *out, size_t cap,
                              const uint8_t rp_hash[32], uint8_t flags,
                              uint32_t sign_count,
                              const uint8_t *cred_id, size_t cred_id_len,
                              const uint8_t pub_x[32], const uint8_t pub_y[32],
                              const uint8_t *ext_cbor, size_t ext_len)
{
    cbor_writer_t w;
    // Fixed part first, then optional attested credential data whose
    // COSE key is CBOR; write it through the writer at the right offset.
    if (cap < 37) return 0;
    memcpy(out, rp_hash, 32);
    out[32] = flags;
    out[33] = (uint8_t)(sign_count >> 24);
    out[34] = (uint8_t)(sign_count >> 16);
    out[35] = (uint8_t)(sign_count >> 8);
    out[36] = (uint8_t)sign_count;
    size_t pos = 37;
    if (cred_id) {
        if (cap < pos + 16 + 2 + cred_id_len + 80) return 0;
        memcpy(out + pos, AAGUID, 16); pos += 16;
        out[pos++] = (uint8_t)(cred_id_len >> 8);
        out[pos++] = (uint8_t)cred_id_len;
        memcpy(out + pos, cred_id, cred_id_len); pos += cred_id_len;
        cbor_w_init(&w, out + pos, cap - pos);
        cbor_w_map(&w, 5);
        cbor_w_int(&w, 1);  cbor_w_int(&w, 2);    // kty: EC2
        cbor_w_int(&w, 3);  cbor_w_int(&w, -7);   // alg: ES256
        cbor_w_int(&w, -1); cbor_w_int(&w, 1);    // crv: P-256
        cbor_w_int(&w, -2); cbor_w_bytes(&w, pub_x, 32);
        cbor_w_int(&w, -3); cbor_w_bytes(&w, pub_y, 32);
        if (w.error) return 0;
        pos += w.len;
    }
    if (ext_len > 0) {
        if (cap < pos + ext_len) return 0;
        memcpy(out + pos, ext_cbor, ext_len);
        pos += ext_len;
    }
    return pos;
}


// --- authenticatorGetInfo ----------------------------------------------------

static uint8_t cmd_get_info(cbor_writer_t *w)
{
    pin_config_t pin;
    bool pin_ok = storage_pin_load(&pin);
    auth_config_t cfg;
    storage_auth_config_load(&cfg);
    int resident = storage_resident_count();
    int remaining = STORAGE_MAX_RESIDENT - resident;
    if (remaining < 0) remaining = 0;

    cbor_w_map(w, 18);
    cbor_w_int(w, 1);  // versions
    cbor_w_array(w, 2);
    cbor_w_text(w, "FIDO_2_1");
    cbor_w_text(w, "FIDO_2_0");
    cbor_w_int(w, 2);  // extensions (only what is implemented)
    cbor_w_array(w, 5);
    cbor_w_text(w, "credProtect");
    cbor_w_text(w, "hmac-secret");
    cbor_w_text(w, "hmac-secret-mc");
    cbor_w_text(w, "largeBlobKey");
    cbor_w_text(w, "minPinLength");
    cbor_w_int(w, 3);  // aaguid
    cbor_w_bytes(w, AAGUID, 16);
    cbor_w_int(w, 4);  // options, canonical CBOR key order
    cbor_w_map(w, 11);
    cbor_w_text(w, "rk"); cbor_w_bool(w, true);
    cbor_w_text(w, "up"); cbor_w_bool(w, true);
    // No "uv" option: PIN-only authenticator. "uv": false would mean
    // built-in UV is present but unconfigured, which is not the case.
    cbor_w_text(w, "plat"); cbor_w_bool(w, false);
    cbor_w_text(w, "alwaysUv"); cbor_w_bool(w, cfg.always_uv);
    cbor_w_text(w, "credMgmt"); cbor_w_bool(w, true);
    cbor_w_text(w, "authnrCfg"); cbor_w_bool(w, true);
    // clientPin: true = PIN set, false = supported but not set.
    cbor_w_text(w, "clientPin"); cbor_w_bool(w, pin_ok && pin.pin_set);
    cbor_w_text(w, "largeBlobs"); cbor_w_bool(w, true);
    cbor_w_text(w, "pinUvAuthToken"); cbor_w_bool(w, true);
    cbor_w_text(w, "setMinPINLength"); cbor_w_bool(w, true);
    cbor_w_text(w, "makeCredUvNotRqd"); cbor_w_bool(w, false);
    cbor_w_int(w, 5);  // maxMsgSize
    cbor_w_uint(w, 2048);
    cbor_w_int(w, 6);  // pinUvAuthProtocols
    cbor_w_array(w, 1);
    cbor_w_uint(w, 2);
    cbor_w_int(w, 7);  // maxCredentialCountInList
    cbor_w_uint(w, 8);
    cbor_w_int(w, 8);  // maxCredentialIdLength
    cbor_w_uint(w, STORAGE_CRED_ID_LEN);
    cbor_w_int(w, 9);  // transports
    cbor_w_array(w, 2);
    cbor_w_text(w, "usb");
    cbor_w_text(w, "ble");
    cbor_w_int(w, 10);  // algorithms
    cbor_w_array(w, 1);
    cbor_w_map(w, 2);
    cbor_w_text(w, "alg"); cbor_w_int(w, -7);
    cbor_w_text(w, "type"); cbor_w_text(w, "public-key");
    cbor_w_int(w, 11);  // maxSerializedLargeBlobArray
    cbor_w_uint(w, STORAGE_LARGE_BLOB_MAX);
    cbor_w_int(w, 12);  // forcePINChange
    cbor_w_bool(w, cfg.force_pin_change);
    cbor_w_int(w, 13);  // minPINLength (current floor)
    cbor_w_uint(w, cfg.min_pin_length);
    cbor_w_int(w, 14);  // firmwareVersion
    cbor_w_uint(w, 0x00040000);
    cbor_w_int(w, 16);  // maxRPIDsForSetMinPINLength
    cbor_w_uint(w, STORAGE_MAX_MINPIN_RPIDS);
    cbor_w_int(w, 20);  // remainingDiscoverableCredentials
    cbor_w_uint(w, (uint64_t)remaining);
    cbor_w_int(w, 22);  // attestationFormats
    cbor_w_array(w, 1);
    cbor_w_text(w, "packed");
    cbor_w_int(w, 31);  // authenticatorConfigCommands supported
    cbor_w_array(w, 2);
    cbor_w_uint(w, 2);  // toggleAlwaysUv
    cbor_w_uint(w, 3);  // setMinPINLength
    crypto_zeroize(&pin, sizeof(pin));
    return w->error ? CTAP_ERR_LIMIT_EXCEEDED : CTAP_OK;
}

// --- authenticatorMakeCredential ----------------------------------------------

static uint8_t cmd_make_credential(uint32_t cid, const cbor_doc_t *doc,
                                   int root, cbor_writer_t *w)
{
    const uint8_t *client_hash; size_t client_hash_len;
    if (!cbor_as_bytes(doc, cbor_map_get_int(doc, root, 1),
                       &client_hash, &client_hash_len)) {
        return CTAP_ERR_MISSING_PARAMETER;
    }
    if (client_hash_len != 32) return CTAP_ERR_INVALID_PARAMETER;

    int rp_node = cbor_map_get_int(doc, root, 2);
    int user_node = cbor_map_get_int(doc, root, 3);
    int params_node = cbor_map_get_int(doc, root, 4);
    if (rp_node < 0 || user_node < 0 || params_node < 0) {
        return CTAP_ERR_MISSING_PARAMETER;
    }
    char rp_id[STORAGE_MAX_RP_ID + 1];
    if (!cbor_text_copy(doc, cbor_map_get_text(doc, rp_node, "id"),
                        rp_id, sizeof(rp_id)) || rp_id[0] == '\0') {
        return CTAP_ERR_INVALID_PARAMETER;
    }
    const uint8_t *user_id; size_t user_id_len;
    if (!cbor_as_bytes(doc, cbor_map_get_text(doc, user_node, "id"),
                       &user_id, &user_id_len) ||
        user_id_len == 0 || user_id_len > STORAGE_MAX_USER_ID) {
        return CTAP_ERR_INVALID_PARAMETER;
    }
    char user_name[STORAGE_MAX_NAME + 1] = {0};
    char user_display[STORAGE_MAX_NAME + 1] = {0};
    int name_node = cbor_map_get_text(doc, user_node, "name");
    if (name_node >= 0 &&
        !cbor_text_copy(doc, name_node, user_name, sizeof(user_name))) {
        return CTAP_ERR_LIMIT_EXCEEDED;
    }
    int disp_node = cbor_map_get_text(doc, user_node, "displayName");
    if (disp_node >= 0 &&
        !cbor_text_copy(doc, disp_node, user_display, sizeof(user_display))) {
        return CTAP_ERR_LIMIT_EXCEEDED;
    }

    // pubKeyCredParams must offer ES256.
    if (doc->nodes[params_node].type != CBOR_ARRAY) {
        return CTAP_ERR_CBOR_UNEXPECTED;
    }
    bool es256_offered = false;
    for (int item = doc->nodes[params_node].first_child; item >= 0;
         item = doc->nodes[item].next_sibling) {
        int64_t alg;
        char type[16];
        if (cbor_as_int(doc, cbor_map_get_text(doc, item, "alg"), &alg) &&
            cbor_text_copy(doc, cbor_map_get_text(doc, item, "type"),
                           type, sizeof(type)) &&
            alg == -7 && strcmp(type, "public-key") == 0) {
            es256_offered = true;
        }
    }
    if (!es256_offered) return CTAP_ERR_UNSUPPORTED_ALG;

    ext_inputs_t ext;
    uint8_t ext_err = parse_extensions(doc, cbor_map_get_int(doc, root, 6),
                                       true, &ext);
    if (ext_err != CTAP_OK) return ext_err;

    bool rk = false, uv = false;
    int options_node = cbor_map_get_int(doc, root, 7);
    if (options_node >= 0 &&
        cbor_map_get_text(doc, options_node, "up") >= 0) {
        return CTAP_ERR_INVALID_OPTION;  // "up" is not an MC option
    }
    if (!get_option(doc, options_node, "rk", false, &rk) ||
        !get_option(doc, options_node, "uv", false, &uv)) {
        return CTAP_ERR_INVALID_OPTION;
    }
    auth_config_t cfg;
    storage_auth_config_load(&cfg);

    uint8_t master[32];
    if (!storage_master_secret(master)) return CTAP_ERR_OPERATION_DENIED;
    uint8_t rp_hash[32];
    crypto_sha256((const uint8_t *)rp_id, strlen(rp_id), rp_hash);

    // PIN policy: once a PIN is set, MakeCredential requires a valid
    // pinUvAuthToken with mc permission (makeCredUvNotRqd = false).
    pin_config_t pin;
    if (!storage_pin_load(&pin)) {
        crypto_zeroize(master, sizeof(master));
        return CTAP_ERR_OPERATION_DENIED;
    }
    bool uv_done = false;
    bool token_used = false;
    const uint8_t *pin_param; size_t pin_param_len = 0;
    bool has_pin_param = cbor_as_bytes(doc, cbor_map_get_int(doc, root, 8),
                                       &pin_param, &pin_param_len);
    if (pin.pin_set) {
        if (!has_pin_param) {
            crypto_zeroize(master, sizeof(master));
            crypto_zeroize(&pin, sizeof(pin));
            return CTAP_ERR_PIN_REQUIRED;
        }
        int64_t proto = 0;
        cbor_as_int(doc, cbor_map_get_int(doc, root, 9), &proto);
        if (proto != 2) {
            crypto_zeroize(master, sizeof(master));
            crypto_zeroize(&pin, sizeof(pin));
            return CTAP_ERR_INVALID_PARAMETER;
        }
        uint8_t verr = pin_token_verify(pin_param, pin_param_len, client_hash,
                                        PERM_MAKE_CREDENTIAL, rp_id);
        if (verr != CTAP_OK) {
            crypto_zeroize(master, sizeof(master));
            crypto_zeroize(&pin, sizeof(pin));
            return verr;
        }
        uv_done = true;
        token_used = true;
    } else if (uv || cfg.always_uv) {
        // UV requested (or alwaysUv on) but no PIN set, no built-in UV:
        // a pinUvAuthToken is required and cannot be obtained yet.
        crypto_zeroize(master, sizeof(master));
        crypto_zeroize(&pin, sizeof(pin));
        return CTAP_ERR_PUAT_REQUIRED;
    }
    crypto_zeroize(&pin, sizeof(pin));

    // User presence (also required before revealing exclusion).
    uint8_t up_err = wait_user_presence(cid);
    if (up_err != CTAP_OK) {
        crypto_zeroize(master, sizeof(master));
        return up_err;
    }

    // excludeList: refuse if any listed credential is ours for this RP.
    int exclude_node = cbor_map_get_int(doc, root, 5);
    if (exclude_node >= 0) {
        if (doc->nodes[exclude_node].type != CBOR_ARRAY) {
            crypto_zeroize(master, sizeof(master));
            return CTAP_ERR_CBOR_UNEXPECTED;
        }
        if (doc->nodes[exclude_node].len > 8) {  // maxCredentialCountInList
            crypto_zeroize(master, sizeof(master));
            return CTAP_ERR_LIMIT_EXCEEDED;
        }
        for (int item = doc->nodes[exclude_node].first_child; item >= 0;
             item = doc->nodes[item].next_sibling) {
            const uint8_t *eid; size_t eid_len;
            if (!cbor_as_bytes(doc, cbor_map_get_text(doc, item, "id"),
                               &eid, &eid_len)) continue;
            int policy = cred_id_policy(master, rp_hash, eid, eid_len);
            // A level-3 credential only counts as excluded when UV was
            // performed; otherwise its existence must not leak.
            if (policy != 0 && !storage_cred_revoked(eid) &&
                (policy < 3 || uv_done)) {
                crypto_zeroize(master, sizeof(master));
                return CTAP_ERR_CREDENTIAL_EXCLUDED;
            }
        }
    }

    // Mint credential ID + derived keypair.
    uint8_t cred_id[STORAGE_CRED_ID_LEN];
    if (!crypto_random(cred_id, 16)) {
        crypto_zeroize(master, sizeof(master));
        return CTAP_ERR_OPERATION_DENIED;
    }
    cred_id_tag_policy(master, rp_hash, cred_id, ext.cred_protect,
                       cred_id + 16);
    uint8_t priv[32], pub_x[32], pub_y[32];
    bool ok = derive_cred_priv(master, rp_hash, cred_id, priv) &&
              crypto_p256_pub_from_priv(priv, pub_x, pub_y);
    if (!ok) {
        crypto_zeroize(master, sizeof(master));
        crypto_zeroize(priv, sizeof(priv));
        return CTAP_ERR_OPERATION_DENIED;
    }

    // hmac-secret-mc: evaluate salts now (before persisting anything,
    // so a bad saltAuth leaves no orphan credential).
    uint8_t hmac_mc_out[96];
    size_t hmac_mc_len = 0;
    if (ext.hmac_mc_node >= 0) {
        uint8_t salts[64], aes_key[32];
        int salt_count = 0;
        uint8_t herr = hmac_prepare(doc, ext.hmac_mc_node, salts,
                                    &salt_count, aes_key);
        if (herr == CTAP_OK) {
            herr = hmac_evaluate(master, rp_hash, cred_id, uv_done, salts,
                                 salt_count, aes_key,
                                 hmac_mc_out, &hmac_mc_len);
        }
        crypto_zeroize(salts, sizeof(salts));
        crypto_zeroize(aes_key, sizeof(aes_key));
        if (herr != CTAP_OK) {
            crypto_zeroize(master, sizeof(master));
            crypto_zeroize(priv, sizeof(priv));
            return herr;
        }
    }

    if (rk) {
        // Replacing a discoverable credential (same RP+user) revokes
        // the old credential ID so it cannot be used via allowList.
        resident_cred_t old;
        for (int sidx = 0; sidx < STORAGE_MAX_RESIDENT; sidx++) {
            if (storage_resident_load(sidx, &old) &&
                strcmp(old.rp_id, rp_id) == 0 &&
                old.user_id_len == user_id_len &&
                memcmp(old.user_id, user_id, user_id_len) == 0 &&
                memcmp(old.cred_id, cred_id, STORAGE_CRED_ID_LEN) != 0) {
                storage_revoke_cred(old.cred_id);
            }
        }
        crypto_zeroize(&old, sizeof(old));
        resident_cred_t rec = {0};
        rec.cred_protect = ext.cred_protect;
        memcpy(rec.cred_id, cred_id, sizeof(rec.cred_id));
        strncpy(rec.rp_id, rp_id, sizeof(rec.rp_id) - 1);
        memcpy(rec.user_id, user_id, user_id_len);
        rec.user_id_len = (uint8_t)user_id_len;
        strncpy(rec.user_name, user_name, sizeof(rec.user_name) - 1);
        strncpy(rec.user_display, user_display, sizeof(rec.user_display) - 1);
        if (!storage_resident_save(&rec)) {
            crypto_zeroize(master, sizeof(master));
            crypto_zeroize(priv, sizeof(priv));
            crypto_zeroize(&rec, sizeof(rec));
            return CTAP_ERR_KEY_STORE_FULL;
        }
        crypto_zeroize(&rec, sizeof(rec));
    }

    // Extension outputs in authenticatorData (canonical key order:
    // credProtect, hmac-secret, minPinLength, hmac-secret-mc).
    bool minpin_out = ext.min_pin_length &&
                      minpin_rp_authorized(&cfg, rp_id);
    int ext_count = (ext.cred_protect_present ? 1 : 0) +
                    (ext.hmac_secret_present && ext.hmac_secret ? 1 : 0) +
                    (minpin_out ? 1 : 0) +
                    (ext.hmac_mc_node >= 0 ? 1 : 0);
    uint8_t ext_cbor[160];
    cbor_writer_t ew;
    cbor_w_init(&ew, ext_cbor, sizeof(ext_cbor));
    if (ext_count > 0) {
        cbor_w_map(&ew, ext_count);
        if (ext.cred_protect_present) {
            cbor_w_text(&ew, "credProtect");
            cbor_w_uint(&ew, ext.cred_protect);
        }
        if (ext.hmac_secret_present && ext.hmac_secret) {
            cbor_w_text(&ew, "hmac-secret");
            cbor_w_bool(&ew, true);
        }
        if (minpin_out) {
            cbor_w_text(&ew, "minPinLength");
            cbor_w_uint(&ew, cfg.min_pin_length);
        }
        if (ext.hmac_mc_node >= 0) {
            cbor_w_text(&ew, "hmac-secret-mc");
            cbor_w_bytes(&ew, hmac_mc_out, hmac_mc_len);
        }
        if (ew.error) {
            crypto_zeroize(master, sizeof(master));
            crypto_zeroize(priv, sizeof(priv));
            return CTAP_ERR_LIMIT_EXCEEDED;
        }
    }
    uint8_t flags = 0x01 /* UP */ | 0x40 /* AT */ | (uv_done ? 0x04 : 0) |
                    (ext_count > 0 ? 0x80 /* ED */ : 0);
    uint8_t auth_data[512];
    size_t auth_len = build_auth_data_ext(auth_data, sizeof(auth_data),
                                      rp_hash, flags, storage_sign_count(),
                                      cred_id, sizeof(cred_id), pub_x, pub_y,
                                      ext_count > 0 ? ext_cbor : NULL,
                                      ext_count > 0 ? ew.len : 0);
    if (auth_len == 0) {
        crypto_zeroize(master, sizeof(master));
        crypto_zeroize(priv, sizeof(priv));
        return CTAP_ERR_LIMIT_EXCEEDED;
    }
    // Packed self-attestation: sign authData || clientDataHash with the
    // credential private key itself.
    uint8_t sig[80];
    size_t sig_len = sizeof(sig);
    ok = crypto_p256_sign(priv, auth_data, auth_len,
                          client_hash, 32, sig, &sig_len);
    crypto_zeroize(priv, sizeof(priv));
    if (!ok) {
        crypto_zeroize(master, sizeof(master));
        return CTAP_ERR_OPERATION_DENIED;
    }

    cbor_w_map(w, ext.large_blob_key ? 4 : 3);
    cbor_w_int(w, 1); cbor_w_text(w, "packed");
    cbor_w_int(w, 2); cbor_w_bytes(w, auth_data, auth_len);
    cbor_w_int(w, 3);
    cbor_w_map(w, 2);
    cbor_w_text(w, "alg"); cbor_w_int(w, -7);
    cbor_w_text(w, "sig"); cbor_w_bytes(w, sig, sig_len);
    if (ext.large_blob_key) {
        uint8_t lbk[32];
        if (!derive_cred_secret(master, rp_hash, cred_id,
                                "largeBlobKey v1", lbk)) {
            crypto_zeroize(master, sizeof(master));
            return CTAP_ERR_OPERATION_DENIED;
        }
        cbor_w_int(w, 5);  // largeBlobKey (unsigned, per CTAP 2.1)
        cbor_w_bytes(w, lbk, 32);
        crypto_zeroize(lbk, sizeof(lbk));
    }
    crypto_zeroize(master, sizeof(master));
    ESP_LOGI(TAG, "MakeCredential rp=%s rk=%d uv=%d cp=%u",
             rp_id, rk, uv_done, ext.cred_protect);
    uint8_t result = w->error ? CTAP_ERR_LIMIT_EXCEEDED : CTAP_OK;
    // UP was tested above; a token used here keeps only lbw.
    if (result == CTAP_OK && token_used) {
        pin_token_clear_perms_except_lbw();
    }
    return result;
}

// --- authenticatorGetAssertion / GetNextAssertion ----------------------------

typedef struct {
    bool hmac_active;
    const uint8_t *salts;
    int salt_count;
    const uint8_t *aes_key;
    bool large_blob_key;
    bool min_pin_ext;
    uint8_t min_pin_length;
} ga_ext_t;

static uint8_t emit_assertion(cbor_writer_t *w, const uint8_t master[32],
                              const char *rp_id, const uint8_t rp_hash[32],
                              const uint8_t client_hash[32],
                              const uint8_t cred_id[STORAGE_CRED_ID_LEN],
                              int resident_slot, bool up, bool uv,
                              int number_of_credentials,
                              const ga_ext_t *ga_ext)
{
    uint8_t priv[32];
    if (!derive_cred_priv(master, rp_hash, cred_id, priv)) {
        return CTAP_ERR_OPERATION_DENIED;
    }
    uint32_t counter = storage_sign_count_increment();
    if (counter == 0) {
        crypto_zeroize(priv, sizeof(priv));
        return CTAP_ERR_OPERATION_DENIED;
    }
    // Extension outputs (canonical order: hmac-secret, minPinLength).
    uint8_t hmac_out[96];
    size_t hmac_out_len = 0;
    if (ga_ext && ga_ext->hmac_active) {
        uint8_t herr = hmac_evaluate(master, rp_hash, cred_id, uv,
                                     ga_ext->salts, ga_ext->salt_count,
                                     ga_ext->aes_key,
                                     hmac_out, &hmac_out_len);
        if (herr != CTAP_OK) {
            crypto_zeroize(priv, sizeof(priv));
            return herr;
        }
    }
    int ext_count = ((ga_ext && ga_ext->hmac_active) ? 1 : 0) +
                    ((ga_ext && ga_ext->min_pin_ext) ? 1 : 0);
    uint8_t ext_cbor[160];
    cbor_writer_t ew;
    cbor_w_init(&ew, ext_cbor, sizeof(ext_cbor));
    if (ext_count > 0) {
        cbor_w_map(&ew, ext_count);
        if (ga_ext->hmac_active) {
            cbor_w_text(&ew, "hmac-secret");
            cbor_w_bytes(&ew, hmac_out, hmac_out_len);
        }
        if (ga_ext->min_pin_ext) {
            cbor_w_text(&ew, "minPinLength");
            cbor_w_uint(&ew, ga_ext->min_pin_length);
        }
        if (ew.error) {
            crypto_zeroize(priv, sizeof(priv));
            return CTAP_ERR_LIMIT_EXCEEDED;
        }
    }
    uint8_t flags = (up ? 0x01 : 0) | (uv ? 0x04 : 0) |
                    (ext_count > 0 ? 0x80 /* ED */ : 0);
    uint8_t auth_data[256];
    size_t auth_len = build_auth_data_ext(auth_data, sizeof(auth_data),
                                      rp_hash, flags, counter, NULL, 0,
                                      NULL, NULL,
                                      ext_count > 0 ? ext_cbor : NULL,
                                      ext_count > 0 ? ew.len : 0);
    uint8_t sig[80];
    size_t sig_len = sizeof(sig);
    bool ok = auth_len > 0 &&
              crypto_p256_sign(priv, auth_data, auth_len,
                               client_hash, 32, sig, &sig_len);
    crypto_zeroize(priv, sizeof(priv));
    if (!ok) return CTAP_ERR_OPERATION_DENIED;

    resident_cred_t rec;
    bool have_user = resident_slot >= 0 &&
                     storage_resident_load(resident_slot, &rec);
    int fields = 3 + (have_user ? 1 : 0) +
                 (number_of_credentials > 1 ? 1 : 0) +
                 ((ga_ext && ga_ext->large_blob_key) ? 1 : 0);
    cbor_w_map(w, fields);
    cbor_w_int(w, 1);  // credential
    cbor_w_map(w, 2);
    cbor_w_text(w, "id"); cbor_w_bytes(w, cred_id, STORAGE_CRED_ID_LEN);
    cbor_w_text(w, "type"); cbor_w_text(w, "public-key");
    cbor_w_int(w, 2); cbor_w_bytes(w, auth_data, auth_len);
    cbor_w_int(w, 3); cbor_w_bytes(w, sig, sig_len);
    if (have_user) {
        // name/displayName are identifying; only disclose them when UV
        // was performed. The user id is always included.
        int user_fields = 1 + (uv && rec.user_name[0] ? 1 : 0) +
                          (uv && rec.user_display[0] ? 1 : 0);
        cbor_w_int(w, 4);
        cbor_w_map(w, user_fields);
        cbor_w_text(w, "id");
        cbor_w_bytes(w, rec.user_id, rec.user_id_len);
        if (uv && rec.user_name[0]) {
            cbor_w_text(w, "name"); cbor_w_text(w, rec.user_name);
        }
        if (uv && rec.user_display[0]) {
            cbor_w_text(w, "displayName"); cbor_w_text(w, rec.user_display);
        }
        crypto_zeroize(&rec, sizeof(rec));
    }
    if (number_of_credentials > 1) {
        cbor_w_int(w, 5); cbor_w_uint(w, (uint64_t)number_of_credentials);
    }
    if (ga_ext && ga_ext->large_blob_key) {
        uint8_t lbk[32];
        if (!derive_cred_secret(master, rp_hash, cred_id,
                                "largeBlobKey v1", lbk)) {
            return CTAP_ERR_OPERATION_DENIED;
        }
        cbor_w_int(w, 7);  // largeBlobKey
        cbor_w_bytes(w, lbk, 32);
        crypto_zeroize(lbk, sizeof(lbk));
    }
    ESP_LOGI(TAG, "GetAssertion rp=%s up=%d uv=%d counter=%lu",
             rp_id, up, uv, (unsigned long)counter);
    return w->error ? CTAP_ERR_LIMIT_EXCEEDED : CTAP_OK;
}

static uint8_t cmd_get_assertion(uint32_t cid, const cbor_doc_t *doc,
                                 int root, cbor_writer_t *w)
{
    char rp_id[STORAGE_MAX_RP_ID + 1];
    if (!cbor_text_copy(doc, cbor_map_get_int(doc, root, 1),
                        rp_id, sizeof(rp_id)) || rp_id[0] == '\0') {
        return CTAP_ERR_MISSING_PARAMETER;
    }
    const uint8_t *client_hash; size_t client_hash_len;
    if (!cbor_as_bytes(doc, cbor_map_get_int(doc, root, 2),
                       &client_hash, &client_hash_len) ||
        client_hash_len != 32) {
        return CTAP_ERR_MISSING_PARAMETER;
    }
    ext_inputs_t ext;
    uint8_t ext_err = parse_extensions(doc, cbor_map_get_int(doc, root, 4),
                                       false, &ext);
    if (ext_err != CTAP_OK) return ext_err;

    bool up = true, uv = false;
    int options_node = cbor_map_get_int(doc, root, 5);
    if (options_node >= 0 &&
        cbor_map_get_text(doc, options_node, "rk") >= 0) {
        return CTAP_ERR_INVALID_OPTION;  // "rk" is not a GA option
    }
    if (!get_option(doc, options_node, "up", true, &up) ||
        !get_option(doc, options_node, "uv", false, &uv)) {
        return CTAP_ERR_INVALID_OPTION;
    }
    if (!up && ext.hmac_node >= 0) {
        return CTAP_ERR_UNSUPPORTED_OPTION;  // hmac-secret requires UP
    }
    auth_config_t cfg;
    storage_auth_config_load(&cfg);

    uint8_t master[32];
    if (!storage_master_secret(master)) return CTAP_ERR_OPERATION_DENIED;
    uint8_t rp_hash[32];
    crypto_sha256((const uint8_t *)rp_id, strlen(rp_id), rp_hash);

    // PIN/UV policy: UV requires a valid token; a presented token is
    // always verified. Plain UP-only assertion stays allowed (2FA).
    pin_config_t pin;
    if (!storage_pin_load(&pin)) {
        crypto_zeroize(master, sizeof(master));
        return CTAP_ERR_OPERATION_DENIED;
    }
    bool uv_done = false;
    bool token_used = false;
    const uint8_t *pin_param; size_t pin_param_len = 0;
    bool has_pin_param = cbor_as_bytes(doc, cbor_map_get_int(doc, root, 6),
                                       &pin_param, &pin_param_len);
    if (has_pin_param) {
        int64_t proto = 0;
        cbor_as_int(doc, cbor_map_get_int(doc, root, 7), &proto);
        if (proto != 2) {
            crypto_zeroize(master, sizeof(master));
            crypto_zeroize(&pin, sizeof(pin));
            return CTAP_ERR_INVALID_PARAMETER;
        }
        uint8_t verr = pin_token_verify(pin_param, pin_param_len, client_hash,
                                        PERM_GET_ASSERTION, rp_id);
        if (verr != CTAP_OK) {
            crypto_zeroize(master, sizeof(master));
            crypto_zeroize(&pin, sizeof(pin));
            return verr;
        }
        uv_done = true;
        token_used = true;
    } else if (uv || (cfg.always_uv && up)) {
        // UV requested, or alwaysUv with user presence, but no token.
        // Silent preflight (up=false, uv not requested) under alwaysUv
        // still succeeds below with uv_done=false; credProtect
        // filtering and name/largeBlobKey suppression still apply.
        crypto_zeroize(master, sizeof(master));
        crypto_zeroize(&pin, sizeof(pin));
        return CTAP_ERR_PUAT_REQUIRED;
    }
    crypto_zeroize(&pin, sizeof(pin));

    // Collect candidate credentials.
    uint8_t cand_ids[MAX_PENDING][STORAGE_CRED_ID_LEN];
    int cand_slot[MAX_PENDING];
    int cand_count = 0;
    int allow_node = cbor_map_get_int(doc, root, 3);
    if (allow_node >= 0) {
        if (doc->nodes[allow_node].type != CBOR_ARRAY) {
            crypto_zeroize(master, sizeof(master));
            return CTAP_ERR_CBOR_UNEXPECTED;
        }
        if (doc->nodes[allow_node].len > 8) {  // maxCredentialCountInList
            crypto_zeroize(master, sizeof(master));
            return CTAP_ERR_LIMIT_EXCEEDED;
        }
        for (int item = doc->nodes[allow_node].first_child; item >= 0 &&
             cand_count < MAX_PENDING;
             item = doc->nodes[item].next_sibling) {
            const uint8_t *aid; size_t aid_len;
            if (!cbor_as_bytes(doc, cbor_map_get_text(doc, item, "id"),
                               &aid, &aid_len)) continue;
            int policy = cred_id_policy(master, rp_hash, aid, aid_len);
            if (policy == 0) continue;
            if (storage_cred_revoked(aid)) continue;
            // credProtect level 3: never usable without UV.
            if (policy == 3 && !uv_done) continue;
            memcpy(cand_ids[cand_count], aid, STORAGE_CRED_ID_LEN);
            cand_slot[cand_count] = -1;
            // Attach resident metadata if this is a discoverable cred.
            resident_cred_t rec;
            for (int s = 0; s < STORAGE_MAX_RESIDENT; s++) {
                if (storage_resident_load(s, &rec) &&
                    memcmp(rec.cred_id, aid, STORAGE_CRED_ID_LEN) == 0) {
                    cand_slot[cand_count] = s;
                    break;
                }
            }
            crypto_zeroize(&rec, sizeof(rec));
            cand_count++;
        }
    } else {
        resident_cred_t rec;
        for (int s = 0; s < STORAGE_MAX_RESIDENT && cand_count < MAX_PENDING;
             s++) {
            if (storage_resident_load(s, &rec) &&
                strcmp(rec.rp_id, rp_id) == 0 &&
                !storage_cred_revoked(rec.cred_id) &&
                // credProtect 2/3: not discoverable without UV.
                (uv_done || rec.cred_protect < 2)) {
                memcpy(cand_ids[cand_count], rec.cred_id,
                       STORAGE_CRED_ID_LEN);
                cand_slot[cand_count] = s;
                cand_count++;
            }
        }
        crypto_zeroize(&rec, sizeof(rec));
    }
    if (cand_count == 0) {
        crypto_zeroize(master, sizeof(master));
        return CTAP_ERR_NO_CREDENTIALS;
    }

    if (up) {
        uint8_t up_err = wait_user_presence(cid);
        if (up_err != CTAP_OK) {
            crypto_zeroize(master, sizeof(master));
            return up_err;
        }
    }

    // hmac-secret salts are decrypted only after user presence.
    ga_ext_t ga_ext = {0};
    // largeBlobKey is never returned on a silent (up=false) assertion.
    ga_ext.large_blob_key = ext.large_blob_key && up;
    ga_ext.min_pin_ext = ext.min_pin_length &&
                         minpin_rp_authorized(&cfg, rp_id);
    ga_ext.min_pin_length = cfg.min_pin_length;
    uint8_t salts[64] = {0}, aes_key[32] = {0};
    int salt_count = 0;
    if (ext.hmac_node >= 0) {
        uint8_t herr = hmac_prepare(doc, ext.hmac_node, salts,
                                    &salt_count, aes_key);
        if (herr != CTAP_OK) {
            crypto_zeroize(salts, sizeof(salts));
            crypto_zeroize(aes_key, sizeof(aes_key));
            crypto_zeroize(master, sizeof(master));
            return herr;
        }
        ga_ext.hmac_active = true;
        ga_ext.salts = salts;
        ga_ext.salt_count = salt_count;
        ga_ext.aes_key = aes_key;
    }

    // Remember the rest for GetNextAssertion.
    crypto_zeroize(&s_pending, sizeof(s_pending));
    if (cand_count > 1) {
        s_pending.active = true;
        s_pending.count = cand_count;
        s_pending.next = 1;
        memcpy(s_pending.cred_ids, cand_ids, sizeof(cand_ids));
        memcpy(s_pending.resident_slot, cand_slot, sizeof(cand_slot));
        strncpy(s_pending.rp_id, rp_id, sizeof(s_pending.rp_id) - 1);
        memcpy(s_pending.client_data_hash, client_hash, 32);
        s_pending.up = up;
        s_pending.uv = uv_done;
        s_pending.large_blob_key = ga_ext.large_blob_key;
        s_pending.expires_us = esp_timer_get_time() + 30LL * 1000000;
        s_pending.hmac_active = ga_ext.hmac_active;
        memcpy(s_pending.hmac_salts, salts, sizeof(salts));
        s_pending.hmac_salt_count = salt_count;
        memcpy(s_pending.hmac_aes_key, aes_key, sizeof(aes_key));
        s_pending.min_pin_ext = ga_ext.min_pin_ext;
    }

    uint8_t err = emit_assertion(w, master, rp_id, rp_hash, client_hash,
                                 cand_ids[0], cand_slot[0], up, uv_done,
                                 cand_count, &ga_ext);
    crypto_zeroize(salts, sizeof(salts));
    crypto_zeroize(aes_key, sizeof(aes_key));
    crypto_zeroize(master, sizeof(master));
    // A token used in a UP-tested assertion keeps only lbw. Silent
    // assertions do not consume the token's permissions.
    if (err == CTAP_OK && token_used && up) {
        pin_token_clear_perms_except_lbw();
    }
    return err;
}

static uint8_t cmd_get_next_assertion(cbor_writer_t *w)
{
    if (!s_pending.active || s_pending.next >= s_pending.count ||
        esp_timer_get_time() > s_pending.expires_us) {
        crypto_zeroize(&s_pending, sizeof(s_pending));
        return CTAP_ERR_NO_OPERATIONS;
    }
    uint8_t master[32];
    if (!storage_master_secret(master)) return CTAP_ERR_OPERATION_DENIED;
    uint8_t rp_hash[32];
    crypto_sha256((const uint8_t *)s_pending.rp_id,
                  strlen(s_pending.rp_id), rp_hash);
    int idx = s_pending.next++;
    auth_config_t cfg;
    storage_auth_config_load(&cfg);
    ga_ext_t ga_ext = {0};
    ga_ext.hmac_active = s_pending.hmac_active;
    ga_ext.salts = s_pending.hmac_salts;
    ga_ext.salt_count = s_pending.hmac_salt_count;
    ga_ext.aes_key = s_pending.hmac_aes_key;
    ga_ext.min_pin_ext = s_pending.min_pin_ext;
    ga_ext.min_pin_length = cfg.min_pin_length;
    ga_ext.large_blob_key = s_pending.large_blob_key;
    uint8_t err = emit_assertion(w, master, s_pending.rp_id, rp_hash,
                                 s_pending.client_data_hash,
                                 s_pending.cred_ids[idx],
                                 s_pending.resident_slot[idx],
                                 s_pending.up, s_pending.uv, 0, &ga_ext);
    crypto_zeroize(master, sizeof(master));
    if (s_pending.next >= s_pending.count) {
        crypto_zeroize(&s_pending, sizeof(s_pending));
    }
    return err;
}

// --- authenticatorClientPIN (pinUvAuthProtocol 2 only) -----------------------

// Derive protocol-2 shared secret keys from ECDH with the platform key.
static bool pin_shared_keys(const cbor_doc_t *doc, int key_agreement_node,
                            uint8_t aes_key[32], uint8_t hmac_key[32])
{
    if (!s_ephemeral.active) return false;
    if (esp_timer_get_time() > s_ephemeral.expires_us) {
        crypto_zeroize(&s_ephemeral, sizeof(s_ephemeral));
        return false;
    }
    const uint8_t *peer_x; size_t peer_x_len;
    const uint8_t *peer_y; size_t peer_y_len;
    if (!cbor_as_bytes(doc, cbor_map_get_int(doc, key_agreement_node, -2),
                       &peer_x, &peer_x_len) || peer_x_len != 32 ||
        !cbor_as_bytes(doc, cbor_map_get_int(doc, key_agreement_node, -3),
                       &peer_y, &peer_y_len) || peer_y_len != 32) {
        return false;
    }
    uint8_t z[32];
    if (!crypto_p256_ecdh(s_ephemeral.priv, peer_x, peer_y, z)) return false;
    uint8_t zero_salt[32] = {0};
    bool ok = crypto_hkdf_sha256(z, 32, zero_salt, 32,
                                 (const uint8_t *)"CTAP2 AES key", 13,
                                 aes_key, 32) &&
              crypto_hkdf_sha256(z, 32, zero_salt, 32,
                                 (const uint8_t *)"CTAP2 HMAC key", 14,
                                 hmac_key, 32);
    crypto_zeroize(z, sizeof(z));
    return ok;
}

// Protocol 2 encrypt: IV(16, random) || AES-256-CBC(plaintext).
static bool pin_encrypt(const uint8_t aes_key[32],
                        const uint8_t *plain, size_t plain_len,
                        uint8_t *out, size_t *out_len)
{
    if (plain_len % 16 != 0) return false;
    if (!crypto_random(out, 16)) return false;
    if (!crypto_aes256_cbc_encrypt(aes_key, out, plain, out + 16, plain_len)) {
        return false;
    }
    *out_len = 16 + plain_len;
    return true;
}

static bool pin_decrypt(const uint8_t aes_key[32],
                        const uint8_t *enc, size_t enc_len,
                        uint8_t *out, size_t out_cap, size_t *out_len)
{
    // Reject oversized plaintext before decrypting: enc_len is
    // attacker-controlled and out is a fixed-size caller buffer.
    if (enc_len < 32 || (enc_len - 16) % 16 != 0 ||
        enc_len - 16 > out_cap) {
        return false;
    }
    if (!crypto_aes256_cbc_decrypt(aes_key, enc, enc + 16, out, enc_len - 16)) {
        return false;
    }
    *out_len = enc_len - 16;
    return true;
}

// Verify a decrypted LEFT(SHA256(pin),16) against the stored verifier,
// applying retry-counter rules. Caller has loaded pin config.
static uint8_t pin_verify_hash(pin_config_t *pin, const uint8_t pin_hash16[16])
{
    if (!pin->pin_set) return CTAP_ERR_PIN_NOT_SET;
    if (pin->retries == 0) return CTAP_ERR_PIN_BLOCKED;
    if (s_pin_consecutive_failures >= 3) return CTAP_ERR_PIN_AUTH_BLOCKED;
    uint8_t candidate[32];
    crypto_pbkdf2_sha256_32(pin_hash16, 16, pin->salt, sizeof(pin->salt),
                            PIN_PBKDF2_ITERATIONS, candidate);
    bool ok = crypto_ct_equal(candidate, pin->verifier, 32);
    crypto_zeroize(candidate, sizeof(candidate));
    if (ok) {
        s_pin_consecutive_failures = 0;
        if (pin->retries != PIN_MAX_RETRIES) {
            pin->retries = PIN_MAX_RETRIES;
            storage_pin_save(pin);
        }
        return CTAP_OK;
    }
    s_pin_consecutive_failures++;
    if (pin->retries > 0) pin->retries--;
    storage_pin_save(pin);
    ESP_LOGW(TAG, "wrong PIN, retries left=%u", pin->retries);
    return pin->retries == 0 ? CTAP_ERR_PIN_BLOCKED : CTAP_ERR_PIN_INVALID;
}

// Decrypt + validate a new PIN (zero-padded). Returns PIN length or 0.
static size_t pin_decrypt_new(const uint8_t aes_key[32],
                              const uint8_t *enc, size_t enc_len,
                              uint8_t pin_out[64], uint8_t min_length)
{
    uint8_t plain[128];
    size_t plain_len = 0;
    if (!pin_decrypt(aes_key, enc, enc_len, plain, sizeof(plain),
                     &plain_len)) {
        return 0;
    }
    size_t pin_len = 0;
    while (pin_len < plain_len && plain[pin_len] != 0) pin_len++;
    bool padding_ok = true;
    for (size_t i = pin_len; i < plain_len; i++) {
        if (plain[i] != 0) padding_ok = false;
    }
    size_t result = 0;
    if (padding_ok && pin_len >= min_length && pin_len <= 63) {
        memcpy(pin_out, plain, pin_len);
        result = pin_len;
    }
    crypto_zeroize(plain, sizeof(plain));
    return result;
}

static uint8_t pin_store_new(pin_config_t *pin, const uint8_t *new_pin,
                             size_t new_pin_len)
{
    uint8_t hash[32];
    crypto_sha256(new_pin, new_pin_len, hash);
    if (!crypto_random(pin->salt, sizeof(pin->salt))) {
        crypto_zeroize(hash, sizeof(hash));
        return CTAP_ERR_OPERATION_DENIED;
    }
    crypto_pbkdf2_sha256_32(hash, 16, pin->salt, sizeof(pin->salt),
                            PIN_PBKDF2_ITERATIONS, pin->verifier);
    crypto_zeroize(hash, sizeof(hash));
    pin->pin_set = true;
    pin->retries = PIN_MAX_RETRIES;
    pin->pin_length = (uint8_t)new_pin_len;
    // A fresh PIN satisfies any forcePINChange requirement.
    auth_config_t cfg;
    if (storage_auth_config_load(&cfg) && cfg.force_pin_change) {
        cfg.force_pin_change = false;
        storage_auth_config_save(&cfg);
    }
    s_pin_consecutive_failures = 0;
    pin_token_clear();
    return storage_pin_save(pin) ? CTAP_OK : CTAP_ERR_OPERATION_DENIED;
}

// --- Companion app helpers ---------------------------------------------------
// Same verifier/retry/UP machinery as ClientPIN; no bypass.

bool ctap_pin_is_set(void)
{
    pin_config_t pin;
    bool ok = storage_pin_load(&pin) && pin.pin_set;
    crypto_zeroize(&pin, sizeof(pin));
    return ok;
}

uint8_t ctap_companion_set_pin(const uint8_t *pin_bytes, size_t pin_len)
{
    pin_config_t pin;
    if (!storage_pin_load(&pin)) return CTAP_ERR_OPERATION_DENIED;
    if (pin.pin_set) {
        crypto_zeroize(&pin, sizeof(pin));
        return CTAP_ERR_PIN_POLICY;  // never override an existing PIN
    }
    auth_config_t cfg;
    storage_auth_config_load(&cfg);
    if (pin_len < cfg.min_pin_length || pin_len > 63) {
        crypto_zeroize(&pin, sizeof(pin));
        return CTAP_ERR_PIN_POLICY;
    }
    uint8_t result = pin_store_new(&pin, pin_bytes, pin_len);
    crypto_zeroize(&pin, sizeof(pin));
    if (result == CTAP_OK) ESP_LOGI(TAG, "PIN set via companion app");
    return result;
}

uint8_t ctap_companion_verify_pin(const uint8_t *pin_bytes, size_t pin_len)
{
    if (pin_len == 0 || pin_len > 63) return CTAP_ERR_PIN_INVALID;
    pin_config_t pin;
    if (!storage_pin_load(&pin)) return CTAP_ERR_OPERATION_DENIED;
    uint8_t hash[32];
    crypto_sha256(pin_bytes, pin_len, hash);
    uint8_t result = pin_verify_hash(&pin, hash);  // LEFT(SHA256(pin),16)
    crypto_zeroize(hash, sizeof(hash));
    crypto_zeroize(&pin, sizeof(pin));
    return result;
}

bool ctap_companion_wait_up(void)
{
    // cid 0: no transport keepalive routing; LED shows solid blue.
    return wait_user_presence(0) == CTAP_OK;
}

bool ctap_companion_wait_up_cid(uint32_t cid)
{
    // Real CID: UP-needed keepalives reach the USB host so it does
    // not time out while waiting for touch.
    return wait_user_presence(cid) == CTAP_OK;
}

void ctap_companion_keepalive(uint32_t cid, uint8_t status)
{
    if (s_cb.keepalive) s_cb.keepalive(cid, status);
}

// Verify pinUvAuthParam (key 4): protocol 2 authenticate() is the full
// HMAC-SHA256 under the shared-secret HMAC key.
static bool pin_verify_auth_param(const cbor_doc_t *doc, int root,
                                  const uint8_t hmac_key[32],
                                  const uint8_t *d1, size_t l1,
                                  const uint8_t *d2, size_t l2)
{
    const uint8_t *param; size_t param_len;
    if (!cbor_as_bytes(doc, cbor_map_get_int(doc, root, 4),
                       &param, &param_len) || param_len != 32) {
        return false;
    }
    uint8_t mac[32];
    crypto_hmac_sha256_2(hmac_key, 32, d1, l1, d2, l2, mac);
    bool ok = crypto_ct_equal(mac, param, 32);
    crypto_zeroize(mac, sizeof(mac));
    return ok;
}

static uint8_t cmd_client_pin(const cbor_doc_t *doc, int root,
                              cbor_writer_t *w, bool *has_response_map)
{
    *has_response_map = false;
    int64_t proto = 0, sub = 0;
    if (!cbor_as_int(doc, cbor_map_get_int(doc, root, 1), &proto) ||
        !cbor_as_int(doc, cbor_map_get_int(doc, root, 2), &sub)) {
        return CTAP_ERR_MISSING_PARAMETER;
    }
    // Protocol 2 only, except getPINRetries: libfido2 hardcodes
    // protocol 1 for that no-crypto query, and rejecting it makes
    // `fido2-token -I` report "pin retries: undefined".
    if (proto != 2 && !(proto == 1 && sub == 1)) {
        return CTAP_ERR_INVALID_PARAMETER;
    }

    pin_config_t pin;
    if (!storage_pin_load(&pin)) return CTAP_ERR_OPERATION_DENIED;
    auth_config_t cfg;
    storage_auth_config_load(&cfg);
    uint8_t result = CTAP_ERR_INVALID_PARAMETER;

    switch (sub) {
    case 1: {  // getPINRetries (+ powerCycleState)
        cbor_w_map(w, 2);
        cbor_w_int(w, 3);
        cbor_w_uint(w, pin.pin_set ? pin.retries : PIN_MAX_RETRIES);
        cbor_w_int(w, 4);
        cbor_w_bool(w, s_pin_consecutive_failures >= 3);
        *has_response_map = true;
        result = w->error ? CTAP_ERR_LIMIT_EXCEEDED : CTAP_OK;
        break;
    }
    case 2: {  // getKeyAgreement: fresh ephemeral keypair every time
        uint8_t pub_x[32], pub_y[32];
        crypto_zeroize(&s_ephemeral, sizeof(s_ephemeral));
        if (!crypto_p256_keygen(s_ephemeral.priv, pub_x, pub_y)) {
            result = CTAP_ERR_OPERATION_DENIED;
            break;
        }
        s_ephemeral.active = true;
        s_ephemeral.expires_us =
            esp_timer_get_time() + EPHEMERAL_LIFETIME_US;
        cbor_w_map(w, 1);
        cbor_w_int(w, 1);
        cbor_w_map(w, 5);
        cbor_w_int(w, 1); cbor_w_int(w, 2);
        cbor_w_int(w, 3); cbor_w_int(w, -25);  // ECDH-ES + HKDF-256
        cbor_w_int(w, -1); cbor_w_int(w, 1);
        cbor_w_int(w, -2); cbor_w_bytes(w, pub_x, 32);
        cbor_w_int(w, -3); cbor_w_bytes(w, pub_y, 32);
        *has_response_map = true;
        result = w->error ? CTAP_ERR_LIMIT_EXCEEDED : CTAP_OK;
        break;
    }
    case 3:    // setPIN
    case 4:    // changePIN
    case 5:    // getPINToken (legacy: mc|ga, unbound)
    case 9: {  // getPinUvAuthTokenUsingPinWithPermissions
        int ka_node = cbor_map_get_int(doc, root, 3);
        uint8_t aes_key[32], hmac_key[32];
        if (ka_node < 0 ||
            !pin_shared_keys(doc, ka_node, aes_key, hmac_key)) {
            result = CTAP_ERR_INVALID_PARAMETER;
            break;
        }
        // Ephemeral retained for possible hmac-secret reuse in the
        // following MC/GA (libfido2/systemd flow); replaced on next
        // getKeyAgreement, zeroized on reset/expiry.

        if (sub == 3) {
            if (pin.pin_set) {
                result = CTAP_ERR_PIN_POLICY;  // use changePIN instead
                goto pin_done;
            }
            const uint8_t *enc; size_t enc_len;
            if (!cbor_as_bytes(doc, cbor_map_get_int(doc, root, 5),
                               &enc, &enc_len)) {
                result = CTAP_ERR_MISSING_PARAMETER;
                goto pin_done;
            }
            if (!pin_verify_auth_param(doc, root, hmac_key,
                                       enc, enc_len, NULL, 0)) {
                result = CTAP_ERR_PIN_AUTH_INVALID;
                goto pin_done;
            }
            uint8_t new_pin[64];
            size_t new_len = pin_decrypt_new(aes_key, enc, enc_len, new_pin,
                                        cfg.min_pin_length);
            if (new_len == 0) {
                result = CTAP_ERR_PIN_POLICY;
                goto pin_done;
            }
            result = pin_store_new(&pin, new_pin, new_len);
            crypto_zeroize(new_pin, sizeof(new_pin));
            if (result == CTAP_OK) ESP_LOGI(TAG, "PIN set");
            goto pin_done;
        }

        // All remaining subcommands authenticate with pinHashEnc (key 6).
        const uint8_t *hash_enc; size_t hash_enc_len;
        if (!cbor_as_bytes(doc, cbor_map_get_int(doc, root, 6),
                           &hash_enc, &hash_enc_len)) {
            result = CTAP_ERR_MISSING_PARAMETER;
            goto pin_done;
        }
        uint8_t pin_hash[32];
        size_t pin_hash_len = 0;
        if (!pin_decrypt(aes_key, hash_enc, hash_enc_len,
                         pin_hash, sizeof(pin_hash),
                         &pin_hash_len) || pin_hash_len != 16) {
            crypto_zeroize(pin_hash, sizeof(pin_hash));
            result = CTAP_ERR_PIN_AUTH_INVALID;
            goto pin_done;
        }
        result = pin_verify_hash(&pin, pin_hash);
        crypto_zeroize(pin_hash, sizeof(pin_hash));
        if (result != CTAP_OK) goto pin_done;

        if (sub == 4) {  // changePIN
            const uint8_t *enc; size_t enc_len;
            if (!cbor_as_bytes(doc, cbor_map_get_int(doc, root, 5),
                               &enc, &enc_len)) {
                result = CTAP_ERR_MISSING_PARAMETER;
                goto pin_done;
            }
            if (!pin_verify_auth_param(doc, root, hmac_key,
                                       enc, enc_len,
                                       hash_enc, hash_enc_len)) {
                result = CTAP_ERR_PIN_AUTH_INVALID;
                goto pin_done;
            }
            uint8_t new_pin[64];
            size_t new_len = pin_decrypt_new(aes_key, enc, enc_len, new_pin,
                                        cfg.min_pin_length);
            if (new_len == 0) {
                result = CTAP_ERR_PIN_POLICY;
                goto pin_done;
            }
            result = pin_store_new(&pin, new_pin, new_len);
            crypto_zeroize(new_pin, sizeof(new_pin));
            if (result == CTAP_OK) ESP_LOGI(TAG, "PIN changed");
            goto pin_done;
        }

        if (cfg.force_pin_change) {
            // PIN must be changed before any token is issued.
            result = CTAP_ERR_PIN_POLICY;
            goto pin_done;
        }
        // Token issuance (sub 5 or 9).
        uint8_t permissions = PERM_MAKE_CREDENTIAL | PERM_GET_ASSERTION;
        char rp_id[STORAGE_MAX_RP_ID + 1] = {0};
        if (sub == 9) {
            int64_t perms = 0;
            if (!cbor_as_int(doc, cbor_map_get_int(doc, root, 9), &perms) ||
                perms == 0 || (perms & ~0x3f) != 0) {
                result = CTAP_ERR_INVALID_PARAMETER;
                goto pin_done;
            }
            // bioEnroll (0x08) and persistentCredMgmt (0x40) are not
            // implemented; requesting them is unauthorized, not
            // silently granted. mc/ga/cm/lbw/acfg are supported.
            if (perms & (PERM_BIO_ENROLL | 0x40)) {
                result = CTAP_ERR_UNAUTHORIZED_PERM;
                goto pin_done;
            }
            permissions = (uint8_t)perms;
            int rp_node = cbor_map_get_int(doc, root, 10);
            if (rp_node >= 0 &&
                !cbor_text_copy(doc, rp_node, rp_id, sizeof(rp_id))) {
                result = CTAP_ERR_INVALID_PARAMETER;
                goto pin_done;
            }
            if ((permissions & (PERM_MAKE_CREDENTIAL | PERM_GET_ASSERTION)) &&
                rp_id[0] == '\0') {
                result = CTAP_ERR_MISSING_PARAMETER;
                goto pin_done;
            }
        }
        pin_token_clear();
        if (!crypto_random(s_pin_token.token, 32)) {
            result = CTAP_ERR_OPERATION_DENIED;
            goto pin_done;
        }
        s_pin_token.active = true;
        s_pin_token.permissions = permissions;
        strncpy(s_pin_token.rp_id, rp_id, sizeof(s_pin_token.rp_id) - 1);
        s_pin_token.expires_us = esp_timer_get_time() + PIN_TOKEN_LIFETIME_US;
        uint8_t enc_token[48];
        size_t enc_token_len = 0;
        if (!pin_encrypt(aes_key, s_pin_token.token, 32,
                         enc_token, &enc_token_len)) {
            pin_token_clear();
            result = CTAP_ERR_OPERATION_DENIED;
            goto pin_done;
        }
        cbor_w_map(w, 1);
        cbor_w_int(w, 2);
        cbor_w_bytes(w, enc_token, enc_token_len);
        crypto_zeroize(enc_token, sizeof(enc_token));
        *has_response_map = true;
        result = w->error ? CTAP_ERR_LIMIT_EXCEEDED : CTAP_OK;
        ESP_LOGI(TAG, "pinUvAuthToken issued perms=0x%02x rp=%s",
                 permissions, rp_id[0] ? rp_id : "(unbound)");
    pin_done:
        crypto_zeroize(aes_key, sizeof(aes_key));
        crypto_zeroize(hmac_key, sizeof(hmac_key));
        break;
    }
    default:
        result = CTAP_ERR_INVALID_PARAMETER;
        break;
    }
    crypto_zeroize(&pin, sizeof(pin));
    return result;
}

// --- authenticatorCredentialManagement (0x0A) --------------------------------
// Every subcommand except the two getNext continuations requires a
// pinUvAuthToken with cm permission; pinUvAuthParam =
// HMAC(token, subCommand || subCommandParams-as-sent). A token bound to
// an RP ID may only enumerate/delete/update that RP's credentials.

static struct {
    bool active;
    int kind;  // 1 = RPs, 2 = credentials
    int slots[STORAGE_MAX_RESIDENT];
    int count;
    int next;
    int64_t expires_us;
} s_cm_enum;

static uint8_t cm_verify_token(const cbor_doc_t *doc, int root,
                               int64_t sub, int params_node)
{
    const uint8_t *param; size_t param_len;
    if (!cbor_as_bytes(doc, cbor_map_get_int(doc, root, 4),
                       &param, &param_len)) {
        return CTAP_ERR_PIN_REQUIRED;
    }
    int64_t proto = 0;
    if (!cbor_as_int(doc, cbor_map_get_int(doc, root, 3), &proto) ||
        proto != 2) {
        return CTAP_ERR_INVALID_PARAMETER;
    }
    static uint8_t msg[1024];
    msg[0] = (uint8_t)sub;
    size_t msg_len = 1;
    if (params_node >= 0) {
        size_t raw_len = doc->nodes[params_node].raw_len;
        if (raw_len > sizeof(msg) - 1) return CTAP_ERR_LIMIT_EXCEEDED;
        memcpy(msg + 1, s_req_buf + doc->nodes[params_node].raw_off,
               raw_len);
        msg_len += raw_len;
    }
    return pin_token_verify_msg(param, param_len, msg, msg_len,
                                PERM_CREDENTIAL_MGMT, NULL);
}

static bool cm_rp_allowed(const char *rp_id)
{
    return s_pin_token.rp_id[0] == '\0' ||
           strcmp(s_pin_token.rp_id, rp_id) == 0;
}

static void cm_write_rp(cbor_writer_t *w, const resident_cred_t *rec,
                        bool with_total, int total)
{
    uint8_t rp_hash[32];
    crypto_sha256((const uint8_t *)rec->rp_id, strlen(rec->rp_id), rp_hash);
    cbor_w_map(w, with_total ? 3 : 2);
    cbor_w_int(w, 3);  // rp
    cbor_w_map(w, 1);
    cbor_w_text(w, "id"); cbor_w_text(w, rec->rp_id);
    cbor_w_int(w, 4);  // rpIDHash
    cbor_w_bytes(w, rp_hash, 32);
    if (with_total) {
        cbor_w_int(w, 5);  // totalRPs
        cbor_w_uint(w, (uint64_t)total);
    }
}

static uint8_t cm_write_cred(cbor_writer_t *w, const uint8_t master[32],
                             const resident_cred_t *rec,
                             bool with_total, int total)
{
    uint8_t rp_hash[32];
    crypto_sha256((const uint8_t *)rec->rp_id, strlen(rec->rp_id), rp_hash);
    uint8_t priv[32], pub_x[32], pub_y[32], lbk[32];
    bool ok = derive_cred_priv(master, rp_hash, rec->cred_id, priv) &&
              crypto_p256_pub_from_priv(priv, pub_x, pub_y) &&
              derive_cred_secret(master, rp_hash, rec->cred_id,
                                 "largeBlobKey v1", lbk);
    crypto_zeroize(priv, sizeof(priv));
    if (!ok) return CTAP_ERR_OPERATION_DENIED;
    cbor_w_map(w, with_total ? 6 : 5);
    cbor_w_int(w, 6);  // user
    int user_fields = 1 + (rec->user_name[0] ? 1 : 0) +
                      (rec->user_display[0] ? 1 : 0);
    cbor_w_map(w, user_fields);
    cbor_w_text(w, "id");
    cbor_w_bytes(w, rec->user_id, rec->user_id_len);
    if (rec->user_name[0]) {
        cbor_w_text(w, "name"); cbor_w_text(w, rec->user_name);
    }
    if (rec->user_display[0]) {
        cbor_w_text(w, "displayName"); cbor_w_text(w, rec->user_display);
    }
    cbor_w_int(w, 7);  // credentialID
    cbor_w_map(w, 2);
    cbor_w_text(w, "id");
    cbor_w_bytes(w, rec->cred_id, STORAGE_CRED_ID_LEN);
    cbor_w_text(w, "type"); cbor_w_text(w, "public-key");
    cbor_w_int(w, 8);  // publicKey (COSE)
    cbor_w_map(w, 5);
    cbor_w_int(w, 1); cbor_w_int(w, 2);
    cbor_w_int(w, 3); cbor_w_int(w, -7);
    cbor_w_int(w, -1); cbor_w_int(w, 1);
    cbor_w_int(w, -2); cbor_w_bytes(w, pub_x, 32);
    cbor_w_int(w, -3); cbor_w_bytes(w, pub_y, 32);
    if (with_total) {
        cbor_w_int(w, 9);  // totalCredentials
        cbor_w_uint(w, (uint64_t)total);
    }
    cbor_w_int(w, 10);  // credProtect
    cbor_w_uint(w, rec->cred_protect ? rec->cred_protect : 1);
    cbor_w_int(w, 11);  // largeBlobKey
    cbor_w_bytes(w, lbk, 32);
    crypto_zeroize(lbk, sizeof(lbk));
    return w->error ? CTAP_ERR_LIMIT_EXCEEDED : CTAP_OK;
}

static uint8_t cmd_cred_mgmt(const cbor_doc_t *doc, int root,
                             cbor_writer_t *w, bool *has_response_map)
{
    *has_response_map = false;
    int64_t sub = 0;
    if (!cbor_as_int(doc, cbor_map_get_int(doc, root, 1), &sub)) {
        return CTAP_ERR_MISSING_PARAMETER;
    }
    int params_node = cbor_map_get_int(doc, root, 2);
    bool is_next = (sub == 0x03 || sub == 0x05);
    if (!is_next) {
        uint8_t verr = cm_verify_token(doc, root, sub, params_node);
        if (verr != CTAP_OK) return verr;
    }

    uint8_t master[32];
    if (!storage_master_secret(master)) return CTAP_ERR_OPERATION_DENIED;
    uint8_t result = CTAP_ERR_INVALID_PARAMETER;
    resident_cred_t rec;

    switch (sub) {
    case 0x01: {  // getCredsMetadata
        int existing = storage_resident_count();
        cbor_w_map(w, 2);
        cbor_w_int(w, 1);
        cbor_w_uint(w, (uint64_t)existing);
        cbor_w_int(w, 2);
        cbor_w_uint(w, (uint64_t)(STORAGE_MAX_RESIDENT - existing));
        *has_response_map = true;
        result = w->error ? CTAP_ERR_LIMIT_EXCEEDED : CTAP_OK;
        break;
    }
    case 0x02: {  // enumerateRPsBegin
        memset(&s_cm_enum, 0, sizeof(s_cm_enum));
        for (int s = 0; s < STORAGE_MAX_RESIDENT; s++) {
            if (!storage_resident_load(s, &rec)) continue;
            if (!cm_rp_allowed(rec.rp_id)) continue;
            bool seen = false;
            resident_cred_t prev;
            for (int i = 0; i < s_cm_enum.count; i++) {
                if (storage_resident_load(s_cm_enum.slots[i], &prev) &&
                    strcmp(prev.rp_id, rec.rp_id) == 0) seen = true;
            }
            crypto_zeroize(&prev, sizeof(prev));
            if (!seen) s_cm_enum.slots[s_cm_enum.count++] = s;
        }
        if (s_cm_enum.count == 0) {
            result = CTAP_ERR_NO_CREDENTIALS;
            break;
        }
        s_cm_enum.active = true;
        s_cm_enum.kind = 1;
        s_cm_enum.next = 1;
        s_cm_enum.expires_us = esp_timer_get_time() + 30LL * 1000000;
        storage_resident_load(s_cm_enum.slots[0], &rec);
        cm_write_rp(w, &rec, true, s_cm_enum.count);
        *has_response_map = true;
        result = w->error ? CTAP_ERR_LIMIT_EXCEEDED : CTAP_OK;
        break;
    }
    case 0x03: {  // enumerateRPsGetNextRP
        if (!s_cm_enum.active || s_cm_enum.kind != 1 ||
            s_cm_enum.next >= s_cm_enum.count ||
            esp_timer_get_time() > s_cm_enum.expires_us) {
            memset(&s_cm_enum, 0, sizeof(s_cm_enum));
            result = CTAP_ERR_NO_OPERATIONS;
            break;
        }
        storage_resident_load(s_cm_enum.slots[s_cm_enum.next++], &rec);
        cm_write_rp(w, &rec, false, 0);
        *has_response_map = true;
        result = w->error ? CTAP_ERR_LIMIT_EXCEEDED : CTAP_OK;
        break;
    }
    case 0x04: {  // enumerateCredentialsBegin
        const uint8_t *rp_hash; size_t rp_hash_len;
        if (params_node < 0 ||
            !cbor_as_bytes(doc, cbor_map_get_int(doc, params_node, 1),
                           &rp_hash, &rp_hash_len) || rp_hash_len != 32) {
            result = CTAP_ERR_MISSING_PARAMETER;
            break;
        }
        memset(&s_cm_enum, 0, sizeof(s_cm_enum));
        for (int s = 0; s < STORAGE_MAX_RESIDENT; s++) {
            if (!storage_resident_load(s, &rec)) continue;
            if (!cm_rp_allowed(rec.rp_id)) continue;
            uint8_t h[32];
            crypto_sha256((const uint8_t *)rec.rp_id, strlen(rec.rp_id), h);
            if (crypto_ct_equal(h, rp_hash, 32)) {
                s_cm_enum.slots[s_cm_enum.count++] = s;
            }
        }
        if (s_cm_enum.count == 0) {
            result = CTAP_ERR_NO_CREDENTIALS;
            break;
        }
        s_cm_enum.active = true;
        s_cm_enum.kind = 2;
        s_cm_enum.next = 1;
        s_cm_enum.expires_us = esp_timer_get_time() + 30LL * 1000000;
        storage_resident_load(s_cm_enum.slots[0], &rec);
        result = cm_write_cred(w, master, &rec, true, s_cm_enum.count);
        *has_response_map = result == CTAP_OK;
        break;
    }
    case 0x05: {  // enumerateCredentialsGetNextCredential
        if (!s_cm_enum.active || s_cm_enum.kind != 2 ||
            s_cm_enum.next >= s_cm_enum.count ||
            esp_timer_get_time() > s_cm_enum.expires_us) {
            memset(&s_cm_enum, 0, sizeof(s_cm_enum));
            result = CTAP_ERR_NO_OPERATIONS;
            break;
        }
        storage_resident_load(s_cm_enum.slots[s_cm_enum.next++], &rec);
        result = cm_write_cred(w, master, &rec, false, 0);
        *has_response_map = result == CTAP_OK;
        break;
    }
    case 0x06:    // deleteCredential
    case 0x07: {  // updateUserInformation
        int cred_node = params_node >= 0
            ? cbor_map_get_int(doc, params_node, 2) : -1;
        const uint8_t *cid_bytes; size_t cid_len;
        if (cred_node < 0 ||
            !cbor_as_bytes(doc, cbor_map_get_text(doc, cred_node, "id"),
                           &cid_bytes, &cid_len)) {
            result = CTAP_ERR_MISSING_PARAMETER;
            break;
        }
        int found = -1;
        for (int s = 0; s < STORAGE_MAX_RESIDENT; s++) {
            if (storage_resident_load(s, &rec) &&
                cid_len == STORAGE_CRED_ID_LEN &&
                crypto_ct_equal(rec.cred_id, cid_bytes,
                                STORAGE_CRED_ID_LEN)) {
                found = s;
                break;
            }
        }
        if (found < 0) {
            result = CTAP_ERR_INVALID_CREDENTIAL;
            break;
        }
        if (!cm_rp_allowed(rec.rp_id)) {
            result = CTAP_ERR_UNAUTHORIZED_PERM;
            break;
        }
        if (sub == 0x06) {
            result = (storage_revoke_cred(rec.cred_id) &&
                      storage_resident_delete(found))
                ? CTAP_OK : CTAP_ERR_OPERATION_DENIED;
            if (result == CTAP_OK) {
                memset(&s_cm_enum, 0, sizeof(s_cm_enum));
                ESP_LOGI(TAG, "credMgmt: credential deleted");
            }
            break;
        }
        int user_node = cbor_map_get_int(doc, params_node, 3);
        const uint8_t *uid; size_t uid_len;
        if (user_node < 0 ||
            !cbor_as_bytes(doc, cbor_map_get_text(doc, user_node, "id"),
                           &uid, &uid_len)) {
            result = CTAP_ERR_MISSING_PARAMETER;
            break;
        }
        if (uid_len != rec.user_id_len ||
            memcmp(uid, rec.user_id, uid_len) != 0) {
            result = CTAP_ERR_INVALID_PARAMETER;  // user ID is immutable
            break;
        }
        char name[STORAGE_MAX_NAME + 1] = {0};
        char display[STORAGE_MAX_NAME + 1] = {0};
        int name_node = cbor_map_get_text(doc, user_node, "name");
        if (name_node >= 0 &&
            !cbor_text_copy(doc, name_node, name, sizeof(name))) {
            result = CTAP_ERR_LIMIT_EXCEEDED;
            break;
        }
        int disp_node = cbor_map_get_text(doc, user_node, "displayName");
        if (disp_node >= 0 &&
            !cbor_text_copy(doc, disp_node, display, sizeof(display))) {
            result = CTAP_ERR_LIMIT_EXCEEDED;
            break;
        }
        strncpy(rec.user_name, name, sizeof(rec.user_name) - 1);
        rec.user_name[sizeof(rec.user_name) - 1] = '\0';
        strncpy(rec.user_display, display, sizeof(rec.user_display) - 1);
        rec.user_display[sizeof(rec.user_display) - 1] = '\0';
        result = storage_resident_save_slot(found, &rec)
            ? CTAP_OK : CTAP_ERR_OPERATION_DENIED;
        break;
    }
    default:
        result = CTAP_ERR_INVALID_PARAMETER;
        break;
    }
    crypto_zeroize(&rec, sizeof(rec));
    crypto_zeroize(master, sizeof(master));
    return result;
}

// --- authenticatorConfig (0x0D) ----------------------------------------------
// toggleAlwaysUv + setMinPINLength. enableEnterpriseAttestation is
// honestly unsupported (no enterprise attestation cert). With a PIN
// set, requires acfg-permission token:
//   pinUvAuthParam = HMAC(token, 0xFF*32 || 0x0D || subCommand ||
//                         subCommandParams-as-sent)
// Without a PIN, requires user presence instead.

static uint8_t cmd_config(uint32_t cid, const cbor_doc_t *doc, int root)
{
    int64_t sub = 0;
    if (!cbor_as_int(doc, cbor_map_get_int(doc, root, 1), &sub)) {
        return CTAP_ERR_MISSING_PARAMETER;
    }
    if (sub == 0x01) return CTAP_ERR_UNSUPPORTED_OPTION;  // enterprise att.
    if (sub != 0x02 && sub != 0x03) return CTAP_ERR_INVALID_PARAMETER;
    int params_node = cbor_map_get_int(doc, root, 2);

    pin_config_t pin;
    if (!storage_pin_load(&pin)) return CTAP_ERR_OPERATION_DENIED;
    auth_config_t cfg;
    storage_auth_config_load(&cfg);

    if (pin.pin_set) {
        const uint8_t *param; size_t param_len;
        if (!cbor_as_bytes(doc, cbor_map_get_int(doc, root, 4),
                           &param, &param_len)) {
            crypto_zeroize(&pin, sizeof(pin));
            return CTAP_ERR_PIN_REQUIRED;
        }
        int64_t proto = 0;
        if (!cbor_as_int(doc, cbor_map_get_int(doc, root, 3), &proto) ||
            proto != 2) {
            crypto_zeroize(&pin, sizeof(pin));
            return CTAP_ERR_INVALID_PARAMETER;
        }
        static uint8_t msg[32 + 2 + 1024];
        memset(msg, 0xff, 32);
        msg[32] = CMD_CONFIG;
        msg[33] = (uint8_t)sub;
        size_t msg_len = 34;
        if (params_node >= 0) {
            size_t raw_len = doc->nodes[params_node].raw_len;
            if (raw_len > sizeof(msg) - msg_len) {
                crypto_zeroize(&pin, sizeof(pin));
                return CTAP_ERR_LIMIT_EXCEEDED;
            }
            memcpy(msg + msg_len,
                   s_req_buf + doc->nodes[params_node].raw_off, raw_len);
            msg_len += raw_len;
        }
        uint8_t verr = pin_token_verify_msg(param, param_len, msg, msg_len,
                                            PERM_AUTHENTICATOR_CFG, NULL);
        if (verr != CTAP_OK) {
            crypto_zeroize(&pin, sizeof(pin));
            return verr;
        }
    } else {
        uint8_t up_err = wait_user_presence(cid);
        if (up_err != CTAP_OK) {
            crypto_zeroize(&pin, sizeof(pin));
            return up_err;
        }
    }

    uint8_t result = CTAP_OK;
    if (sub == 0x02) {  // toggleAlwaysUv
        cfg.always_uv = !cfg.always_uv;
        ESP_LOGW(TAG, "alwaysUv toggled to %d", cfg.always_uv);
    } else {            // setMinPINLength
        if (params_node < 0 ||
            doc->nodes[params_node].type != CBOR_MAP) {
            crypto_zeroize(&pin, sizeof(pin));
            return CTAP_ERR_MISSING_PARAMETER;
        }
        int64_t new_min;
        if (cbor_as_int(doc, cbor_map_get_int(doc, params_node, 1),
                        &new_min)) {
            // Minimum PIN length may only increase, never decrease.
            if (new_min < cfg.min_pin_length || new_min > 63) {
                crypto_zeroize(&pin, sizeof(pin));
                return CTAP_ERR_PIN_POLICY;
            }
            cfg.min_pin_length = (uint8_t)new_min;
            if (pin.pin_set && pin.pin_length > 0 &&
                pin.pin_length < cfg.min_pin_length) {
                cfg.force_pin_change = true;
            }
        }
        int rpids_node = cbor_map_get_int(doc, params_node, 2);
        if (rpids_node >= 0) {
            if (doc->nodes[rpids_node].type != CBOR_ARRAY ||
                doc->nodes[rpids_node].len > STORAGE_MAX_MINPIN_RPIDS) {
                crypto_zeroize(&pin, sizeof(pin));
                return CTAP_ERR_LIMIT_EXCEEDED;
            }
            cfg.minpin_rpid_count = 0;
            for (int item = doc->nodes[rpids_node].first_child; item >= 0;
                 item = doc->nodes[item].next_sibling) {
                if (!cbor_text_copy(
                        doc, item,
                        cfg.minpin_rpids[cfg.minpin_rpid_count],
                        STORAGE_MAX_RP_ID + 1)) {
                    crypto_zeroize(&pin, sizeof(pin));
                    return CTAP_ERR_LIMIT_EXCEEDED;
                }
                cfg.minpin_rpid_count++;
            }
        }
        bool force = false;
        if (cbor_as_bool(doc, cbor_map_get_int(doc, params_node, 3),
                         &force) && force) {
            cfg.force_pin_change = true;
        }
        if (cbor_map_get_int(doc, params_node, 4) >= 0) {
            crypto_zeroize(&pin, sizeof(pin));
            return CTAP_ERR_UNSUPPORTED_OPTION;  // pinComplexityPolicy
        }
        ESP_LOGW(TAG, "setMinPINLength min=%u force=%d rpids=%u",
                 cfg.min_pin_length, cfg.force_pin_change,
                 cfg.minpin_rpid_count);
    }
    if (!storage_auth_config_save(&cfg)) result = CTAP_ERR_OPERATION_DENIED;
    crypto_zeroize(&pin, sizeof(pin));
    return result;
}

// --- authenticatorLargeBlobs (0x0C) ------------------------------------------
// Serialized array (<= 2048 bytes incl. trailing hash) stored wrapped.
// Reads are unauthenticated (entries are AEAD-encrypted per credential
// by the platform); writes require an lbw-permission token when a PIN
// is set: pinUvAuthParam = HMAC(token, 0xFF*32 || 0x0C || 0x00 ||
// offsetLE32 || SHA256(fragment)).

static struct {
    bool active;
    uint8_t buf[STORAGE_LARGE_BLOB_MAX];
    size_t total;
    size_t received;
} s_lb_write;

static uint8_t cmd_large_blobs(const cbor_doc_t *doc, int root,
                               cbor_writer_t *w, bool *has_response_map)
{
    *has_response_map = false;
    int64_t offset = -1;
    if (!cbor_as_int(doc, cbor_map_get_int(doc, root, 3), &offset) ||
        offset < 0) {
        return CTAP_ERR_MISSING_PARAMETER;
    }
    int64_t get_len = -1;
    bool is_get = cbor_as_int(doc, cbor_map_get_int(doc, root, 1), &get_len);
    const uint8_t *set_data; size_t set_len = 0;
    bool is_set = cbor_as_bytes(doc, cbor_map_get_int(doc, root, 2),
                                &set_data, &set_len);
    if (is_get == is_set) return CTAP_ERR_INVALID_PARAMETER;

    if (is_get) {
        static uint8_t array[STORAGE_LARGE_BLOB_MAX];
        size_t total = 0;
        if (!storage_large_blob_load(array, sizeof(array), &total)) {
            return CTAP_ERR_OPERATION_DENIED;
        }
        if ((size_t)offset > total) return CTAP_ERR_INVALID_PARAMETER;
        size_t frag = total - (size_t)offset;
        if (get_len >= 0 && (size_t)get_len < frag) frag = (size_t)get_len;
        cbor_w_map(w, 1);
        cbor_w_int(w, 1);
        cbor_w_bytes(w, array + offset, frag);
        *has_response_map = true;
        return w->error ? CTAP_ERR_LIMIT_EXCEEDED : CTAP_OK;
    }

    // Write path.
    pin_config_t pin;
    if (!storage_pin_load(&pin)) return CTAP_ERR_OPERATION_DENIED;
    const uint8_t *param; size_t param_len = 0;
    bool has_param = cbor_as_bytes(doc, cbor_map_get_int(doc, root, 5),
                                   &param, &param_len);
    if (pin.pin_set || has_param) {
        if (!has_param) {
            crypto_zeroize(&pin, sizeof(pin));
            return CTAP_ERR_PIN_REQUIRED;
        }
        int64_t proto = 0;
        if (!cbor_as_int(doc, cbor_map_get_int(doc, root, 6), &proto) ||
            proto != 2) {
            crypto_zeroize(&pin, sizeof(pin));
            return CTAP_ERR_INVALID_PARAMETER;
        }
        uint8_t msg[32 + 2 + 4 + 32];
        memset(msg, 0xff, 32);
        msg[32] = CMD_LARGE_BLOBS;
        msg[33] = 0x00;
        msg[34] = (uint8_t)offset;
        msg[35] = (uint8_t)(offset >> 8);
        msg[36] = (uint8_t)(offset >> 16);
        msg[37] = (uint8_t)(offset >> 24);
        crypto_sha256(set_data, set_len, msg + 38);
        uint8_t verr = pin_token_verify_msg(param, param_len, msg,
                                            sizeof(msg), PERM_LARGE_BLOB,
                                            NULL);
        if (verr != CTAP_OK) {
            crypto_zeroize(&pin, sizeof(pin));
            return verr;
        }
    }
    crypto_zeroize(&pin, sizeof(pin));

    if (offset == 0) {
        int64_t length = -1;
        if (!cbor_as_int(doc, cbor_map_get_int(doc, root, 4), &length) ||
            length < 17 || length > STORAGE_LARGE_BLOB_MAX) {
            return CTAP_ERR_INVALID_PARAMETER;
        }
        memset(&s_lb_write, 0, sizeof(s_lb_write));
        s_lb_write.active = true;
        s_lb_write.total = (size_t)length;
    }
    if (!s_lb_write.active || (size_t)offset != s_lb_write.received ||
        set_len > s_lb_write.total - s_lb_write.received) {
        memset(&s_lb_write, 0, sizeof(s_lb_write));
        return CTAP_ERR_INVALID_PARAMETER;
    }
    memcpy(s_lb_write.buf + s_lb_write.received, set_data, set_len);
    s_lb_write.received += set_len;
    if (s_lb_write.received < s_lb_write.total) return CTAP_OK;

    // Complete: verify trailing LEFT(SHA256(array),16) before persisting.
    uint8_t hash[32];
    crypto_sha256(s_lb_write.buf, s_lb_write.total - 16, hash);
    bool ok = crypto_ct_equal(hash, s_lb_write.buf + s_lb_write.total - 16,
                              16);
    crypto_zeroize(hash, sizeof(hash));
    uint8_t result = CTAP_OK;
    if (!ok) {
        result = CTAP_ERR_INTEGRITY_FAILURE;
    } else if (!storage_large_blob_save(s_lb_write.buf, s_lb_write.total)) {
        result = CTAP_ERR_OPERATION_DENIED;
    }
    memset(&s_lb_write, 0, sizeof(s_lb_write));
    return result;
}

// --- Reset / Selection / dispatch ---------------------------------------------

static uint8_t cmd_reset(uint32_t cid)
{
    // Spec restricts Reset to 10s after power-up; dev build allows it
    // any time with user presence (documented deviation, revisit at
    // hardening pass). Physical presence is still mandatory.
    uint8_t up_err = wait_user_presence(cid);
    if (up_err != CTAP_OK) return up_err;
    pin_token_clear();
    crypto_zeroize(&s_ephemeral, sizeof(s_ephemeral));
    crypto_zeroize(&s_pending, sizeof(s_pending));
    memset(&s_cm_enum, 0, sizeof(s_cm_enum));
    memset(&s_lb_write, 0, sizeof(s_lb_write));
    s_pin_consecutive_failures = 0;
    if (!storage_wipe_all()) return CTAP_ERR_OPERATION_DENIED;
    ESP_LOGW(TAG, "authenticator reset: all credentials and PIN wiped");
    return CTAP_OK;
}

static void handle_cbor_inner(uint32_t cid, const uint8_t *data, size_t len,
                              uint8_t *resp, size_t resp_cap,
                              size_t *resp_len)
{
    *resp_len = 0;
    s_current_cid = cid;
    s_last_keepalive_us = esp_timer_get_time();
    if (len == 0 || resp_cap < 1) return;
    uint8_t cmd = data[0];
    resp[0] = CTAP_OK;
    *resp_len = 1;

    // Commands with no CBOR parameters.
    if (cmd == CMD_GET_NEXT_ASSERTION || cmd == CMD_RESET ||
        cmd == CMD_SELECTION) {
        if (len != 1) {
            // Tolerate an empty map some clients send.
            if (!(len == 2 && data[1] == 0xa0)) {
                resp[0] = CTAP_ERR_INVALID_LENGTH;
                return;
            }
        }
        cbor_writer_t w;
        cbor_w_init(&w, resp + 1, resp_cap - 1);
        uint8_t err;
        if (cmd == CMD_GET_NEXT_ASSERTION) {
            err = cmd_get_next_assertion(&w);
            if (err == CTAP_OK) *resp_len = 1 + w.len;
        } else if (cmd == CMD_RESET) {
            err = cmd_reset(cid);
        } else {
            err = wait_user_presence(cid);
        }
        resp[0] = err;
        if (err != CTAP_OK) *resp_len = 1;
        return;
    }

    if (cmd != CMD_MAKE_CREDENTIAL && cmd != CMD_GET_ASSERTION &&
        cmd != CMD_GET_INFO && cmd != CMD_CLIENT_PIN &&
        cmd != CMD_CRED_MGMT && cmd != CMD_LARGE_BLOBS &&
        cmd != CMD_CONFIG) {
        resp[0] = CTAP_ERR_INVALID_COMMAND;
        return;
    }
    if (len < 2) {
        // GetInfo may arrive as a bare command byte from some clients.
        if (cmd == CMD_GET_INFO && len == 1) {
            cbor_writer_t w;
            cbor_w_init(&w, resp + 1, resp_cap - 1);
            resp[0] = cmd_get_info(&w);
            *resp_len = resp[0] == CTAP_OK ? 1 + w.len : 1;
            return;
        }
        resp[0] = CTAP_ERR_INVALID_LENGTH;
        return;
    }

    static cbor_doc_t doc;  // CTAP task only; keeps stack small
    s_req_buf = data + 1;
    int root = cbor_parse(&doc, data + 1, len - 1);
    if (root < 0 || doc.nodes[root].type != CBOR_MAP) {
        resp[0] = CTAP_ERR_INVALID_CBOR;
        return;
    }
    cbor_writer_t w;
    cbor_w_init(&w, resp + 1, resp_cap - 1);
    uint8_t err;
    bool has_map = true;
    switch (cmd) {
    case CMD_GET_INFO:
        err = cmd_get_info(&w);
        break;
    case CMD_MAKE_CREDENTIAL:
        err = cmd_make_credential(cid, &doc, root, &w);
        break;
    case CMD_GET_ASSERTION:
        err = cmd_get_assertion(cid, &doc, root, &w);
        break;
    case CMD_CLIENT_PIN:
        err = cmd_client_pin(&doc, root, &w, &has_map);
        break;
    case CMD_CRED_MGMT:
        err = cmd_cred_mgmt(&doc, root, &w, &has_map);
        break;
    case CMD_LARGE_BLOBS:
        err = cmd_large_blobs(&doc, root, &w, &has_map);
        break;
    case CMD_CONFIG:
        err = cmd_config(cid, &doc, root);
        has_map = false;
        break;
    default:
        err = CTAP_ERR_INVALID_COMMAND;
        break;
    }
    resp[0] = err;
    *resp_len = (err == CTAP_OK && has_map) ? 1 + w.len : 1;
}

void ctap_handle_cbor(uint32_t cid, const uint8_t *data, size_t len,
                      uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
    handle_cbor_inner(cid, data, len, resp, resp_cap, resp_len);
    if (len == 0 || *resp_len == 0) return;
    uint8_t cmd = data[0];
    uint8_t err = resp[0];
    if (err == CTAP_OK) {
        if (cmd == CMD_MAKE_CREDENTIAL) {
            led_new_credential();  // purple fade: new key added
        } else if (cmd == CMD_GET_ASSERTION ||
                   cmd == CMD_GET_NEXT_ASSERTION ||
                   cmd == CMD_SELECTION) {
            led_success();  // green fade
        }
    } else if (err != CTAP_ERR_KEEPALIVE_CANCEL &&
               err != CTAP_ERR_NO_CREDENTIALS &&
               err != CTAP_ERR_CREDENTIAL_EXCLUDED) {
        // Routine silent-preflight outcomes above do not flash red;
        // real failures do.
        led_failure();
    }
}
