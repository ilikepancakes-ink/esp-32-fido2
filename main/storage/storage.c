#include "storage.h"

#include <string.h>

#include "crypto.h"
#include "esp_log.h"
#include "nvs.h"
#include "nvs_flash.h"

static const char *TAG = "storage";
static nvs_handle_t s_nvs;
static bool s_open;
static uint8_t s_master[32];
static bool s_master_loaded;

static bool wrap_key(uint8_t key[32])
{
    static const char info[] = "esp32-fido-key resident-wrap v1";
    return crypto_hkdf_sha256(s_master, 32, NULL, 0,
                              (const uint8_t *)info, sizeof(info) - 1,
                              key, 32);
}

static bool load_or_create_master(void)
{
    size_t len = sizeof(s_master);
    esp_err_t err = nvs_get_blob(s_nvs, "master", s_master, &len);
    if (err == ESP_OK && len == sizeof(s_master)) {
        s_master_loaded = true;
        return true;
    }
    if (err != ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGE(TAG, "master read failed: %s", esp_err_to_name(err));
        return false;
    }
    if (!crypto_random(s_master, sizeof(s_master))) {
        ESP_LOGE(TAG, "RNG failure generating master secret");
        return false;
    }
    err = nvs_set_blob(s_nvs, "master", s_master, sizeof(s_master));
    if (err == ESP_OK) err = nvs_commit(s_nvs);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "master write failed: %s", esp_err_to_name(err));
        crypto_zeroize(s_master, sizeof(s_master));
        return false;
    }
    s_master_loaded = true;
    ESP_LOGI(TAG, "generated fresh device master secret");
    return true;
}

bool storage_init(void)
{
    esp_err_t err = nvs_flash_init_partition("creds");
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        // Dev-stage recovery: a corrupt/full creds partition is wiped
        // rather than bricking the key. Production must revisit this.
        ESP_LOGW(TAG, "creds partition needs erase (%s)", esp_err_to_name(err));
        err = nvs_flash_erase_partition("creds");
        if (err == ESP_OK) err = nvs_flash_init_partition("creds");
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs init failed: %s", esp_err_to_name(err));
        return false;
    }
    err = nvs_open_from_partition("creds", "fido", NVS_READWRITE, &s_nvs);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs open failed: %s", esp_err_to_name(err));
        return false;
    }
    s_open = true;
    return load_or_create_master();
}

bool storage_master_secret(uint8_t out[32])
{
    if (!s_master_loaded) return false;
    memcpy(out, s_master, 32);
    return true;
}

uint32_t storage_sign_count(void)
{
    uint32_t v = 0;
    if (s_open) nvs_get_u32(s_nvs, "signcnt", &v);
    return v;
}

uint32_t storage_sign_count_increment(void)
{
    if (!s_open) return 0;
    uint32_t v = storage_sign_count() + 1;
    if (v == 0) v = 1;  // never wrap to the "no counter" value
    if (nvs_set_u32(s_nvs, "signcnt", v) != ESP_OK ||
        nvs_commit(s_nvs) != ESP_OK) {
        ESP_LOGE(TAG, "sign counter persist failed");
        return 0;
    }
    return v;
}

// --- PIN config ------------------------------------------------------------

typedef struct {
    uint8_t pin_set;
    uint8_t retries;
    uint8_t salt[16];
    uint8_t verifier[32];
    uint8_t pin_length;  // appended in v2; old blobs are 2 bytes shorter
    uint8_t reserved;
} pin_blob_t;

bool storage_pin_load(pin_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->retries = 8;
    if (!s_open) return false;
    pin_blob_t blob;
    size_t len = sizeof(blob);
    esp_err_t err = nvs_get_blob(s_nvs, "pincfg", &blob, &len);
    if (err == ESP_ERR_NVS_NOT_FOUND) return true;  // defaults: no PIN
    if (err != ESP_OK || (len != sizeof(blob) && len != sizeof(blob) - 2)) {
        return false;
    }
    cfg->pin_set = blob.pin_set != 0;
    cfg->retries = blob.retries;
    cfg->pin_length = (len == sizeof(blob)) ? blob.pin_length : 0;
    memcpy(cfg->salt, blob.salt, sizeof(cfg->salt));
    memcpy(cfg->verifier, blob.verifier, sizeof(cfg->verifier));
    crypto_zeroize(&blob, sizeof(blob));
    return true;
}

bool storage_pin_save(const pin_config_t *cfg)
{
    if (!s_open) return false;
    pin_blob_t blob = {0};
    blob.pin_set = cfg->pin_set ? 1 : 0;
    blob.retries = cfg->retries;
    blob.pin_length = cfg->pin_length;
    memcpy(blob.salt, cfg->salt, sizeof(blob.salt));
    memcpy(blob.verifier, cfg->verifier, sizeof(blob.verifier));
    esp_err_t err = nvs_set_blob(s_nvs, "pincfg", &blob, sizeof(blob));
    if (err == ESP_OK) err = nvs_commit(s_nvs);
    crypto_zeroize(&blob, sizeof(blob));
    return err == ESP_OK;
}

// --- Resident credentials --------------------------------------------------
// Plaintext serialization (fixed layout, length-prefixed strings):
//   ver(1) cred_id(32) rp_len(1) rp user_len(1) user_id
//   name_len(1) name disp_len(1) display
// Wrapped blob: nonce(12) || ciphertext || tag(16), AAD = slot key name.

#define RECORD_MAX (1 + 32 + 1 + STORAGE_MAX_RP_ID + 1 + STORAGE_MAX_USER_ID + \
                    1 + STORAGE_MAX_NAME + 1 + STORAGE_MAX_NAME + 1)
#define WRAPPED_MAX (12 + RECORD_MAX + 16)

static void slot_key(int slot, char key[8])
{
    key[0] = 'c';
    key[1] = (char)('0' + slot / 10);
    key[2] = (char)('0' + slot % 10);
    key[3] = '\0';
}

static size_t serialize(const resident_cred_t *cred, uint8_t *out)
{
    size_t pos = 0;
    out[pos++] = 2;  // record v2: trailing cred_protect byte
    memcpy(out + pos, cred->cred_id, 32); pos += 32;
    size_t rp_len = strlen(cred->rp_id);
    out[pos++] = (uint8_t)rp_len;
    memcpy(out + pos, cred->rp_id, rp_len); pos += rp_len;
    out[pos++] = cred->user_id_len;
    memcpy(out + pos, cred->user_id, cred->user_id_len); pos += cred->user_id_len;
    size_t name_len = strlen(cred->user_name);
    out[pos++] = (uint8_t)name_len;
    memcpy(out + pos, cred->user_name, name_len); pos += name_len;
    size_t disp_len = strlen(cred->user_display);
    out[pos++] = (uint8_t)disp_len;
    memcpy(out + pos, cred->user_display, disp_len); pos += disp_len;
    out[pos++] = cred->cred_protect ? cred->cred_protect : 1;
    return pos;
}

static bool deserialize(const uint8_t *in, size_t len, resident_cred_t *cred)
{
    memset(cred, 0, sizeof(*cred));
    cred->cred_protect = 1;
    size_t pos = 0;
    if (len < 34) return false;
    uint8_t ver = in[pos++];
    if (ver != 1 && ver != 2) return false;
    memcpy(cred->cred_id, in + pos, 32); pos += 32;
    struct { char *dst; size_t cap; } strs[3] = {
        { cred->rp_id, STORAGE_MAX_RP_ID },
        { NULL, 0 },  // user_id handled separately (binary)
        { cred->user_name, STORAGE_MAX_NAME },
    };
    // rp_id
    if (pos >= len) return false;
    uint8_t rp_len = in[pos++];
    if (rp_len > STORAGE_MAX_RP_ID || pos + rp_len > len) return false;
    memcpy(strs[0].dst, in + pos, rp_len);
    cred->rp_id[rp_len] = '\0';
    pos += rp_len;
    // user_id
    if (pos >= len) return false;
    uint8_t uid_len = in[pos++];
    if (uid_len == 0 || uid_len > STORAGE_MAX_USER_ID || pos + uid_len > len) return false;
    memcpy(cred->user_id, in + pos, uid_len);
    cred->user_id_len = uid_len;
    pos += uid_len;
    // user_name, user_display
    char *dsts[2] = { cred->user_name, cred->user_display };
    for (int i = 0; i < 2; i++) {
        if (pos >= len) return false;
        uint8_t slen = in[pos++];
        if (slen > STORAGE_MAX_NAME || pos + slen > len) return false;
        memcpy(dsts[i], in + pos, slen);
        dsts[i][slen] = '\0';
        pos += slen;
    }
    if (ver == 2) {
        if (pos >= len) return false;
        cred->cred_protect = in[pos++];
        if (cred->cred_protect < 1 || cred->cred_protect > 3) return false;
    }
    return pos == len;
}

bool storage_resident_load(int slot, resident_cred_t *cred)
{
    if (!s_open || slot < 0 || slot >= STORAGE_MAX_RESIDENT) return false;
    char key[8];
    slot_key(slot, key);
    uint8_t wrapped[WRAPPED_MAX];
    size_t len = sizeof(wrapped);
    if (nvs_get_blob(s_nvs, key, wrapped, &len) != ESP_OK) return false;
    if (len < 12 + 16 + 34) return false;
    uint8_t wkey[32];
    if (!wrap_key(wkey)) return false;
    uint8_t plain[RECORD_MAX];
    size_t plain_len = len - 12 - 16;
    bool ok = crypto_aes256_gcm_decrypt(wkey, wrapped,
                                        (const uint8_t *)key, strlen(key),
                                        wrapped + 12, plain, plain_len,
                                        wrapped + 12 + plain_len);
    crypto_zeroize(wkey, sizeof(wkey));
    if (ok) ok = deserialize(plain, plain_len, cred);
    crypto_zeroize(plain, sizeof(plain));
    crypto_zeroize(wrapped, sizeof(wrapped));
    if (!ok) ESP_LOGW(TAG, "resident slot %d corrupt/undecryptable", slot);
    return ok;
}

int storage_resident_count(void)
{
    int count = 0;
    resident_cred_t tmp;
    for (int i = 0; i < STORAGE_MAX_RESIDENT; i++) {
        if (storage_resident_load(i, &tmp)) count++;
    }
    crypto_zeroize(&tmp, sizeof(tmp));
    return count;
}

bool storage_resident_save(const resident_cred_t *cred)
{
    if (!s_open) return false;
    int target = -1;
    resident_cred_t existing;
    for (int i = 0; i < STORAGE_MAX_RESIDENT; i++) {
        if (storage_resident_load(i, &existing)) {
            if (strcmp(existing.rp_id, cred->rp_id) == 0 &&
                existing.user_id_len == cred->user_id_len &&
                memcmp(existing.user_id, cred->user_id, cred->user_id_len) == 0) {
                target = i;  // replace same RP+user credential
                break;
            }
        } else if (target < 0) {
            target = i;  // first free slot (keep scanning for a replace)
        }
    }
    crypto_zeroize(&existing, sizeof(existing));
    if (target < 0) return false;
    return storage_resident_save_slot(target, cred);
}

bool storage_resident_save_slot(int slot, const resident_cred_t *cred)
{
    if (!s_open || slot < 0 || slot >= STORAGE_MAX_RESIDENT) return false;
    int target = slot;
    char key[8];
    slot_key(target, key);
    uint8_t plain[RECORD_MAX];
    size_t plain_len = serialize(cred, plain);
    uint8_t wrapped[WRAPPED_MAX];
    uint8_t wkey[32];
    bool ok = wrap_key(wkey) && crypto_random(wrapped, 12);
    if (ok) {
        ok = crypto_aes256_gcm_encrypt(wkey, wrapped,
                                       (const uint8_t *)key, strlen(key),
                                       plain, wrapped + 12, plain_len,
                                       wrapped + 12 + plain_len);
    }
    crypto_zeroize(wkey, sizeof(wkey));
    crypto_zeroize(plain, sizeof(plain));
    if (!ok) return false;
    esp_err_t err = nvs_set_blob(s_nvs, key, wrapped, 12 + plain_len + 16);
    if (err == ESP_OK) err = nvs_commit(s_nvs);
    crypto_zeroize(wrapped, sizeof(wrapped));
    return err == ESP_OK;
}

bool storage_resident_delete(int slot)
{
    if (!s_open || slot < 0 || slot >= STORAGE_MAX_RESIDENT) return false;
    char key[8];
    slot_key(slot, key);
    esp_err_t err = nvs_erase_key(s_nvs, key);
    if (err == ESP_ERR_NVS_NOT_FOUND) return true;
    if (err == ESP_OK) err = nvs_commit(s_nvs);
    return err == ESP_OK;
}

// --- Authenticator config --------------------------------------------------
// Plaintext blob (no secrets): min_pin_length, flags, authorized RP IDs
// for the minPinLength extension. Integrity relies on flash encryption
// at lockdown, same as the PIN verifier today.

typedef struct {
    uint8_t min_pin_length;
    uint8_t force_pin_change;
    uint8_t always_uv;
    uint8_t rpid_count;
    uint8_t rpid_lens[STORAGE_MAX_MINPIN_RPIDS];
    char rpids[STORAGE_MAX_MINPIN_RPIDS][STORAGE_MAX_RP_ID + 1];
} auth_cfg_blob_t;

bool storage_auth_config_load(auth_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->min_pin_length = 4;
    if (!s_open) return false;
    auth_cfg_blob_t blob;
    size_t len = sizeof(blob);
    esp_err_t err = nvs_get_blob(s_nvs, "authcfg", &blob, &len);
    if (err == ESP_ERR_NVS_NOT_FOUND) return true;
    if (err != ESP_OK || len != sizeof(blob)) return false;
    if (blob.min_pin_length >= 4 && blob.min_pin_length <= 63) {
        cfg->min_pin_length = blob.min_pin_length;
    }
    cfg->force_pin_change = blob.force_pin_change != 0;
    cfg->always_uv = blob.always_uv != 0;
    cfg->minpin_rpid_count = blob.rpid_count > STORAGE_MAX_MINPIN_RPIDS
        ? STORAGE_MAX_MINPIN_RPIDS : blob.rpid_count;
    for (int i = 0; i < cfg->minpin_rpid_count; i++) {
        size_t l = blob.rpid_lens[i];
        if (l > STORAGE_MAX_RP_ID) l = STORAGE_MAX_RP_ID;
        memcpy(cfg->minpin_rpids[i], blob.rpids[i], l);
        cfg->minpin_rpids[i][l] = '\0';
    }
    return true;
}

bool storage_auth_config_save(const auth_config_t *cfg)
{
    if (!s_open) return false;
    auth_cfg_blob_t blob = {0};
    blob.min_pin_length = cfg->min_pin_length;
    blob.force_pin_change = cfg->force_pin_change ? 1 : 0;
    blob.always_uv = cfg->always_uv ? 1 : 0;
    blob.rpid_count = cfg->minpin_rpid_count > STORAGE_MAX_MINPIN_RPIDS
        ? STORAGE_MAX_MINPIN_RPIDS : cfg->minpin_rpid_count;
    for (int i = 0; i < blob.rpid_count; i++) {
        size_t l = strlen(cfg->minpin_rpids[i]);
        if (l > STORAGE_MAX_RP_ID) l = STORAGE_MAX_RP_ID;
        blob.rpid_lens[i] = (uint8_t)l;
        memcpy(blob.rpids[i], cfg->minpin_rpids[i], l);
    }
    esp_err_t err = nvs_set_blob(s_nvs, "authcfg", &blob, sizeof(blob));
    if (err == ESP_OK) err = nvs_commit(s_nvs);
    return err == ESP_OK;
}

// --- Large-blob array --------------------------------------------------------

bool storage_large_blob_load(uint8_t *buf, size_t cap, size_t *len)
{
    // Default: empty CBOR array + LEFT(SHA256(array),16).
    static const uint8_t empty_arr[1] = {0x80};
    uint8_t hash[32];
    crypto_sha256(empty_arr, 1, hash);
    if (cap < 17) return false;
    buf[0] = 0x80;
    memcpy(buf + 1, hash, 16);
    *len = 17;
    if (!s_open) return false;
    static uint8_t wrapped[12 + STORAGE_LARGE_BLOB_MAX + 16];
    size_t wlen = sizeof(wrapped);
    esp_err_t err = nvs_get_blob(s_nvs, "largeblob", wrapped, &wlen);
    if (err == ESP_ERR_NVS_NOT_FOUND) return true;  // default empty array
    if (err != ESP_OK || wlen < 12 + 16 + 17 ||
        wlen - 12 - 16 > cap) {
        crypto_zeroize(wrapped, sizeof(wrapped));
        return false;
    }
    uint8_t wkey[32];
    size_t plain_len = wlen - 12 - 16;
    bool ok = wrap_key(wkey) &&
              crypto_aes256_gcm_decrypt(wkey, wrapped,
                                        (const uint8_t *)"largeblob", 9,
                                        wrapped + 12, buf, plain_len,
                                        wrapped + 12 + plain_len);
    crypto_zeroize(wkey, sizeof(wkey));
    crypto_zeroize(wrapped, sizeof(wrapped));
    if (ok) *len = plain_len;
    return ok;
}

bool storage_large_blob_save(const uint8_t *buf, size_t len)
{
    if (!s_open || len > STORAGE_LARGE_BLOB_MAX) return false;
    static uint8_t wrapped[12 + STORAGE_LARGE_BLOB_MAX + 16];
    uint8_t wkey[32];
    bool ok = wrap_key(wkey) && crypto_random(wrapped, 12);
    if (ok) {
        ok = crypto_aes256_gcm_encrypt(wkey, wrapped,
                                       (const uint8_t *)"largeblob", 9,
                                       buf, wrapped + 12, len,
                                       wrapped + 12 + len);
    }
    crypto_zeroize(wkey, sizeof(wkey));
    if (!ok) return false;
    esp_err_t err = nvs_set_blob(s_nvs, "largeblob", wrapped, 12 + len + 16);
    if (err == ESP_OK) err = nvs_commit(s_nvs);
    crypto_zeroize(wrapped, sizeof(wrapped));
    return err == ESP_OK;
}

// --- Revocation denylist -----------------------------------------------------

bool storage_cred_revoked(const uint8_t cred_id[STORAGE_CRED_ID_LEN])
{
    if (!s_open) return true;  // fail closed
    uint8_t hash[32];
    crypto_sha256(cred_id, STORAGE_CRED_ID_LEN, hash);
    static uint8_t list[STORAGE_MAX_REVOKED * 32];
    size_t len = sizeof(list);
    esp_err_t err = nvs_get_blob(s_nvs, "revoked", list, &len);
    bool found = false;
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        found = false;  // no denylist yet: nothing revoked
    } else if (err != ESP_OK || len % 32 != 0) {
        // Fail closed: an unreadable/corrupt denylist (including one
        // too large for the buffer) must not resurrect credentials.
        ESP_LOGE(TAG, "revoked list read failed: %s len=%u",
                 esp_err_to_name(err), (unsigned)len);
        found = true;
    } else {
        for (size_t i = 0; i + 32 <= len; i += 32) {
            if (crypto_ct_equal(list + i, hash, 32)) found = true;
        }
    }
    crypto_zeroize(list, sizeof(list));
    crypto_zeroize(hash, sizeof(hash));
    return found;
}

bool storage_revoke_cred(const uint8_t cred_id[STORAGE_CRED_ID_LEN])
{
    if (!s_open) return false;
    if (storage_cred_revoked(cred_id)) return true;
    uint8_t hash[32];
    crypto_sha256(cred_id, STORAGE_CRED_ID_LEN, hash);
    static uint8_t list[STORAGE_MAX_REVOKED * 32];
    size_t len = sizeof(list);
    esp_err_t err = nvs_get_blob(s_nvs, "revoked", list, &len);
    if (err == ESP_ERR_NVS_NOT_FOUND) len = 0;
    else if (err != ESP_OK) return false;
    if (len + 32 > sizeof(list)) {
        memmove(list, list + 32, sizeof(list) - 32);  // drop oldest
        len = sizeof(list) - 32;
    }
    memcpy(list + len, hash, 32);
    len += 32;
    err = nvs_set_blob(s_nvs, "revoked", list, len);
    if (err == ESP_OK) err = nvs_commit(s_nvs);
    crypto_zeroize(list, sizeof(list));
    crypto_zeroize(hash, sizeof(hash));
    return err == ESP_OK;
}

typedef struct {
    uint8_t paired;
    uint8_t peer_id_type;
    uint8_t reserved[2];
    uint8_t auth_key[32];
    uint8_t peer_id_addr[6];
    uint8_t app_pub_hash[32];
} companion_blob_t;

bool storage_companion_load(companion_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    if (!s_open) return false;
    companion_blob_t blob;
    size_t len = sizeof(blob);
    esp_err_t err = nvs_get_blob(s_nvs, "companion", &blob, &len);
    if (err == ESP_ERR_NVS_NOT_FOUND) return true;  // unpaired
    if (err != ESP_OK || len != sizeof(blob)) return false;
    cfg->paired = blob.paired != 0;
    cfg->peer_id_type = blob.peer_id_type;
    memcpy(cfg->auth_key, blob.auth_key, 32);
    memcpy(cfg->peer_id_addr, blob.peer_id_addr, 6);
    memcpy(cfg->app_pub_hash, blob.app_pub_hash, 32);
    crypto_zeroize(&blob, sizeof(blob));
    return true;
}

bool storage_companion_save(const companion_config_t *cfg)
{
    if (!s_open) return false;
    companion_blob_t blob = {0};
    blob.paired = cfg->paired ? 1 : 0;
    blob.peer_id_type = cfg->peer_id_type;
    memcpy(blob.auth_key, cfg->auth_key, 32);
    memcpy(blob.peer_id_addr, cfg->peer_id_addr, 6);
    memcpy(blob.app_pub_hash, cfg->app_pub_hash, 32);
    esp_err_t err = nvs_set_blob(s_nvs, "companion", &blob, sizeof(blob));
    if (err == ESP_OK) err = nvs_commit(s_nvs);
    crypto_zeroize(&blob, sizeof(blob));
    return err == ESP_OK;
}

bool storage_companion_clear(void)
{
    if (!s_open) return false;
    esp_err_t err = nvs_erase_key(s_nvs, "companion");
    if (err == ESP_ERR_NVS_NOT_FOUND) err = ESP_OK;
    if (err == ESP_OK) err = nvs_commit(s_nvs);
    return err == ESP_OK;
}

bool storage_wipe_all(void)
{
    if (!s_open) return false;
    esp_err_t err = nvs_erase_all(s_nvs);
    if (err == ESP_OK) err = nvs_commit(s_nvs);
    if (err != ESP_OK) return false;
    crypto_zeroize(s_master, sizeof(s_master));
    s_master_loaded = false;
    return load_or_create_master();
}
