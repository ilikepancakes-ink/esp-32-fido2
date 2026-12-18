#include "companion.h"

#include <string.h>

#include "ble.h"
#include "crypto.h"
#include "ctap.h"
#include "ctaphid.h"
#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "host/ble_gap.h"
#include "host/ble_store.h"
#include "led.h"
#include "os/os_mbuf.h"
#include "storage.h"

static const char *TAG = "companion";

#define PROTO_VER 1
#define CMD_PAIR       0x01
#define CMD_HELLO      0x02
#define CMD_AUTH       0x03
#define CMD_STATUS     0x10
#define CMD_START_BLE  0x11
#define CMD_STOP_BLE   0x12
#define CMD_SET_PIN    0x13
#define CMD_LIST_CREDS 0x14
#define CMD_DELETE     0x15
#define CMD_UNPAIR     0x16

#define ST_OK              0
#define ST_NOT_PAIRED      1
#define ST_ALREADY_PAIRED  2
#define ST_NOT_PAIRING     3
#define ST_AUTH_REQUIRED   4
#define ST_AUTH_FAILED     5
#define ST_PIN_ALREADY_SET 6
#define ST_PIN_INVALID     7
#define ST_PIN_NOT_SET     8
#define ST_UP_TIMEOUT      9
#define ST_INVALID         10
#define ST_NOT_FOUND       11
#define ST_BUSY            12

#define FRAME_MAX 512
#define PAIRING_WINDOW_US (120LL * 1000000)
#define BOOT_HOLD_MS 3000
#define FW_VERSION 0x00040000u

uint16_t companion_resp_handle;
uint16_t companion_status_handle;

static uint16_t s_conn = BLE_HS_CONN_HANDLE_NONE;
static ble_addr_t s_peer_id;
static volatile bool s_pairing_mode;
static volatile int64_t s_pairing_deadline_us;

// Session state (companion task only, reset on disconnect).
static struct {
    bool hello_pending;
    bool authenticated;
    uint8_t device_nonce[16];
    uint8_t app_nonce[16];
    uint8_t session_key[32];
    uint16_t next_seq;  // next expected request sequence
} s_session;

typedef struct {
    uint16_t len;
    uint8_t data[FRAME_MAX];
} frame_t;

// Pending BLE-first pairing session awaiting USB approval. The
// tentative auth key is NOT stored until USB proof + PIN + touch.
static struct {
    bool active;
    uint8_t session_id[16];
    uint8_t auth_key[32];
    uint8_t app_pub_hash[32];
    int64_t expires_us;
} s_pending_pair;
static QueueHandle_t s_queue;

// --- response sending ---------------------------------------------------------
// Response frame: [ver][cmd|0x80][seq LE][frag_idx][frag_count][chunk]
// plus tag16 = HMAC(session_key, header||chunk)[0:16] when the session
// is authenticated. Unauthenticated responses (PAIR/HELLO/AUTH) have
// no tag; they ride the encrypted bonded link only.

static void send_response(uint8_t cmd, uint16_t seq, const uint8_t *payload,
                          size_t payload_len)
{
    if (s_conn == BLE_HS_CONN_HANDLE_NONE || companion_resp_handle == 0) {
        return;
    }
    uint16_t mtu = ble_att_mtu(s_conn);
    size_t frag_cap = mtu > 3 ? mtu - 3 : 20;
    if (frag_cap > 512) frag_cap = 512;
    size_t overhead = 6 + (s_session.authenticated ? 16 : 0);
    size_t chunk_cap = frag_cap > overhead ? frag_cap - overhead : 1;
    size_t frag_count = (payload_len + chunk_cap - 1) / chunk_cap;
    if (frag_count == 0) frag_count = 1;
    if (frag_count > 255) return;

    uint8_t buf[512];
    size_t sent = 0;
    for (size_t i = 0; i < frag_count; i++) {
        size_t chunk = payload_len - sent;
        if (chunk > chunk_cap) chunk = chunk_cap;
        buf[0] = PROTO_VER;
        buf[1] = cmd | 0x80;
        buf[2] = seq & 0xff;
        buf[3] = seq >> 8;
        buf[4] = (uint8_t)i;
        buf[5] = (uint8_t)frag_count;
        if (chunk > 0) memcpy(buf + 6, payload + sent, chunk);
        size_t frame_len = 6 + chunk;
        if (s_session.authenticated) {
            uint8_t mac[32];
            crypto_hmac_sha256(s_session.session_key, 32, buf, frame_len,
                               mac);
            memcpy(buf + frame_len, mac, 16);
            crypto_zeroize(mac, sizeof(mac));
            frame_len += 16;
        }
        struct os_mbuf *om = ble_hs_mbuf_from_flat(buf, frame_len);
        if (!om || ble_gatts_notify_custom(s_conn, companion_resp_handle,
                                           om) != 0) {
            ESP_LOGW(TAG, "response notify failed");
            return;
        }
        sent += chunk;
    }
}

static void send_status(uint8_t cmd, uint16_t seq, uint8_t status)
{
    send_response(cmd, seq, &status, 1);
}

// --- pairing mode -------------------------------------------------------------

static void pairing_mode_set(bool on)
{
    s_pairing_mode = on;
    led_companion_pairing(on);
    if (on) {
        s_pairing_deadline_us = esp_timer_get_time() + PAIRING_WINDOW_US;
        ble_set_advertising_enabled(true);
        ESP_LOGI(TAG, "companion pairing window open (120s)");
    } else {
        ESP_LOGI(TAG, "companion pairing window closed");
    }
}

bool companion_is_paired(void)
{
    companion_config_t cfg;
    bool ok = storage_companion_load(&cfg) && cfg.paired;
    crypto_zeroize(&cfg, sizeof(cfg));
    return ok;
}

bool companion_pairing_active(void)
{
    return s_pairing_mode &&
           esp_timer_get_time() < s_pairing_deadline_us;
}

// BOOT hold watcher. Hold 3s with no companion paired: pairing mode.
// Already paired: the combo is ignored entirely, by design.
static void boot_watch_task(void *arg)
{
    (void)arg;
    esp_task_wdt_add(NULL);
    int held_ms = 0;
    bool acted = false;
    for (;;) {
        esp_task_wdt_reset();
        if (s_pairing_mode &&
            esp_timer_get_time() >= s_pairing_deadline_us) {
            pairing_mode_set(false);
        }
        if (gpio_get_level(GPIO_NUM_0) == 0) {
            held_ms += 50;
            if (held_ms >= BOOT_HOLD_MS && !acted) {
                acted = true;
                if (companion_is_paired()) {
                    ESP_LOGI(TAG, "BOOT hold ignored: companion already "
                                  "paired");
                } else if (!s_pairing_mode) {
                    pairing_mode_set(true);
                }
            }
        } else {
            held_ms = 0;
            acted = false;
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

// --- command handling ---------------------------------------------------------

static bool pin_payload_ok(const uint8_t *pin, size_t len)
{
    if (len < 4 || len > 63) return false;
    for (size_t i = 0; i < len; i++) {
        if (pin[i] == 0) return false;
    }
    return true;
}

// Verify key PIN from payload; maps CTAP status to companion status.
static uint8_t verify_pin_payload(const uint8_t *pin, size_t len)
{
    if (!ctap_pin_is_set()) return ST_PIN_NOT_SET;
    if (!pin_payload_ok(pin, len)) return ST_PIN_INVALID;
    uint8_t rc = ctap_companion_verify_pin(pin, len);
    return rc == 0 ? ST_OK : ST_PIN_INVALID;
}

static bool wait_touch(void)
{
    ctaphid_clear_cancel();
    return ctap_companion_wait_up();
}

uint8_t companion_pair_over_usb(uint32_t cid, const uint8_t *payload, size_t len)
{
    if (companion_is_paired()) return ST_ALREADY_PAIRED;
    if (!s_pending_pair.active ||
        esp_timer_get_time() >= s_pending_pair.expires_us) {
        crypto_zeroize(&s_pending_pair, sizeof(s_pending_pair));
        return ST_NOT_PAIRING;
    }
    if (len < 49 || len > 49 + 63) return ST_INVALID;
    uint8_t pin_len = payload[48];
    if (len != (size_t)49 + pin_len) return ST_INVALID;
    // Session binding: USB approval must name the exact BLE session.
    if (!crypto_ct_equal(payload, s_pending_pair.session_id, 16)) {
        return ST_AUTH_FAILED;
    }
    uint8_t msg[24 + 16];
    memcpy(msg, "companion-usb-approve-v1", 24);
    memcpy(msg + 24, s_pending_pair.session_id, 16);
    uint8_t mac[32];
    crypto_hmac_sha256(s_pending_pair.auth_key, 32, msg, sizeof(msg), mac);
    bool proof_ok = crypto_ct_equal(mac, payload + 16, 32);
    crypto_zeroize(mac, sizeof(mac));
    if (!proof_ok) return ST_AUTH_FAILED;
    // PIN prompt step: reuse the ClientPIN verifier + retry counter.
    // KDF takes ~6s; tell the host we are processing, not dead.
    ctap_companion_keepalive(cid, 1);
    if (ctap_pin_is_set()) {
        uint8_t rc = verify_pin_payload(payload + 49, pin_len);
        if (rc != ST_OK) return rc;
    } else if (pin_len != 0) {
        return ST_INVALID;
    }
    // Physical ownership: fresh touch, LED solid blue. Rapid blink
    // off first so the touch prompt is unambiguous.
    pairing_mode_set(false);
    ctaphid_clear_cancel();
    if (!ctap_companion_wait_up_cid(cid)) {
        // Keep the pending session until expiry so the user can tap
        // approve again without redoing the Bluetooth step.
        if (esp_timer_get_time() < s_pending_pair.expires_us) {
            pairing_mode_set(true);
            s_pairing_deadline_us = s_pending_pair.expires_us;
        }
        return ST_UP_TIMEOUT;
    }
    companion_config_t cfg = {0};
    cfg.paired = true;
    memcpy(cfg.auth_key, s_pending_pair.auth_key, 32);
    memcpy(cfg.app_pub_hash, s_pending_pair.app_pub_hash, 32);
    bool ok = storage_companion_save(&cfg);
    crypto_zeroize(&cfg, sizeof(cfg));
    crypto_zeroize(&s_pending_pair, sizeof(s_pending_pair));
    if (!ok) return ST_BUSY;
    led_success();
    ESP_LOGI(TAG, "companion paired: BLE session approved over USB");
    return ST_OK;
}

// BLE pairing step 1: ECDH exchange, tentative key, session id.
// Nothing is stored yet; USB approval completes pairing.
static void handle_pair_ble(uint16_t seq, const uint8_t *payload, size_t len)
{
    if (companion_is_paired()) {
        send_status(CMD_PAIR, seq, ST_ALREADY_PAIRED);
        return;
    }
    if (!companion_pairing_active()) {
        send_status(CMD_PAIR, seq, ST_NOT_PAIRING);
        return;
    }
    if (len != 80) {  // app pub X||Y (64) + app nonce (16)
        send_status(CMD_PAIR, seq, ST_INVALID);
        return;
    }
    uint8_t priv[32], pub_x[32], pub_y[32], shared[32];
    if (!crypto_p256_keygen(priv, pub_x, pub_y) ||
        !crypto_p256_ecdh(priv, payload, payload + 32, shared)) {
        crypto_zeroize(priv, sizeof(priv));
        send_status(CMD_PAIR, seq, ST_INVALID);
        return;
    }
    crypto_zeroize(priv, sizeof(priv));
    crypto_zeroize(&s_pending_pair, sizeof(s_pending_pair));
    static const char salt[] = "esp32-fido-companion-v1";
    static const char info[] = "auth-key";
    bool ok = crypto_hkdf_sha256(shared, 32, (const uint8_t *)salt,
                                 sizeof(salt) - 1,
                                 (const uint8_t *)info, sizeof(info) - 1,
                                 s_pending_pair.auth_key, 32);
    crypto_zeroize(shared, sizeof(shared));
    if (!ok || !crypto_random(s_pending_pair.session_id, 16)) {
        crypto_zeroize(&s_pending_pair, sizeof(s_pending_pair));
        send_status(CMD_PAIR, seq, ST_INVALID);
        return;
    }
    crypto_sha256(payload, 64, s_pending_pair.app_pub_hash);
    s_pending_pair.active = true;
    s_pending_pair.expires_us = esp_timer_get_time() + 180LL * 1000000;
    uint8_t resp[1 + 64 + 16];
    resp[0] = ST_OK;
    memcpy(resp + 1, pub_x, 32);
    memcpy(resp + 33, pub_y, 32);
    memcpy(resp + 65, s_pending_pair.session_id, 16);
    send_response(CMD_PAIR, seq, resp, sizeof(resp));
    ESP_LOGI(TAG, "companion BLE pairing session started, awaiting "
                  "USB approval");
}

static void handle_hello(uint16_t seq, const uint8_t *payload, size_t len)
{
    if (!companion_is_paired()) {
        send_status(CMD_HELLO, seq, ST_NOT_PAIRED);
        return;
    }
    if (len != 16 || !crypto_random(s_session.device_nonce, 16)) {
        send_status(CMD_HELLO, seq, ST_INVALID);
        return;
    }
    memcpy(s_session.app_nonce, payload, 16);
    s_session.hello_pending = true;
    s_session.authenticated = false;
    uint8_t resp[17];
    resp[0] = ST_OK;
    memcpy(resp + 1, s_session.device_nonce, 16);
    send_response(CMD_HELLO, seq, resp, sizeof(resp));
}

static void handle_auth(uint16_t seq, const uint8_t *payload, size_t len)
{
    companion_config_t cfg;
    if (!storage_companion_load(&cfg) || !cfg.paired) {
        crypto_zeroize(&cfg, sizeof(cfg));
        send_status(CMD_AUTH, seq, ST_NOT_PAIRED);
        return;
    }
    if (!s_session.hello_pending || len != 32) {
        crypto_zeroize(&cfg, sizeof(cfg));
        send_status(CMD_AUTH, seq, ST_AUTH_REQUIRED);
        return;
    }
    // proof = HMAC(auth_key, "companion-auth-v1"||device_nonce||app_nonce)
    uint8_t msg[17 + 32];
    memcpy(msg, "companion-auth-v1", 17);
    memcpy(msg + 17, s_session.device_nonce, 16);
    memcpy(msg + 33, s_session.app_nonce, 16);
    uint8_t mac[32];
    crypto_hmac_sha256(cfg.auth_key, 32, msg, sizeof(msg), mac);
    bool ok = crypto_ct_equal(mac, payload, 32);
    crypto_zeroize(mac, sizeof(mac));
    if (!ok) {
        crypto_zeroize(&cfg, sizeof(cfg));
        s_session.hello_pending = false;
        led_failure();
        send_status(CMD_AUTH, seq, ST_AUTH_FAILED);
        return;
    }
    uint8_t salt[32];
    memcpy(salt, s_session.device_nonce, 16);
    memcpy(salt + 16, s_session.app_nonce, 16);
    static const char info[] = "session";
    ok = crypto_hkdf_sha256(cfg.auth_key, 32, salt, sizeof(salt),
                            (const uint8_t *)info, sizeof(info) - 1,
                            s_session.session_key, 32);
    crypto_zeroize(&cfg, sizeof(cfg));
    if (!ok) {
        send_status(CMD_AUTH, seq, ST_AUTH_FAILED);
        return;
    }
    s_session.hello_pending = false;
    s_session.authenticated = true;
    s_session.next_seq = 1;
    send_status(CMD_AUTH, seq, ST_OK);
    ESP_LOGI(TAG, "companion session authenticated");
}

// Authenticated commands. Payload is after header, tag already verified
// and stripped by the dispatcher.
static void handle_authed(uint8_t cmd, uint16_t seq, const uint8_t *payload,
                          size_t len)
{
    switch (cmd) {
    case CMD_STATUS: {
        uint8_t resp[9];
        resp[0] = ST_OK;
        resp[1] = ctap_pin_is_set() ? 1 : 0;
        resp[2] = (uint8_t)storage_resident_count();
        resp[3] = ble_advertising_enabled() ? 1 : 0;
        resp[4] = 1;  // paired (we are authenticated)
        resp[5] = FW_VERSION & 0xff;
        resp[6] = (FW_VERSION >> 8) & 0xff;
        resp[7] = (FW_VERSION >> 16) & 0xff;
        resp[8] = (FW_VERSION >> 24) & 0xff;
        send_response(cmd, seq, resp, sizeof(resp));
        break;
    }
    case CMD_START_BLE:
        ble_set_advertising_enabled(true);
        send_status(cmd, seq, ST_OK);
        break;
    case CMD_STOP_BLE:
        ble_set_advertising_enabled(false);
        send_status(cmd, seq, ST_OK);
        break;
    case CMD_SET_PIN: {
        if (ctap_pin_is_set()) {
            send_status(cmd, seq, ST_PIN_ALREADY_SET);
            break;
        }
        if (!pin_payload_ok(payload, len)) {
            send_status(cmd, seq, ST_PIN_INVALID);
            break;
        }
        if (!wait_touch()) {
            send_status(cmd, seq, ST_UP_TIMEOUT);
            break;
        }
        uint8_t rc = ctap_companion_set_pin(payload, len);
        if (rc == 0) {
            led_success();
            send_status(cmd, seq, ST_OK);
        } else {
            send_status(cmd, seq, ST_PIN_INVALID);
        }
        break;
    }
    case CMD_LIST_CREDS: {
        uint8_t rc = verify_pin_payload(payload, len);
        if (rc != ST_OK) {
            send_status(cmd, seq, rc);
            break;
        }
        if (!wait_touch()) {
            send_status(cmd, seq, ST_UP_TIMEOUT);
            break;
        }
        static uint8_t resp[4096];
        size_t off = 0;
        resp[off++] = ST_OK;
        size_t count_at = off++;
        uint8_t count = 0;
        for (int slot = 0; slot < STORAGE_MAX_RESIDENT; slot++) {
            resident_cred_t cred;
            if (!storage_resident_load(slot, &cred)) continue;
            size_t rp_len = strlen(cred.rp_id);
            size_t name_len = strlen(cred.user_name);
            size_t disp_len = strlen(cred.user_display);
            size_t need = 1 + 32 + 1 + rp_len + 1 + name_len + 1 +
                          disp_len + 1;
            if (off + need > sizeof(resp)) break;
            resp[off++] = (uint8_t)slot;
            memcpy(resp + off, cred.cred_id, 32);
            off += 32;
            resp[off++] = (uint8_t)rp_len;
            memcpy(resp + off, cred.rp_id, rp_len);
            off += rp_len;
            resp[off++] = (uint8_t)name_len;
            memcpy(resp + off, cred.user_name, name_len);
            off += name_len;
            resp[off++] = (uint8_t)disp_len;
            memcpy(resp + off, cred.user_display, disp_len);
            off += disp_len;
            resp[off++] = cred.cred_protect;
            count++;
            crypto_zeroize(&cred, sizeof(cred));
        }
        resp[count_at] = count;
        send_response(cmd, seq, resp, off);
        break;
    }
    case CMD_DELETE: {
        // payload: PIN || 0x00 || cred_id[32]
        const uint8_t *sep = memchr(payload, 0, len);
        if (!sep || (size_t)(len - (sep - payload) - 1) != 32) {
            send_status(cmd, seq, ST_INVALID);
            break;
        }
        uint8_t rc = verify_pin_payload(payload, sep - payload);
        if (rc != ST_OK) {
            send_status(cmd, seq, rc);
            break;
        }
        if (!wait_touch()) {
            send_status(cmd, seq, ST_UP_TIMEOUT);
            break;
        }
        const uint8_t *cred_id = sep + 1;
        bool found = false;
        for (int slot = 0; slot < STORAGE_MAX_RESIDENT; slot++) {
            resident_cred_t cred;
            if (!storage_resident_load(slot, &cred)) continue;
            bool match = crypto_ct_equal(cred.cred_id, cred_id, 32);
            crypto_zeroize(&cred, sizeof(cred));
            if (match) {
                storage_revoke_cred(cred_id);
                found = storage_resident_delete(slot);
                break;
            }
        }
        if (found) led_success();
        send_status(cmd, seq, found ? ST_OK : ST_NOT_FOUND);
        break;
    }
    case CMD_UNPAIR: {
        if (ctap_pin_is_set()) {
            uint8_t rc = verify_pin_payload(payload, len);
            if (rc != ST_OK) {
                send_status(cmd, seq, rc);
                break;
            }
        }
        if (!wait_touch()) {
            send_status(cmd, seq, ST_UP_TIMEOUT);
            break;
        }
        companion_config_t cfg;
        storage_companion_load(&cfg);
        ble_addr_t peer = { .type = cfg.peer_id_type };
        memcpy(peer.val, cfg.peer_id_addr, 6);
        crypto_zeroize(&cfg, sizeof(cfg));
        storage_companion_clear();
        bool peer_set = false;
        for (int i = 0; i < 6; i++) peer_set |= peer.val[i] != 0;
        if (peer_set) ble_store_util_delete_peer(&peer);
        send_status(cmd, seq, ST_OK);
        // Session dies with the pairing.
        crypto_zeroize(&s_session, sizeof(s_session));
        ESP_LOGI(TAG, "companion unpaired");
        break;
    }
    default:
        send_status(cmd, seq, ST_INVALID);
        break;
    }
}

static void handle_frame(const uint8_t *data, size_t len)
{
    if (len < 4 || data[0] != PROTO_VER) return;
    uint8_t cmd = data[1];
    uint16_t seq = data[2] | (data[3] << 8);
    const uint8_t *payload = data + 4;
    size_t payload_len = len - 4;

    if (cmd == CMD_PAIR) {
        handle_pair_ble(seq, payload, payload_len);
        return;
    }
    if (cmd == CMD_HELLO) {
        handle_hello(seq, payload, payload_len);
        return;
    }
    if (cmd == CMD_AUTH) {
        handle_auth(seq, payload, payload_len);
        return;
    }
    // Everything else needs an authenticated session, exact next
    // sequence number, and a valid tag. Fail closed, no oracle detail
    // beyond auth_required.
    if (!s_session.authenticated || payload_len < 16 ||
        seq != s_session.next_seq) {
        send_status(cmd, seq, ST_AUTH_REQUIRED);
        return;
    }
    size_t body_len = payload_len - 16;
    uint8_t mac[32];
    crypto_hmac_sha256(s_session.session_key, 32, data, 4 + body_len, mac);
    bool ok = crypto_ct_equal(mac, payload + body_len, 16);
    crypto_zeroize(mac, sizeof(mac));
    if (!ok) {
        send_status(cmd, seq, ST_AUTH_FAILED);
        return;
    }
    s_session.next_seq++;
    handle_authed(cmd, seq, payload, body_len);
}

static void companion_task(void *arg)
{
    (void)arg;
    esp_task_wdt_add(NULL);
    static frame_t frame;
    for (;;) {
        esp_task_wdt_reset();
        if (xQueueReceive(s_queue, &frame, pdMS_TO_TICKS(1000)) == pdTRUE) {
            handle_frame(frame.data, frame.len);
            crypto_zeroize(&frame, sizeof(frame));
        }
    }
}

// --- GATT access --------------------------------------------------------------

int companion_access_cmd(uint16_t conn, uint16_t attr,
                         struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn; (void)attr; (void)arg;
    if (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    frame_t frame;
    uint16_t len = 0;
    if (ble_hs_mbuf_to_flat(ctxt->om, frame.data, sizeof(frame.data),
                            &len) != 0) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    frame.len = len;
    if (xQueueSend(s_queue, &frame, 0) != pdTRUE) {
        return BLE_ATT_ERR_INSUFFICIENT_RES;
    }
    return 0;
}

int companion_access_resp(uint16_t conn, uint16_t attr,
                          struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn; (void)attr; (void)arg;
    if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        uint8_t zero = 0;
        return os_mbuf_append(ctxt->om, &zero, 1) == 0
                   ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
    }
    return BLE_ATT_ERR_UNLIKELY;
}

int companion_access_status(uint16_t conn, uint16_t attr,
                            struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn; (void)attr; (void)arg;
    if (ctxt->op != BLE_GATT_ACCESS_OP_READ_CHR) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    // flags: bit0 paired, bit1 pairing window open, bit2 PIN set,
    // bit3 FIDO BLE advertising enabled.
    uint8_t flags = 0;
    if (companion_is_paired()) flags |= 1;
    if (companion_pairing_active()) flags |= 2;
    if (ctap_pin_is_set()) flags |= 4;
    if (ble_advertising_enabled()) flags |= 8;
    return os_mbuf_append(ctxt->om, &flags, 1) == 0
               ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
}

void companion_on_connect(uint16_t conn, const ble_addr_t *peer_id)
{
    s_conn = conn;
    if (peer_id) s_peer_id = *peer_id;
    crypto_zeroize(&s_session, sizeof(s_session));
}

void companion_on_disconnect(void)
{
    s_conn = BLE_HS_CONN_HANDLE_NONE;
    crypto_zeroize(&s_session, sizeof(s_session));
}

void companion_init(void)
{
    s_queue = xQueueCreate(4, sizeof(frame_t));
    xTaskCreate(companion_task, "companion", 8192, NULL, 4, NULL);
    xTaskCreate(boot_watch_task, "boot_watch", 3072, NULL, 3, NULL);
    ESP_LOGI(TAG, "companion channel ready, paired=%d",
             companion_is_paired());
}
