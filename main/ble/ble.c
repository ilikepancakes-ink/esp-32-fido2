#include "ble.h"

#include <string.h>

#include "companion.h"
#include "ctaphid.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "host/ble_gap.h"
#include "host/ble_gatt.h"
#include "host/ble_hs.h"
#include "host/ble_store.h"
#include "host/ble_uuid.h"
#include "host/util/util.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "led.h"
#include "nimble/nimble_port.h"
#include "nvs_flash.h"
#include "nimble/nimble_port_freertos.h"
#include "os/os_mbuf.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

static const char *TAG = "ble-fido";

#define BLE_CMD_PING      0x81
#define BLE_CMD_KEEPALIVE 0x82
#define BLE_CMD_MSG       0x83
#define BLE_CMD_CANCEL    0x84
#define BLE_CMD_ERROR     0xbf

#define ERR_INVALID_CMD 0x01
#define ERR_INVALID_PAR 0x02
#define ERR_INVALID_LEN 0x03
#define ERR_INVALID_SEQ 0x04
#define ERR_CHANNEL_BUSY 0x06

#define BLE_MAX_MSG 2048
#define PAIRING_WINDOW_US (300LL * 1000000)

static uint16_t s_conn = BLE_HS_CONN_HANDLE_NONE;
static uint16_t s_status_handle;
static uint8_t s_own_addr_type;
static int64_t s_boot_us;
static int64_t s_conn_start_us;
static volatile bool s_conn_encrypted;
static bool s_conn_in_window;

// RX reassembly (NimBLE host task only).
static struct {
    bool active;
    uint8_t cmd;
    uint16_t expected;
    uint16_t received;
    uint8_t next_seq;
    uint8_t buf[BLE_MAX_MSG];
} s_rx;

// FIDO characteristic UUIDs F1D0FFFx-DEAA-ECEE-B42F-C9BA7ED623BB.
// NimBLE 128-bit UUIDs are little-endian on the wire struct.
#define FIDO_UUID128(x) \
    BLE_UUID128_INIT(0xbb, 0x23, 0xd6, 0x7e, 0xba, 0xc9, 0x2f, 0xb4, \
                     0xee, 0xec, 0xaa, 0xde, (x), 0xff, 0xd0, 0xf1)
static const ble_uuid128_t UUID_CTRL = FIDO_UUID128(0xf1);
static const ble_uuid128_t UUID_STATUS = FIDO_UUID128(0xf2);
static const ble_uuid128_t UUID_CTRL_LEN = FIDO_UUID128(0xf3);
static const ble_uuid128_t UUID_REV_BITFIELD = FIDO_UUID128(0xf4);

// Companion service UUIDs 8f2e000X-5c3a-4d1e-9a77-2b6f0c1d4e50,
// little-endian byte order for NimBLE structs.
#define COMPANION_UUID128(x) \
    BLE_UUID128_INIT(0x50, 0x4e, 0x1d, 0x0c, 0x6f, 0x2b, 0x77, 0x9a, \
                     0x1e, 0x4d, 0x3a, 0x5c, (x), 0x00, 0x2e, 0x8f)
static const ble_uuid128_t UUID_COMP_SVC = COMPANION_UUID128(0x01);
static const ble_uuid128_t UUID_COMP_CMD = COMPANION_UUID128(0x02);
static const ble_uuid128_t UUID_COMP_RESP = COMPANION_UUID128(0x03);
static const ble_uuid128_t UUID_COMP_STATUS = COMPANION_UUID128(0x04);

static volatile bool s_adv_enabled = true;

static int gap_event(struct ble_gap_event *event, void *arg);
static void start_advertising(void);

// --- TX fragmentation ---------------------------------------------------------
// Frame: CMD, HLEN, LLEN, DATA. Continuation: SEQ (0..0x7f), DATA.
// Fragment size is the negotiated ATT MTU minus 3.

static void send_frame(uint8_t cmd, const uint8_t *data, uint16_t len)
{
    if (s_conn == BLE_HS_CONN_HANDLE_NONE || s_status_handle == 0) return;
    uint16_t mtu = ble_att_mtu(s_conn);
    uint16_t frag = mtu > 3 ? mtu - 3 : 20;
    if (frag > 512) frag = 512;

    uint8_t buf[512];
    buf[0] = cmd;
    buf[1] = (uint8_t)(len >> 8);
    buf[2] = (uint8_t)(len & 0xff);
    uint16_t chunk = len < frag - 3 ? len : frag - 3;
    if (chunk > 0) memcpy(buf + 3, data, chunk);
    struct os_mbuf *om = ble_hs_mbuf_from_flat(buf, 3 + chunk);
    if (om) ble_gatts_notify_custom(s_conn, s_status_handle, om);
    uint16_t sent = chunk;
    uint8_t seq = 0;
    while (sent < len) {
        uint16_t remaining = len - sent;
        chunk = remaining < frag - 1 ? remaining : frag - 1;
        buf[0] = seq++;
        memcpy(buf + 1, data + sent, chunk);
        om = ble_hs_mbuf_from_flat(buf, 1 + chunk);
        if (!om || ble_gatts_notify_custom(s_conn, s_status_handle, om) != 0) {
            ESP_LOGW(TAG, "notify failed mid-frame");
            return;
        }
        sent += chunk;
    }
}

static void send_error(uint8_t code)
{
    send_frame(BLE_CMD_ERROR, &code, 1);
}

void ble_send_response(const uint8_t *data, size_t len)
{
    send_frame(BLE_CMD_MSG, data, (uint16_t)len);
}

void ble_send_keepalive(uint8_t status)
{
    send_frame(BLE_CMD_KEEPALIVE, &status, 1);
}

// --- RX -----------------------------------------------------------------------

static void handle_frame(uint8_t cmd, const uint8_t *data, uint16_t len)
{
    switch (cmd) {
    case BLE_CMD_PING:
        send_frame(BLE_CMD_PING, data, len);
        break;
    case BLE_CMD_CANCEL:
        ctaphid_cancel(FIDO_BLE_CID);
        break;
    case BLE_CMD_MSG:
        if (!ctaphid_submit_cbor(FIDO_BLE_CID, data, len)) {
            send_error(ERR_CHANNEL_BUSY);
        }
        break;
    default:
        send_error(ERR_INVALID_CMD);
        break;
    }
}

static void rx_fragment(const uint8_t *data, uint16_t len)
{
    if (len == 0) return;
    if (data[0] & 0x80) {
        // Initialization fragment.
        if (len < 3) {
            send_error(ERR_INVALID_LEN);
            return;
        }
        uint16_t total = ((uint16_t)data[1] << 8) | data[2];
        if (total > BLE_MAX_MSG) {
            send_error(ERR_INVALID_LEN);
            return;
        }
        s_rx.active = true;
        s_rx.cmd = data[0];
        s_rx.expected = total;
        s_rx.next_seq = 0;
        uint16_t chunk = len - 3 < total ? len - 3 : total;
        memcpy(s_rx.buf, data + 3, chunk);
        s_rx.received = chunk;
    } else {
        if (!s_rx.active) return;
        if (data[0] != s_rx.next_seq) {
            s_rx.active = false;
            send_error(ERR_INVALID_SEQ);
            return;
        }
        s_rx.next_seq++;
        uint16_t remaining = s_rx.expected - s_rx.received;
        uint16_t chunk = len - 1 < remaining ? len - 1 : remaining;
        memcpy(s_rx.buf + s_rx.received, data + 1, chunk);
        s_rx.received += chunk;
    }
    if (s_rx.active && s_rx.received >= s_rx.expected) {
        s_rx.active = false;
        handle_frame(s_rx.cmd, s_rx.buf, s_rx.expected);
    }
}

// --- GATT ---------------------------------------------------------------------

static int access_ctrl(uint16_t conn, uint16_t attr,
                       struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn; (void)attr; (void)arg;
    if (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    uint8_t buf[512];
    uint16_t len = 0;
    int rc = ble_hs_mbuf_to_flat(ctxt->om, buf, sizeof(buf), &len);
    if (rc != 0) return BLE_ATT_ERR_UNLIKELY;
    rx_fragment(buf, len);
    return 0;
}

static int access_status(uint16_t conn, uint16_t attr,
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

static int access_ctrl_len(uint16_t conn, uint16_t attr,
                           struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn; (void)attr; (void)arg;
    if (ctxt->op != BLE_GATT_ACCESS_OP_READ_CHR) return BLE_ATT_ERR_UNLIKELY;
    // Max control point fragment size, big-endian 512.
    uint8_t v[2] = { 0x02, 0x00 };
    return os_mbuf_append(ctxt->om, v, sizeof(v)) == 0
               ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
}

static uint8_t s_rev_bitfield = 0x20;  // FIDO2 rev 1 supported

static int access_rev_bitfield(uint16_t conn, uint16_t attr,
                               struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn; (void)attr; (void)arg;
    if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        return os_mbuf_append(ctxt->om, &s_rev_bitfield, 1) == 0
                   ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
    }
    if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
        // Client selects revision; only 0x20 (FIDO2) is accepted.
        uint8_t v = 0;
        uint16_t len = 0;
        if (ble_hs_mbuf_to_flat(ctxt->om, &v, 1, &len) != 0 || len != 1 ||
            v != 0x20) {
            return BLE_ATT_ERR_VALUE_NOT_ALLOWED;
        }
        return 0;
    }
    return BLE_ATT_ERR_UNLIKELY;
}

static const struct ble_gatt_svc_def s_services[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = BLE_UUID16_DECLARE(0xFFFD),
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &UUID_CTRL.u,
                .access_cb = access_ctrl,
                .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC,
            },
            {
                .uuid = &UUID_STATUS.u,
                .access_cb = access_status,
                .val_handle = &s_status_handle,
                .flags = BLE_GATT_CHR_F_NOTIFY | BLE_GATT_CHR_F_READ |
                         BLE_GATT_CHR_F_READ_ENC |
                         BLE_GATT_CHR_F_NOTIFY_INDICATE_ENC,
            },
            {
                .uuid = &UUID_CTRL_LEN.u,
                .access_cb = access_ctrl_len,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC,
            },
            {
                .uuid = &UUID_REV_BITFIELD.u,
                .access_cb = access_rev_bitfield,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_WRITE |
                         BLE_GATT_CHR_F_READ_ENC | BLE_GATT_CHR_F_WRITE_ENC,
            },
            { 0 },
        },
    },
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &UUID_COMP_SVC.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &UUID_COMP_CMD.u,
                .access_cb = companion_access_cmd,
                .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC,
            },
            {
                .uuid = &UUID_COMP_RESP.u,
                .access_cb = companion_access_resp,
                .val_handle = &companion_resp_handle,
                .flags = BLE_GATT_CHR_F_NOTIFY | BLE_GATT_CHR_F_READ |
                         BLE_GATT_CHR_F_READ_ENC |
                         BLE_GATT_CHR_F_NOTIFY_INDICATE_ENC,
            },
            {
                .uuid = &UUID_COMP_STATUS.u,
                .access_cb = companion_access_status,
                .val_handle = &companion_status_handle,
                .flags = BLE_GATT_CHR_F_NOTIFY | BLE_GATT_CHR_F_READ |
                         BLE_GATT_CHR_F_READ_ENC |
                         BLE_GATT_CHR_F_NOTIFY_INDICATE_ENC,
            },
            { 0 },
        },
    },
    { 0 },
};

// --- GAP ----------------------------------------------------------------------

bool ble_advertising_enabled(void) { return s_adv_enabled; }

void ble_set_advertising_enabled(bool enabled)
{
    s_adv_enabled = enabled;
    if (!enabled) {
        ble_gap_adv_stop();
        ESP_LOGI(TAG, "BLE advertising disabled (companion)");
    } else if (s_conn == BLE_HS_CONN_HANDLE_NONE &&
               !ble_gap_adv_active()) {
        start_advertising();
    }
}

static void start_advertising(void)
{
    if (!s_adv_enabled) return;
    struct ble_gap_adv_params params = {
        .conn_mode = BLE_GAP_CONN_MODE_UND,
        .disc_mode = BLE_GAP_DISC_MODE_GEN,
    };
    struct ble_hs_adv_fields fields = { 0 };
    fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    fields.uuids16 = (ble_uuid16_t[]) { BLE_UUID16_INIT(0xFFFD) };
    fields.num_uuids16 = 1;
    fields.uuids16_is_complete = 1;
    const char *name = ble_svc_gap_device_name();
    fields.name = (uint8_t *)name;
    fields.name_len = strlen(name);
    fields.name_is_complete = 1;
    int rc = ble_gap_adv_set_fields(&fields);
    if (rc != 0) {
        ESP_LOGE(TAG, "adv set fields rc=%d", rc);
        return;
    }
    // Companion service UUID rides in the scan response; the main
    // advertisement already carries flags, name and FIDO 0xFFFD.
    struct ble_hs_adv_fields rsp = { 0 };
    rsp.uuids128 = (ble_uuid128_t[]) { UUID_COMP_SVC };
    rsp.num_uuids128 = 1;
    rsp.uuids128_is_complete = 1;
    rc = ble_gap_adv_rsp_set_fields(&rsp);
    if (rc != 0) ESP_LOGW(TAG, "adv rsp set fields rc=%d", rc);
    rc = ble_gap_adv_start(s_own_addr_type, NULL, BLE_HS_FOREVER,
                           &params, gap_event, NULL);
    if (rc != 0) ESP_LOGE(TAG, "adv start rc=%d", rc);
}

static int gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status != 0) {
            start_advertising();
            return 0;
        }
        s_conn = event->connect.conn_handle;
        led_set_ble_connected(true);
        {
            struct ble_gap_conn_desc d0;
            if (ble_gap_conn_find(s_conn, &d0) == 0) {
                companion_on_connect(s_conn, &d0.peer_id_addr);
            } else {
                companion_on_connect(s_conn, NULL);
            }
        }
        ESP_LOGI(TAG, "BLE connected handle=%d", s_conn);
        s_conn_start_us = esp_timer_get_time();
        s_conn_encrypted = false;
        s_conn_in_window = companion_pairing_active() ||
            esp_timer_get_time() - s_boot_us <= PAIRING_WINDOW_US;
        // Do not drop here based on peer_is_bonded(peer_id_addr):
        // bonded peers using a resolvable private address are not
        // identity-resolved until encryption starts, so the store
        // lookup misses and bonded reconnects outside the pairing
        // window were dropped. Enforcement moves to encryption /
        // pairing-complete / unencrypted grace timeout below.
        // Do not initiate security here: accessing the encrypted FIDO
        // characteristics triggers pairing/encryption from the client,
        // and initiating during service discovery raced BlueZ.
        return 0;
    case BLE_GAP_EVENT_DISCONNECT:
        s_conn_encrypted = false;
        ESP_LOGI(TAG, "BLE disconnected reason=%d",
                 event->disconnect.reason);
        s_conn = BLE_HS_CONN_HANDLE_NONE;
        s_rx.active = false;
        led_set_ble_connected(false);
        companion_on_disconnect();
        ctaphid_cancel(FIDO_BLE_CID);
        start_advertising();
        return 0;
    case BLE_GAP_EVENT_ENC_CHANGE:
        ESP_LOGI(TAG, "encryption change status=%d",
                 event->enc_change.status);
        if (event->enc_change.status == 0) s_conn_encrypted = true;
        return 0;
    case BLE_GAP_EVENT_PARING_COMPLETE:
        ESP_LOGI(TAG, "pairing complete status=%d",
                 event->pairing_complete.status);
        // A brand-new bond formed outside a pairing window is not
        // allowed: delete it and drop. Bonded reconnects encrypt
        // with the stored LTK and do not reach pairing-complete.
        if (event->pairing_complete.status == 0 && !s_conn_in_window &&
            !companion_pairing_active()) {
            struct ble_gap_conn_desc desc;
            if (ble_gap_conn_find(s_conn, &desc) == 0) {
                ble_store_util_delete_peer(&desc.peer_id_addr);
            }
            ESP_LOGW(TAG, "new bond outside pairing window, dropping");
            ble_gap_terminate(s_conn, BLE_ERR_REM_USER_CONN_TERM);
        }
        return 0;
    case BLE_GAP_EVENT_MTU:
        ESP_LOGI(TAG, "MTU %d", event->mtu.value);
        return 0;
    case BLE_GAP_EVENT_SUBSCRIBE:
        ESP_LOGI(TAG, "subscribe attr=%d notify=%d",
                 event->subscribe.attr_handle,
                 event->subscribe.cur_notify);
        return 0;
    case BLE_GAP_EVENT_ADV_COMPLETE:
        start_advertising();
        return 0;
    default:
        return 0;
    }
}

static void on_sync(void)
{
    int rc = ble_hs_util_ensure_addr(0);
    if (rc != 0) {
        ESP_LOGE(TAG, "ensure addr rc=%d", rc);
        return;
    }
    rc = ble_hs_id_infer_auto(0, &s_own_addr_type);
    if (rc != 0) {
        ESP_LOGE(TAG, "infer addr rc=%d", rc);
        return;
    }
    start_advertising();
    ESP_LOGI(TAG, "BLE advertising FIDO service 0xFFFD");
}

static void on_reset(int reason)
{
    ESP_LOGW(TAG, "NimBLE reset reason=%d", reason);
}

static void host_task(void *arg)
{
    (void)arg;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

void ble_store_config_init(void);

// Advertising restart watchdog: after some disconnect paths the stack
// does not resume advertising from the disconnect callback alone.
static void adv_watchdog_task(void *arg)
{
    (void)arg;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(3000));
        if (s_conn == BLE_HS_CONN_HANDLE_NONE && !ble_gap_adv_active()) {
            start_advertising();
        }
        if (s_conn != BLE_HS_CONN_HANDLE_NONE && !s_conn_encrypted &&
            !s_conn_in_window && !companion_pairing_active() &&
            esp_timer_get_time() - s_conn_start_us > 15LL * 1000000) {
            ESP_LOGW(TAG, "unencrypted peer outside pairing window, "
                          "dropping");
            ble_gap_terminate(s_conn, BLE_ERR_REM_USER_CONN_TERM);
        }
    }
}

void fido_ble_init(void)
{
    s_boot_us = esp_timer_get_time();
    // NimBLE bond store uses the default "nvs" partition; credential
    // storage uses its own "creds" partition and never inits default.
    esp_err_t nerr = nvs_flash_init();
    if (nerr == ESP_ERR_NVS_NO_FREE_PAGES ||
        nerr == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nerr = nvs_flash_init();
    }
    if (nerr != ESP_OK) {
        ESP_LOGE(TAG, "default nvs init failed: %s", esp_err_to_name(nerr));
        return;
    }
    int rc = nimble_port_init();
    if (rc != ESP_OK) {
        ESP_LOGE(TAG, "nimble_port_init rc=%d", rc);
        return;
    }
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    // LE Secure Connections, bonding, no I/O capability (Just Works).
    // The PIN + touch on the key are the user verification; BLE pairing
    // is link encryption + bonding, not identity proof by itself.
    ble_hs_cfg.sm_io_cap = BLE_SM_IO_CAP_NO_IO;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 0;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_our_key_dist |= BLE_SM_PAIR_KEY_DIST_ENC |
                                  BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist |= BLE_SM_PAIR_KEY_DIST_ENC |
                                    BLE_SM_PAIR_KEY_DIST_ID;

    ble_svc_gap_init();
    ble_svc_gatt_init();
    ble_svc_gap_device_name_set("esp32-fido-key");

    rc = ble_gatts_count_cfg(s_services);
    if (rc == 0) rc = ble_gatts_add_svcs(s_services);
    if (rc != 0) {
        ESP_LOGE(TAG, "gatts register rc=%d", rc);
        return;
    }
    ble_store_config_init();
    companion_init();
    nimble_port_freertos_init(host_task);
    xTaskCreate(adv_watchdog_task, "ble_adv_wd", 3072, NULL, 3, NULL);
}
