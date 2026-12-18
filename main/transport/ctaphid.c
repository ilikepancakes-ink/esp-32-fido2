#include "ctaphid.h"

#include <string.h>

#include "ble.h"
#include "companion.h"
#include "ctap.h"
#include "led.h"
#include "sdkconfig.h"
#include "usb_descriptors.h"
#include "esp_log.h"
#include "esp_task_wdt.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "class/hid/hid_device.h"

static const char *TAG = "ctaphid";

#define CMD_PING       0x01
#define CMD_MSG        0x03
#define CMD_LOCK       0x04
#define CMD_INIT       0x06
#define CMD_WINK       0x08
#define CMD_CBOR       0x10
#define CMD_CANCEL     0x11
#define CMD_KEEPALIVE  0x3b
#define CMD_ERROR      0x3f
#define CMD_VENDOR_REBOOT 0x40  // dev only, see Kconfig
#define CMD_VENDOR_COMPANION_PAIR 0x41  // companion USB pairing, gated

#define CID_BROADCAST  0xffffffffu
#define ERR_INVALID_CMD    0x01
#define ERR_INVALID_PAR    0x02
#define ERR_INVALID_LEN    0x03
#define ERR_INVALID_SEQ    0x04
#define ERR_CHANNEL_BUSY   0x06
#define ERR_INVALID_CHANNEL 0x0b

#define INIT_DATA_SIZE (CTAPHID_REPORT_SIZE - 7)
#define CONT_DATA_SIZE (CTAPHID_REPORT_SIZE - 5)

// --- TX queue ---------------------------------------------------------------
// Dedicated TX task is the ONLY caller of tud_hid_report. Producers
// (RX task, CTAP task) enqueue whole reports on a FreeRTOS queue; the
// report-complete callback only gives a semaphore. Previous designs
// pumped from the app loop / callback / producer contexts behind a
// spinlock + in-flight flag and wedged after exactly one response
// (enumeration persisted, endpoints stopped ACKing, CDC died too).
// A completion timeout makes a missed callback self-healing instead
// of permanently stalling the queue.
#define TX_QUEUE_DEPTH 32
#define RX_QUEUE_DEPTH 16
static QueueHandle_t s_tx_queue;
static SemaphoreHandle_t s_tx_done;

static void tx_task(void *arg)
{
    (void)arg;
    static uint8_t report[CTAPHID_REPORT_SIZE];
    esp_task_wdt_add(NULL);
    for (;;) {
        esp_task_wdt_reset();
        if (xQueueReceive(s_tx_queue, report, pdMS_TO_TICKS(1000)) != pdTRUE) {
            continue;
        }
        // Drain any stale completion from a previous timed-out report.
        xSemaphoreTake(s_tx_done, 0);
        bool sent = false;
        for (int attempt = 0; attempt < 500 && !sent; attempt++) {
            if (tud_hid_ready() &&
                tud_hid_report(0, report, CTAPHID_REPORT_SIZE)) {
                sent = true;
            } else {
                vTaskDelay(pdMS_TO_TICKS(2));
            }
        }
        if (!sent) {
            ESP_LOGW(TAG, "TX report dropped: endpoint never ready");
            continue;
        }
        if (xSemaphoreTake(s_tx_done, pdMS_TO_TICKS(1000)) != pdTRUE) {
            ESP_LOGW(TAG, "TX completion timeout (self-healing)");
        }
    }
}

void ctaphid_on_tx_complete(void)
{
    // TinyUSB task context: semaphore give only, nothing else.
    if (s_tx_done) xSemaphoreGive(s_tx_done);
}

void ctaphid_task(void)
{
    // TX/RX run in their own tasks now; kept for app-loop compatibility.
}

static bool tx_enqueue(const uint8_t report[CTAPHID_REPORT_SIZE])
{
    if (xQueueSend(s_tx_queue, report, 0) != pdTRUE) {
        ESP_LOGW(TAG, "TX queue full, dropping report");
        return false;
    }
    return true;
}

// CID is big-endian on the wire.
static void put_cid(uint8_t *dst, uint32_t cid)
{
    dst[0] = (uint8_t)(cid >> 24);
    dst[1] = (uint8_t)(cid >> 16);
    dst[2] = (uint8_t)(cid >> 8);
    dst[3] = (uint8_t)cid;
}

static uint32_t get_cid(const uint8_t *src)
{
    return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8) | (uint32_t)src[3];
}

static void send_message(uint32_t cid, uint8_t cmd, const uint8_t *data,
                         uint16_t len)
{
    uint8_t report[CTAPHID_REPORT_SIZE];
    uint16_t sent = 0;
    uint8_t seq = 0;

    memset(report, 0, sizeof(report));
    put_cid(report, cid);
    report[4] = cmd | 0x80;
    report[5] = (uint8_t)(len >> 8);
    report[6] = (uint8_t)(len & 0xff);
    uint16_t chunk = len < INIT_DATA_SIZE ? len : INIT_DATA_SIZE;
    if (chunk > 0) memcpy(report + 7, data, chunk);
    if (!tx_enqueue(report)) return;
    sent = chunk;

    while (sent < len) {
        memset(report, 0, sizeof(report));
        put_cid(report, cid);
        report[4] = seq++;
        uint16_t remaining = len - sent;
        chunk = remaining < CONT_DATA_SIZE ? remaining : CONT_DATA_SIZE;
        memcpy(report + 5, data + sent, chunk);
        if (!tx_enqueue(report)) return;
        sent += chunk;
    }
}

static void send_error(uint32_t cid, uint8_t code)
{
    send_message(cid, CMD_ERROR, &code, 1);
}

// --- CTAP dispatch ------------------------------------------------------------

typedef struct {
    uint32_t cid;
    uint16_t len;
    uint8_t data[CTAPHID_MAX_MESSAGE_SIZE];
} cbor_msg_t;

static QueueHandle_t s_cbor_queue;
static QueueHandle_t s_rx_queue;
static void rx_task(void *arg);

static volatile uint32_t s_busy_cid;  // 0 = idle
static volatile bool s_cancel;

static void keepalive_cb(uint32_t cid, uint8_t status)
{
    if (cid == 0) {
        return;  // companion channel: LED only, no transport keepalive
    } else if (cid == FIDO_BLE_CID) {
        ble_send_keepalive(status);
    } else {
        send_message(cid, CMD_KEEPALIVE, &status, 1);
    }
}

bool ctaphid_submit_cbor(uint32_t cid, const uint8_t *data, uint16_t len)
{
    if (s_busy_cid != 0 || len > CTAPHID_MAX_MESSAGE_SIZE) return false;
    static cbor_msg_t msg;
    msg.cid = cid;
    msg.len = len;
    memcpy(msg.data, data, len);
    s_busy_cid = cid;
    if (xQueueSend(s_cbor_queue, &msg, 0) != pdTRUE) {
        s_busy_cid = 0;
        return false;
    }
    return true;
}

void ctaphid_cancel(uint32_t cid)
{
    if (s_busy_cid == cid) s_cancel = true;
}

void ctaphid_clear_cancel(void) { s_cancel = false; }

static bool cancelled_cb(void)
{
    return s_cancel;
}

static void ctap_task(void *arg)
{
    (void)arg;
    static cbor_msg_t msg;
    static uint8_t resp[2048];
    esp_task_wdt_add(NULL);
    for (;;) {
        esp_task_wdt_reset();
        if (xQueueReceive(s_cbor_queue, &msg, pdMS_TO_TICKS(1000)) != pdTRUE) {
            continue;
        }
        s_cancel = false;
        size_t resp_len = 0;
        ctap_handle_cbor(msg.cid, msg.data, msg.len,
                         resp, sizeof(resp), &resp_len);
        if (resp_len > 0) {
            if (msg.cid == FIDO_BLE_CID) {
                ble_send_response(resp, resp_len);
            } else {
                send_message(msg.cid, CMD_CBOR, resp, (uint16_t)resp_len);
            }
        }
        s_busy_cid = 0;
    }
}

// --- RX reassembly -------------------------------------------------------------

static struct {
    bool active;
    uint32_t cid;
    uint8_t cmd;
    uint16_t expected_len;
    uint16_t received_len;
    uint8_t next_seq;
    uint8_t buffer[CTAPHID_MAX_MESSAGE_SIZE];
} s_rx;

static uint32_t s_next_cid = 1;

static void handle_init(uint32_t cid, const uint8_t *data, uint16_t len)
{
    if (len != 8) {
        send_error(cid, ERR_INVALID_LEN);
        return;
    }
    uint32_t new_cid = s_next_cid++;
    if (new_cid == 0 || new_cid == CID_BROADCAST) new_cid = s_next_cid++;
    uint8_t resp[17];
    memcpy(resp, data, 8);          // nonce echo
    put_cid(resp + 8, new_cid);     // assigned CID, big-endian
    resp[12] = 2;                   // CTAPHID protocol version
    resp[13] = 0;                   // device major
    resp[14] = 2;                   // device minor (milestone 2)
    resp[15] = 0;                   // device build
    resp[16] = 0x01 | 0x04;         // capabilities: WINK | CBOR
    ESP_LOGI(TAG, "INIT -> assigned CID 0x%08lx", (unsigned long)new_cid);
    send_message(cid, CMD_INIT, resp, sizeof(resp));
}

static void handle_message(uint32_t cid, uint8_t cmd, const uint8_t *data,
                           uint16_t len)
{
    switch (cmd) {
    case CMD_INIT:
        handle_init(cid, data, len);
        break;
    case CMD_PING:
        send_message(cid, CMD_PING, data, len);
        break;
    case CMD_WINK:
        ESP_LOGI(TAG, "WINK cid=0x%08lx", (unsigned long)cid);
        led_wink();
        send_message(cid, CMD_WINK, NULL, 0);
        break;
    case CMD_CANCEL:
        if (s_busy_cid == cid) {
            s_cancel = true;
        }
        break;
    case CMD_VENDOR_COMPANION_PAIR: {
        // Companion pairing approval over USB. Not CTAP, not passkey
        // enrollment: payload is session_id||proof||pin_len||pin
        // binding approval to the BLE pairing session. Response is
        // one status byte. Hostile lengths rejected here and inside.
        if (len < 49 || len > 49 + 63) {
            uint8_t st = 10;  // ST_INVALID
            send_message(cid, CMD_VENDOR_COMPANION_PAIR, &st, 1);
            break;
        }
        uint8_t st = companion_pair_over_usb(cid, data, len);
        send_message(cid, CMD_VENDOR_COMPANION_PAIR, &st, 1);
        break;
    }
    case CMD_CBOR:
        if (!ctaphid_submit_cbor(cid, data, len)) {
            send_error(cid, ERR_CHANNEL_BUSY);
        }
        break;
#ifdef CONFIG_FIDO_DEV_VENDOR_REBOOT
    case CMD_VENDOR_REBOOT:
        send_message(cid, CMD_VENDOR_REBOOT, NULL, 0);
        usb_request_reboot_download();
        break;
#endif
    case CMD_MSG:
    case CMD_LOCK:
    default:
        // No CTAP1/U2F, no channel lock: fail honestly.
        send_error(cid, ERR_INVALID_CMD);
        break;
    }
}

void ctaphid_init(void)
{
    memset(&s_rx, 0, sizeof(s_rx));
    s_tx_queue = xQueueCreate(TX_QUEUE_DEPTH, CTAPHID_REPORT_SIZE);
    s_tx_done = xSemaphoreCreateBinary();
    s_rx_queue = xQueueCreate(RX_QUEUE_DEPTH, CTAPHID_REPORT_SIZE);
    xTaskCreate(tx_task, "ctaphid_tx", 6144, NULL, 6, NULL);
    xTaskCreate(rx_task, "ctaphid_rx", 8192, NULL, 6, NULL);
    s_cbor_queue = xQueueCreate(1, sizeof(cbor_msg_t));
    ctap_transport_cb_t cb = {
        .keepalive = keepalive_cb,
        .cancelled = cancelled_cb,
    };
    ctap_init(&cb);
    xTaskCreate(ctap_task, "ctap", 16384, NULL, 5, NULL);
}

static void process_report(const uint8_t report[CTAPHID_REPORT_SIZE])
{
    uint32_t cid = get_cid(report);
    uint8_t byte4 = report[4];

    if (byte4 & 0x80) {
        uint8_t cmd = byte4 & 0x7f;
        uint16_t len = ((uint16_t)report[5] << 8) | report[6];
        if (cid == 0) {
            send_error(cid, ERR_INVALID_CHANNEL);
            return;
        }
        // While a CBOR operation runs, other channels are busy.
        // INIT on broadcast is still answered so hosts can recover.
        if (s_busy_cid != 0 && cid != s_busy_cid &&
            !(cmd == CMD_INIT && cid == CID_BROADCAST)) {
            send_error(cid, ERR_CHANNEL_BUSY);
            return;
        }
        if (len > CTAPHID_MAX_MESSAGE_SIZE) {
            send_error(cid, ERR_INVALID_LEN);
            return;
        }
        s_rx.active = true;
        s_rx.cid = cid;
        s_rx.cmd = cmd;
        s_rx.expected_len = len;
        s_rx.next_seq = 0;
        uint16_t chunk = len < INIT_DATA_SIZE ? len : INIT_DATA_SIZE;
        memcpy(s_rx.buffer, report + 7, chunk);
        s_rx.received_len = chunk;
        if (s_rx.received_len >= s_rx.expected_len) {
            s_rx.active = false;
            handle_message(cid, cmd, s_rx.buffer, len);
        }
    } else {
        if (!s_rx.active) return;
        if (cid != s_rx.cid) {
            send_error(cid, ERR_CHANNEL_BUSY);
            return;
        }
        if (byte4 != s_rx.next_seq) {
            s_rx.active = false;
            send_error(cid, ERR_INVALID_SEQ);
            return;
        }
        s_rx.next_seq++;
        uint16_t remaining = s_rx.expected_len - s_rx.received_len;
        uint16_t chunk = remaining < CONT_DATA_SIZE ? remaining
                                                    : CONT_DATA_SIZE;
        memcpy(s_rx.buffer + s_rx.received_len, report + 5, chunk);
        s_rx.received_len += chunk;
        if (s_rx.received_len >= s_rx.expected_len) {
            s_rx.active = false;
            handle_message(s_rx.cid, s_rx.cmd, s_rx.buffer,
                           s_rx.expected_len);
        }
    }
}

// --- RX queue ---------------------------------------------------------------
// TinyUSB set-report callback only enqueues; all parsing/logging/crypto
// dispatch happens in this task, never in TinyUSB task context.

static void rx_task(void *arg)
{
    (void)arg;
    static uint8_t report[CTAPHID_REPORT_SIZE];
    esp_task_wdt_add(NULL);
    for (;;) {
        esp_task_wdt_reset();
        if (xQueueReceive(s_rx_queue, report, pdMS_TO_TICKS(1000)) == pdTRUE) {
            process_report(report);
        }
    }
}

void ctaphid_on_report(const uint8_t report[CTAPHID_REPORT_SIZE])
{
    if (s_rx_queue) {
        (void)xQueueSend(s_rx_queue, report, 0);
    }
}
