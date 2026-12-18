#include "led.h"

#include "driver/rmt_encoder.h"
#include "driver/rmt_tx.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

static const char *TAG = "led";

#ifndef CONFIG_FIDO_LED_GPIO
#define CONFIG_FIDO_LED_GPIO 48
#endif

// 10% of 255.
#define DIM 26

typedef struct { uint8_t r, g, b; } rgb_t;
static const rgb_t COL_IDLE   = { DIM, DIM, DIM };  // white 10%
static const rgb_t COL_BLE    = { 0, 0, DIM };      // blue 10%
static const rgb_t COL_UP     = { 0, 0, 255 };      // blue full
static const rgb_t COL_OK     = { 0, 255, 0 };      // green
static const rgb_t COL_NEW    = { 160, 0, 255 };    // purple
static const rgb_t COL_FAIL   = { 255, 0, 0 };      // red
static const rgb_t COL_OFF    = { 0, 0, 0 };

static rmt_channel_handle_t s_chan;
static rmt_encoder_handle_t s_enc;
static volatile bool s_ble_connected;
static volatile bool s_up_wait;
static volatile bool s_companion_pairing;
// Result animation: color + start time + hold ms + fade ms.
static volatile int64_t s_anim_start_us;
static volatile int s_anim_hold_ms;
static volatile int s_anim_fade_ms;
static rgb_t s_anim_color;
static volatile bool s_anim_active;

static void led_write(rgb_t c)
{
    if (!s_chan || !s_enc) return;
    // WS2812 wire order is GRB.
    uint8_t grb[3] = { c.g, c.r, c.b };
    rmt_transmit_config_t tx = { .loop_count = 0 };
    if (rmt_transmit(s_chan, s_enc, grb, sizeof(grb), &tx) == ESP_OK) {
        rmt_tx_wait_all_done(s_chan, pdMS_TO_TICKS(100));
    }
}

static rgb_t scale(rgb_t c, int num, int den)
{
    rgb_t out = {
        (uint8_t)((c.r * num) / den),
        (uint8_t)((c.g * num) / den),
        (uint8_t)((c.b * num) / den),
    };
    return out;
}

// Blend animation color toward the underlying idle/connected color so
// fades land on the resting state instead of going dark then snapping.
static rgb_t resting_color(int64_t now_us)
{
    if (s_ble_connected) {
        // Blink: 500ms on, 500ms off at 10% blue.
        return ((now_us / 500000) % 2 == 0) ? COL_BLE : COL_OFF;
    }
    return COL_IDLE;
}

static void led_task(void *arg)
{
    (void)arg;
    rgb_t last = { 0xff, 0xff, 0xff };  // force first write
    for (;;) {
        int64_t now = esp_timer_get_time();
        rgb_t want;
        if (s_companion_pairing) {
            // Rapid blue blink: 120ms on, 120ms off, full brightness.
            want = ((now / 120000) % 2 == 0) ? COL_UP : COL_OFF;
        } else if (s_up_wait) {
            want = COL_UP;
        } else if (s_anim_active) {
            int64_t elapsed_ms = (now - s_anim_start_us) / 1000;
            if (elapsed_ms < s_anim_hold_ms) {
                want = s_anim_color;
            } else if (elapsed_ms < s_anim_hold_ms + s_anim_fade_ms) {
                int fade_elapsed = (int)(elapsed_ms - s_anim_hold_ms);
                int remain = s_anim_fade_ms - fade_elapsed;
                rgb_t rest = resting_color(now);
                rgb_t a = scale(s_anim_color, remain, s_anim_fade_ms);
                rgb_t b = scale(rest, fade_elapsed, s_anim_fade_ms);
                want = (rgb_t){ a.r + b.r, a.g + b.g, a.b + b.b };
            } else {
                s_anim_active = false;
                want = resting_color(now);
            }
        } else {
            want = resting_color(now);
        }
        if (want.r != last.r || want.g != last.g || want.b != last.b) {
            led_write(want);
            last = want;
        }
        vTaskDelay(pdMS_TO_TICKS(30));
    }
}

static void start_anim(rgb_t color, int hold_ms, int fade_ms)
{
    s_anim_color = color;
    s_anim_hold_ms = hold_ms;
    s_anim_fade_ms = fade_ms;
    s_anim_start_us = esp_timer_get_time();
    s_anim_active = true;
}

void led_set_ble_connected(bool connected) { s_ble_connected = connected; }
void led_up_wait(bool waiting) { s_up_wait = waiting; }
void led_success(void) { start_anim(COL_OK, 400, 900); }
void led_new_credential(void) { start_anim(COL_NEW, 600, 1200); }
void led_failure(void) { start_anim(COL_FAIL, 1500, 700); }
void led_wink(void) { start_anim(COL_UP, 250, 400); }
void led_companion_pairing(bool pairing) { s_companion_pairing = pairing; }

void led_init(void)
{
    rmt_tx_channel_config_t chan_cfg = {
        .gpio_num = CONFIG_FIDO_LED_GPIO,
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = 10 * 1000 * 1000,  // 0.1us ticks
        .mem_block_symbols = 64,
        .trans_queue_depth = 4,
    };
    if (rmt_new_tx_channel(&chan_cfg, &s_chan) != ESP_OK) {
        ESP_LOGW(TAG, "RMT channel failed, LED disabled");
        s_chan = NULL;
        return;
    }
    // WS2812 timing at 10MHz: T0H 0.3us T0L 0.9us, T1H 0.9us T1L 0.3us.
    rmt_bytes_encoder_config_t enc_cfg = {
        .bit0 = { .level0 = 1, .duration0 = 3, .level1 = 0, .duration1 = 9 },
        .bit1 = { .level0 = 1, .duration0 = 9, .level1 = 0, .duration1 = 3 },
        .flags = { .msb_first = 1 },
    };
    if (rmt_new_bytes_encoder(&enc_cfg, &s_enc) != ESP_OK ||
        rmt_enable(s_chan) != ESP_OK) {
        ESP_LOGW(TAG, "RMT encoder/enable failed, LED disabled");
        s_chan = NULL;
        return;
    }
    xTaskCreate(led_task, "led", 3072, NULL, 3, NULL);
    ESP_LOGI(TAG, "WS2812 LED on GPIO%d", CONFIG_FIDO_LED_GPIO);
}
