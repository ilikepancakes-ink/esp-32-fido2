#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "ble.h"
#include "ctaphid.h"
#include "led.h"
#include "esp_system.h"
#include "esp_task_wdt.h"
#include "storage.h"
#include "usb_descriptors.h"

static const char *TAG = "fido-key";

void app_main(void)
{
    ESP_LOGI(TAG, "esp32-fido-key booting (milestone 2: CTAP2 core)");
    ESP_LOGI(TAG, "Wi-Fi/PSRAM compiled out, BLE (NimBLE) on");
    if (!storage_init()) {
        // Fail closed: without credential storage the key must not
        // pretend to work. Reboot loop is preferable to a half-key.
        ESP_LOGE(TAG, "storage init failed, rebooting");
        vTaskDelay(pdMS_TO_TICKS(1000));
        esp_restart();
    }
    led_init();
    ctaphid_init();
    fido_ble_init();
    usb_transport_init();
    esp_task_wdt_add(NULL);
    while (true) {
        esp_task_wdt_reset();
        ctaphid_task();
        usb_dev_poll();
        vTaskDelay(pdMS_TO_TICKS(10));
    }
}
