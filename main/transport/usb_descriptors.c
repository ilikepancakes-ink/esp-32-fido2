#include "usb_descriptors.h"

#include <string.h>

#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "tinyusb.h"
#include "class/hid/hid_device.h"
#include "soc/rtc_cntl_reg.h"
#include "soc/soc.h"

#include "ctaphid.h"

static const char *TAG = "usb";

// Dev-only VID/PID. Do not distribute firmware with these; a production
// key needs its own VID/PID allocation.
#define USB_VID 0x303a
#define USB_PID 0x4001

// FIDO HID report descriptor: usage page 0xF1D0, usage 0x01,
// 64-byte input report, 64-byte output report. No report IDs.
// NOTE for host test code: Linux hidraw strips a leading 0x00 byte
// as a report ID, so host writes must be 65 bytes (0x00 + report)
// or reports whose CID starts with 0x00 silently arrive truncated.
static const uint8_t s_hid_report_descriptor[] = {
    0x06, 0xd0, 0xf1,        // Usage Page (FIDO Alliance 0xF1D0)
    0x09, 0x01,              // Usage (CTAPHID)
    0xa1, 0x01,              // Collection (Application)
    0x09, 0x20,              //   Usage (Data In)
    0x15, 0x00,              //   Logical Minimum (0)
    0x26, 0xff, 0x00,        //   Logical Maximum (255)
    0x75, 0x08,              //   Report Size (8)
    0x95, 0x40,              //   Report Count (64)
    0x81, 0x02,              //   Input (Data, Var, Abs)
    0x09, 0x21,              //   Usage (Data Out)
    0x15, 0x00,              //   Logical Minimum (0)
    0x26, 0xff, 0x00,        //   Logical Maximum (255)
    0x75, 0x08,              //   Report Size (8)
    0x95, 0x40,              //   Report Count (64)
    0x91, 0x02,              //   Output (Data, Var, Abs)
    0xc0                     // End Collection
};

#define EPNUM_HID_IN    0x81
#define EPNUM_HID_OUT   0x01

// HID-only device. The previous CDC+HID composite (manual descriptors
// mixed with esp_tinyusb's CDC-ACM driver) wedged repeatedly: after
// some seconds/minutes endpoints stopped ACKing while enumeration
// persisted, and neither CDC nor HID recovered without a power cycle.
// HID-only is the production shape; dev reflashing uses the CTAPHID
// vendor reboot command instead of CDC.
#define FIDO_HID_DESCRIPTOR(_itfnum, _stridx, _report_len, _epin, _epout, _epsize, _epinterval) \
    9, TUSB_DESC_INTERFACE, _itfnum, 0, 2, TUSB_CLASS_HID, 0, 0, _stridx, \
    9, HID_DESC_TYPE_HID, 0x11, 0x01, 0, 1, HID_DESC_TYPE_REPORT, U16_TO_U8S_LE(_report_len), \
    7, TUSB_DESC_ENDPOINT, _epin, TUSB_XFER_INTERRUPT, U16_TO_U8S_LE(_epsize), _epinterval, \
    7, TUSB_DESC_ENDPOINT, _epout, TUSB_XFER_INTERRUPT, U16_TO_U8S_LE(_epsize), _epinterval
#define FIDO_HID_DESC_LEN 32

#define CONFIG_TOTAL_LEN (TUD_CONFIG_DESC_LEN + FIDO_HID_DESC_LEN)

static const uint8_t s_config_descriptor[] = {
    TUD_CONFIG_DESCRIPTOR(1, 1, 0, CONFIG_TOTAL_LEN, 0, 100),
    FIDO_HID_DESCRIPTOR(0, 4, sizeof(s_hid_report_descriptor),
                        EPNUM_HID_IN, EPNUM_HID_OUT, 64, 5),
};

static const tusb_desc_device_t s_device_descriptor = {
    .bLength = sizeof(s_device_descriptor),
    .bDescriptorType = TUSB_DESC_DEVICE,
    .bcdUSB = 0x0200,
    .bDeviceClass = 0x00,
    .bDeviceSubClass = 0x00,
    .bDeviceProtocol = 0x00,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE,
    .idVendor = USB_VID,
    .idProduct = USB_PID,
    .bcdDevice = 0x0100,
    .iManufacturer = 0x01,
    .iProduct = 0x02,
    .iSerialNumber = 0x03,
    .bNumConfigurations = 0x01,
};

static const char *s_string_descriptors[] = {
    (const char[]){0x09, 0x04},              // language: English (US)
    "Vel (dev)",                             // manufacturer
    "ESP32-S3 FIDO2 Key (dev)",              // product
    "0001",                                  // serial (TODO: derive from MAC)
    "FIDO2 CTAPHID",                         // HID interface
};

void usb_transport_init(void)
{
    const tinyusb_config_t cfg = {
        .device_descriptor = &s_device_descriptor,
        .string_descriptor = s_string_descriptors,
        .string_descriptor_count = sizeof(s_string_descriptors) / sizeof(s_string_descriptors[0]),
        .external_phy = false,
        .configuration_descriptor = s_config_descriptor,
    };
    ESP_ERROR_CHECK(tinyusb_driver_install(&cfg));
    ESP_LOGI(TAG, "TinyUSB HID-only device installed (FIDO CTAPHID)");
}

// --- TinyUSB callbacks: enqueue/flag only, no logging, no work ---

void tud_mount_cb(void) {}
void tud_umount_cb(void) {}

const uint8_t *tud_hid_descriptor_report_cb(uint8_t instance)
{
    (void)instance;
    return s_hid_report_descriptor;
}

uint16_t tud_hid_get_report_cb(uint8_t instance, uint8_t report_id,
                               hid_report_type_t report_type,
                               uint8_t *buffer, uint16_t reqlen)
{
    (void)instance; (void)report_id; (void)report_type;
    (void)buffer; (void)reqlen;
    return 0;  // CTAPHID never uses GET_REPORT
}

void tud_hid_report_complete_cb(uint8_t instance, const uint8_t *report,
                                uint16_t len)
{
    (void)instance; (void)report; (void)len;
    ctaphid_on_tx_complete();
}

void tud_hid_set_report_cb(uint8_t instance, uint8_t report_id,
                           hid_report_type_t report_type,
                           const uint8_t *buffer, uint16_t bufsize)
{
    (void)instance; (void)report_id; (void)report_type;
    if (bufsize == CTAPHID_REPORT_SIZE) {
        ctaphid_on_report(buffer);  // enqueue only
    }
}

// --- Dev reboot-to-download (vendor command), deferred to app loop ---

static volatile bool s_reboot_pending;

void usb_request_reboot_download(void)
{
    s_reboot_pending = true;
}

void usb_dev_poll(void)
{
    if (s_reboot_pending) {
        s_reboot_pending = false;
        ESP_LOGW(TAG, "rebooting into ROM download mode (dev)");
        vTaskDelay(pdMS_TO_TICKS(200));  // let the HID response flush
        REG_SET_BIT(RTC_CNTL_OPTION1_REG,
                    RTC_CNTL_FORCE_DOWNLOAD_BOOT);
        esp_restart();
    }
}
