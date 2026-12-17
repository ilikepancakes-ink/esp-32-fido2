#pragma once

// Install the TinyUSB device: FIDO HID only (usage page 0xF1D0).
// No CDC interface: the CDC+HID composite wedged the TinyUSB stack
// repeatedly in dev (enumeration persisted, endpoints stopped ACKing),
// and HID-only is the production shape anyway. Dev reflashing uses a
// CTAPHID vendor command (CONFIG_FIDO_DEV_VENDOR_REBOOT) instead.
void usb_transport_init(void);

// Request reboot into ROM download mode (dev vendor command path).
// Deferred: performed by usb_dev_poll() in the app loop, never from
// a TinyUSB callback.
void usb_request_reboot_download(void);
void usb_dev_poll(void);
