#pragma once
// Status LED state machine (single WS2812 RGB LED, RMT driven).
//
// States, highest priority first:
//   UP wait        solid blue, full brightness (ready for touch)
//   result anim    green fade (success), purple fade (new credential),
//                  red hold+fade (failure)
//   BLE connected  blinking blue, 10% brightness
//   idle           solid white, 10% brightness
#include <stdbool.h>

void led_init(void);
void led_set_ble_connected(bool connected);
void led_up_wait(bool waiting);
void led_success(void);         // green, fade away
void led_new_credential(void);  // purple, fade away
void led_failure(void);         // red, hold, fade away
void led_wink(void);            // brief blue flash (CTAPHID WINK)
void led_companion_pairing(bool pairing);  // rapid blue blink, top priority
