# How to set up your ESP32-S3 FIDO2 key

This guide covers the full setup: build or download the firmware, flash
the board, set a PIN, register the key with a site, and optionally use
it to unlock a LUKS2 disk. It assumes Linux. Commands use `esptool` and
`fido2-token` from libfido2.

## What you need

- An ESP32-S3 board with native USB. The reference board has 16MB flash
  and two USB-C ports. Use the native USB port. The other port is a UART
  bridge and cannot act as a security key.
- A USB cable that carries data.
- `esptool` for flashing.
- `fido2-token` for PIN setup. On Arch: `sudo pacman -S libfido2`. On
  Debian or Ubuntu: `sudo apt install libfido2-1` plus the `fido2-tools`
  package if your release splits it out.
- Optional: ESP-IDF v5.5.1 if you build from source.

## Step 1: Get the firmware

Option A: download a release. Each commit on main publishes a release
with a merged image, `esp32-fido2-merged.bin`, plus individual images
and `SHA256SUMS.txt`. Verify the download before you flash it:

```sh
sha256sum -c SHA256SUMS.txt
```

Option B: build it yourself.

```sh
. "$IDF_PATH/export.sh"
idf.py set-target esp32s3
idf.py build
```

The default config is the final config. Dev options stay off. Do not
enable `CONFIG_FIDO_DEV_AUTO_UP` or `CONFIG_FIDO_DEV_VENDOR_REBOOT` on
a key you plan to use for real accounts. Auto user presence removes the
touch requirement. Vendor reboot lets any local process reset the key
into download mode.

## Step 2: Flash the board

Put the board in download mode first:

1. Hold the BOOT button.
2. Press and release RST (or EN) while you keep holding BOOT.
3. Release BOOT after about one second.

The board enumerates as `303a:1001` (Espressif USB JTAG/serial). Check
with `lsusb | grep 303a`. It appears as `/dev/ttyACM0` on most systems.

Flash the merged release image at offset `0x0`:

```sh
esptool.py --chip esp32s3 -p /dev/ttyACM0 --after watchdog-reset \
  write_flash 0x0 esp32-fido2-merged.bin
```

If you built from source, flash from the build directory instead:

```sh
cd build
esptool.py --chip esp32s3 -p /dev/ttyACM0 --after watchdog-reset \
  write_flash @flash_args
```

Notes:

- Use `--after watchdog-reset`. A plain hard reset can drop the board
  back into download mode because GPIO0 is sampled low at boot.
- Newer standalone esptool (5.x) accepts `write-flash` and `merge-bin`.
  The esptool bundled with ESP-IDF 5.5 wants `write_flash` and
  `merge_bin`. Use the form your version accepts.
- If `/dev/ttyACM0` gives permission denied, add a udev rule instead of
  flashing as root. This rule grants the logged in user access to
  Espressif tty devices:

  ```
  # /etc/udev/rules.d/70-esp32.rules
  SUBSYSTEM=="tty", ATTRS{idVendor}=="303a", TAG+="uaccess"
  ```

  Reload rules with `sudo udevadm control --reload` and replug.

After flashing, the board reboots and enumerates as `303a:4001`, a HID
only device. No serial port appears in normal operation. That is
correct.

## Step 3: Set a PIN

Find the hidraw device. It is usually the newest `/dev/hidrawN`. Confirm
with `fido2-token -L`.

Set the PIN:

```sh
fido2-token -S /dev/hidrawN
```

Enter the PIN twice, then press BOOT once when prompted. Touch timing
matters on this key:

- Wait for the prompt. A press that starts before the prompt does not
  count. The firmware requires a fresh press edge. This stops a stuck
  or taped down button from approving requests.
- Press and release cleanly. You have 30 seconds.
- PIN checks take about 6 seconds. The key runs PBKDF2 with 60,000
  iterations at 240MHz. Do not touch BOOT during that wait. Touch after
  the PIN step finishes and the touch prompt appears.

PIN rules: minimum 4 characters by default. The minimum can only rise,
through authenticatorConfig. You get 8 attempts. Three failures in a
row lock the key until you replug it. Eight failures total brick the
PIN. Only a reset recovers it, and reset wipes all credentials.

Set the PIN before you enroll the key anywhere. In particular, set it
before LUKS enrollment. The hmac-secret output differs with and without
PIN verification, so a key enrolled without a PIN stops working for
that disk slot once you set one.

## Step 4: Register the key with a site

1. Plug the key into the native USB port.
2. Start passkey registration on the site.
3. Enter the PIN when the browser asks.
4. Press BOOT once when the browser asks for touch.

Test on https://webauthn.io first. Your key shows AAGUID
`65737033-322d-6669-646f-2d6b65790001`, which decodes to
`esp32-fido-key` plus version bytes. Transports show `["usb"]`.

If a password manager extension intercepts the prompt and offers to
save the passkey itself, turn that feature off in the extension. In
Bitwarden: Settings, then Notifications, then uncheck "Ask to save and
use passkeys". Repeat in every browser profile. The hardware key only
wins when nothing else answers the WebAuthn prompt first.

Resident credential capacity is 32. Non-resident credentials are
unlimited because the private key is derived on the fly and never
stored.

## Step 5 (optional): Unlock a LUKS2 disk with the key

Requirements: LUKS2 volume, systemd 248 or newer, libfido2 installed,
PIN already set on the key. Keep your passphrase slot. Do not wipe it.
It is your fallback if the key dies.

Enroll:

```sh
sudo systemd-cryptenroll --fido2-device=auto \
  --fido2-with-client-pin=yes --fido2-with-user-presence=yes /dev/sdXN
```

Replace `/dev/sdXN` with your LUKS partition. Sequence: disk
passphrase, then key PIN, then BOOT press after the PIN check
finishes. Success prints `New FIDO2 token enrolled as key slot N`.

List slots any time with:

```sh
sudo systemd-cryptenroll /dev/sdXN
```

To remove the token later, wipe only its slot:

```sh
sudo systemd-cryptenroll --wipe-slot=N /dev/sdXN
```

### Boot unlock on Arch with mkinitcpio

The busybox `encrypt` hook cannot talk to FIDO2 tokens. Switch the
initramfs to systemd plus `sd-encrypt`. Back up first:

```sh
sudo cp /etc/mkinitcpio.conf /etc/default/grub /root/
sudo cp /boot/initramfs-linux.img /boot/grub/grub.cfg /root/
```

Set HOOKS in `/etc/mkinitcpio.conf`. Order matters: `systemd` before
`sd-encrypt`, keyboard and console before `sd-encrypt`, `sd-encrypt`
before `lvm2` if your LVM lives inside LUKS.

```
HOOKS=(base systemd autodetect microcode modconf kms keyboard sd-vconsole block sd-encrypt lvm2 filesystems fsck)
```

Create `/etc/crypttab.initramfs` with your LUKS UUID from
`blkid /dev/sdXN`:

```
cryptlvm UUID=<your-luks-uuid> none luks,fido2-device=auto,token-timeout=30s
```

Remove `cryptdevice=...` from `GRUB_CMDLINE_LINUX_DEFAULT` in
`/etc/default/grub`. The `sd-encrypt` hook reads crypttab instead.
Keep your `root=` parameter.

Rebuild and regenerate GRUB config:

```sh
sudo mkinitcpio -P
sudo grub-mkconfig -o /boot/grub/grub.cfg
```

Verify the image contains the unlock stack before you reboot:

```sh
lsinitcpio /boot/initramfs-linux.img | grep -E "crypttab|cryptsetup|libfido2"
```

You should see `etc/crypttab`, `systemd-cryptsetup`, and
`libfido2.so`. A warning that `crypttab.initramfs` is deprecated is
harmless. It still copies into the image. You can merge it into
`/etc/crypttab` with the `x-initrd.attach` option later if you want
the warning gone.

Reboot test: plug the key in before rebooting. Expect a PIN prompt,
then a touch prompt. Press BOOT after PIN entry. If the token times
out after 30 seconds, systemd falls back to the passphrase prompt.

## Manage credentials

List resident credentials and delete ones you no longer need with any
CTAP2 credential manager, for example `fido2-token` builds with
credential management support, or the acceptance harness in
`tools/test_ctap.py` as a reference for the protocol. Deleting a
resident credential also revokes it for allowList use. The revocation
list holds 64 entries. After 64 later revocations, the oldest revoked
credential can work again through an allowList. Plan around that limit
if you revoke often.

## Reset the key

Reset wipes the PIN, all resident credentials, large blobs, and
configuration. It also rotates the device master secret, so every
credential the key ever issued stops working, including non-resident
ones and LUKS slots. Re-enroll everywhere after a reset.

Reset needs user presence within 10 seconds of plugging in, per CTAP
spec. Tools that support it, such as `fido2-token -R /dev/hidrawN`,
prompt you to replug and touch. There is no undo.

## Troubleshooting

Prompt appears, then vanishes, browser reports the request was not
allowed:
: An extension is intercepting WebAuthn, or old firmware rejected
  extensions the browser sent. Update firmware, and turn off passkey
  saving in your password manager extension as described in Step 4.

Key does not enumerate at all:
: Wrong USB port. Use the native USB port, not the UART bridge port.
  Try a direct connection without a hub. Cheap hubs drop this board.

Enumerates as `303a:1001` during normal use:
: The board is in download mode. Unplug, replug without holding BOOT.
  If it persists, reflash with `--after watchdog-reset`.

Touch never registers:
: You pressed too early or held the button from before the prompt.
  Release, wait for the prompt, press once, release. Do not hold BOOT
  through PIN entry.

`FIDO_ERR_USER_ACTION_TIMEOUT`:
: No valid touch inside the window. Retry and press after the prompt.

`FIDO_ERR_INVALID_PARAMETER` during LUKS enrollment:
: Update the firmware. Builds before 2026-12-17 zeroized the ClientPIN
  ephemeral key after one use. libfido2 reuses one key agreement for
  the PIN token and hmac-secret, so enrollment failed. Current builds
  retain the ephemeral key for 10 minutes.

PIN retries show as undefined in `fido2-token -I`:
: Same era firmware. libfido2 asks for retries with PIN protocol 1.
  Current builds answer that one query. Everything else stays
  protocol 2 only.

## Security limits you should know

- No eFuses are burned by default. Secure Boot and flash encryption
  stay off until you run a lockdown ceremony on purpose. Until then,
  the master secret and PIN verifier sit in plaintext NVS. Anyone with
  the board and a flash dump can extract them. Treat the key as a
  strong possession factor, not a tamper proof vault, until lockdown.
- Packed self-attestation only. No FIDO certification, no MDS entry.
  Some enterprise services reject unknown AAGUIDs.
- USB and BLE. No NFC, no CTAP1/U2F.
- Wi-Fi code is compiled out of the firmware. Bluetooth is NimBLE
  peripheral only. The Wi-Fi radio exists in silicon but no Wi-Fi
  driver code ships in the image.
- PIN is the main defense against a stolen key. Use a PIN longer than
  the 4 character minimum if the key protects anything serious.

## Bluetooth use

The key advertises as `esp32-fido-key` with the FIDO service. Pairing
a new device only works in the first 5 minutes after you plug the key
in. After that, only devices that already bonded can connect. Replug
the key to pair something new.

1. Plug the key in.
2. On the phone or computer, start the passkey flow and pick the
   Bluetooth security key option, or pair `esp32-fido-key` in system
   Bluetooth settings first.
3. Enter the PIN when asked, then press BOOT when the LED turns solid
   blue.

## LED states

- Idle: white at 10% brightness.
- Connected over Bluetooth: blinking blue at 10% brightness.
- Ready for touch: solid blue. Press BOOT.
- Success: green, then fades back to idle.
- New credential created: purple, then fades back to idle.
- Failure: red for about 1.5 seconds, then fades back.

The LED is a WS2812 on GPIO48 by default. Change `FIDO_LED_GPIO` in
menuconfig if your board wires it elsewhere.

## Companion app (Android)

The companion app manages the key over a separate Bluetooth channel.
It is not a passkey and pairing it creates no credential on the key.

Pairing, in order:

1. Hold BOOT for 3 seconds until the LED rapidly blinks blue. You
   have 120 seconds. If an app is already paired, holding BOOT does
   nothing. Unpair from the old app first, or reset the key.
2. Open the app, pass the biometric or device password check, and
   connect over Bluetooth. The app and key exchange keys and the key
   issues a session id.
3. If the key has a PIN, the app asks for it.
4. Plug the key into the phone with USB OTG when the app asks. This
   proves physical ownership and approves that exact Bluetooth
   session. Touch BOOT once when the LED turns solid blue.

After pairing, the app shows key status, can start or stop Bluetooth
advertising for passkey use, can list and delete resident passkeys
(key PIN plus touch required), and can set a PIN only if the key has
no PIN yet. It cannot change or override an existing PIN. Settings
includes unpair, which needs the key PIN and a touch.


Power note: the key has no battery. Bluetooth, companion and FIDO
alike, only works while the key is plugged into USB power: phone
OTG, computer, or power bank. The pairing plug-in can be that same
connection. If the app cannot find the key over Bluetooth, plug it
into power first.
