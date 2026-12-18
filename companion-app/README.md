# ESP32 FIDO Key Companion

Android companion app for the ESP32-S3 FIDO2 key. It pairs a phone with
the key, starts and stops Bluetooth advertising on the key, sets the
PIN when none is set, lists and deletes resident passkeys, and unpairs.

Kotlin, Jetpack Compose, Material 3 with Material You dynamic color.
minSdk 31, target and compile SDK 35. No Google services, no accounts,
no network access.

## Pairing is not passkey enrollment

Pairing only links this app to the key so the app can manage it later.
It is not WebAuthn, it is not FIDO authentication, and it creates no
passkey and no resident credential. Passkeys are still created in a
browser or OS with touch and PIN as usual.

Pairing order:

1. Hold BOOT on the key until the blue LED blinks rapidly. That opens
   the pairing window.
2. In the app, tap Connect Bluetooth and pair. The app connects over
   the BLE companion channel on an encrypted bonded link and sends
   PAIR_BEGIN with its P-256 public key and a nonce. The key replies
   with its public key and a session ID. Both sides derive a tentative
   auth key. Nothing is stored yet.
3. If a PIN is set on the key, enter it in the app. The app learns
   whether a PIN is set from the status characteristic flags.
4. Plug the key into the phone over USB OTG and tap Approve over USB.
   The app sends the session ID, a proof over the tentative auth key,
   and the PIN over a CTAPHID vendor command. The device checks the
   session, the proof, the PIN verifier, and touch, and only then
   stores the pairing. The app stores the auth key at the same point
   and proves the flow with a BLE HELLO and AUTH session.

Physical USB possession is what approves the Bluetooth session. A
nearby Bluetooth attacker cannot finish pairing without plugging the
key into their own phone and knowing the PIN.

## Build

You need JDK 17 and the Android SDK with platform 35. Gradle 8.9 is
pinned in `gradle/wrapper/gradle-wrapper.properties`. The wrapper jar
and scripts are not checked in, so either generate them once:

```sh
gradle wrapper --gradle-version 8.9
./gradlew assembleDebug
```

or let CI provide Gradle 8.9 (for example the setup-gradle action) and
run:

```sh
gradle assembleDebug
```

The debug APK lands in `app/build/outputs/apk/debug/`. Install with
`adb install -r app/build/outputs/apk/debug/app-debug.apk`.

Versions: Android Gradle Plugin 8.7.3, Kotlin 2.0.21, Compose BOM
2024.12.01. See `gradle/libs.versions.toml`.

This source was written on a machine with no JDK or Android SDK, so it
has not been compile checked yet. First CI build may surface small
errors; the protocol code is the part to review closely against the
firmware.

## Use

First launch asks for fingerprint, face, or device lock. The same
check runs before setting a PIN, deleting a passkey, and unpairing.
If the phone has no lock set up, the app says so and lets you continue
without one; set a screen lock if you want the gate.

After pairing, the Key tab connects over Bluetooth and authenticates
automatically. Start Bluetooth tells the key to advertise for passkey
use. Stop Bluetooth turns that off. The Passkeys tab needs the key PIN
to list resident credentials, and each delete needs the phone unlock
check plus a confirmation. Settings shows PIN status and holds unpair.

Bluetooth permissions are requested at runtime when first needed. The
scan permission uses the neverForLocation flag, so no location
permission is needed. USB permission is requested through the standard
UsbManager prompt during pairing approval. Plugging the key in can
also launch the app, through the USB device attached intent filter for
VID 0x303A and PID 0x4001.

## Protocol summary

BLE service `8f2e0001-5c3a-4d1e-9a77-2b6f0c1d4e50`, command
characteristic `8f2e0002-...`, response notify `8f2e0003-...`, status
read and notify `8f2e0004-...`, same suffix. Device name
`esp32-fido-key`. Encrypted bonded link required; the app calls
createBond when the key is not bonded yet.

Request frame: `[ver=1][cmd][seq u16 LE][payload][tag16]`. The tag is
present on authenticated commands only. Response frame:
`[ver=1][cmd|0x80][seq u16 LE][frag_idx][frag_count][chunk][tag16]`.
Chunks concatenate in fragment order; the first payload byte is a
status code. Tags are the first 16 bytes of
HMAC-SHA256(sessionKey, header || payload), with the 4 byte request
header or the 6 byte response header. Authenticated sequence numbers
start at 1 and increase. PAIR_BEGIN, HELLO, and AUTH use sequence 0
and carry no tag; the parser also tolerates a trailing 16 byte tag on
those responses, and verifies it on the AUTH response when present.

Commands:

| Cmd | Name | Payload | Response payload |
| --- | --- | --- | --- |
| 0x01 | PAIR_BEGIN | appPub64, appNonce16 | status, devicePub64, sessionId16 |
| 0x02 | HELLO | appNonce16 | status, deviceNonce16 |
| 0x03 | AUTH | HMAC proof, 32 bytes | status |
| 0x10 | STATUS | empty | status, pin_set, cred_count, ble_adv, paired, fw u32 LE |
| 0x11 | START_BLE | empty | status |
| 0x12 | STOP_BLE | empty | status |
| 0x13 | SET_PIN | PIN UTF-8 | status |
| 0x14 | LIST_CREDS | PIN UTF-8 | status, count, entries |
| 0x15 | DELETE_CRED | PIN UTF-8, 0x00, cred_id32 | status |
| 0x16 | UNPAIR | PIN UTF-8 or empty | status |

LIST_CREDS entries: slot u8, cred_id 32 bytes, rp_len u8 plus RP id,
name_len u8 plus user name, display_len u8 plus display name,
cred_protect u8. Long lists arrive as multiple response fragments.

Crypto:

- authKey = HKDF-SHA256(ECDH shared X, salt `esp32-fido-companion-v1`,
  info `auth-key`, 32 bytes). Derived at PAIR_BEGIN, tentative until
  USB approval succeeds.
- USB proof = HMAC-SHA256(authKey, `companion-usb-approve-v1` ||
  sessionId).
- AUTH proof = HMAC-SHA256(authKey, `companion-auth-v1` ||
  deviceNonce || appNonce).
- sessionKey = HKDF-SHA256(authKey, salt deviceNonce || appNonce,
  info `session`, 32 bytes).

USB approval uses CTAPHID on the HID interface, VID 0x303A, PID
0x4001, usage page 0xF1D0, 64 byte reports with no report ID. The app
sends CTAPHID INIT on the broadcast channel to get a channel ID, then
vendor command 0x41 with payload sessionId16, proof32, pinLen u8, PIN
UTF-8. The response payload is one status byte. The PIN check reuses
ClientPIN style components inside this custom protocol; it is not
FIDO authentication. Interrupt or bulk endpoints both work; if there
is no OUT endpoint the app falls back to a HID SET_REPORT control
transfer.

Status codes: 0 ok, 1 not_paired, 2 already_paired,
3 not_pairing_mode, 4 auth_required, 5 auth_failed,
6 pin_already_set, 7 pin_invalid, 8 pin_not_set, 9 up_timeout,
10 invalid, 11 not_found, 12 busy.

## Storage and security notes

The auth key is wrapped with an AES-256-GCM key in the Android
Keystore; only IV and ciphertext sit in SharedPreferences. Backups are
disabled for the app. The tentative pairing key and the key PIN live
in memory only; the PIN is kept while the passkey list is unlocked so
delete does not prompt twice, and is cleared on lock or disconnect.

Assumptions the firmware should match:

- The status characteristic value is the STATUS fields without the
  leading status byte (8 bytes), or with it (9 bytes). The app reads
  pin_set from it before PAIR_BEGIN and otherwise treats the STATUS
  command as authoritative.
- The key accepts a large BLE MTU (the app requests 517; anything
  above about 100 works). Frames are written in one
  writeCharacteristic call, so Android long writes cover frames bigger
  than the MTU. The protocol has no length field, so the firmware
  should not expect manual chunking of request frames.
- SET_PIN, UNPAIR, and the USB approval wait for touch; the app allows
  60 seconds for those.

## Layout

- `ble/Protocol.kt` UUIDs, commands, payload parsing.
- `ble/BleManager.kt` scan, bond, connect, MTU, notifications, writes.
- `ble/CompanionClient.kt` framing, fragments, tags, commands.
- `usb/UsbPairing.kt` UsbManager permission, CTAPHID INIT, vendor
  command 0x41 approval.
- `crypto/Crypto.kt` P-256 ECDH, HKDF, HMAC proofs and tags.
- `data/SecureStore.kt` Keystore wrapped auth key storage.
- `CompanionViewModel.kt` pairing state machine and all actions.
- `ui/` Compose screens, theme, biometric gate.


Power note: the key has no battery. Bluetooth, companion and FIDO
alike, only works while the key is plugged into USB power: phone
OTG, computer, or power bank. The pairing plug-in can be that same
connection. If the app cannot find the key over Bluetooth, plug it
into power first.
