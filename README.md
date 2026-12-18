# esp32-fido-key

A FIDO2/CTAP2 security key on an ESP32-S3 (16MB flash, 8MB PSRAM),
built hardening-first: roughly 10% authenticator, 90% attack-surface
removal and key protection. Anything the key does not need is compiled
out, not merely unused.

**Status: working CTAP 2.1 authenticator** (USB HID + BLE transports).
MakeCredential/GetAssertion (resident + non-resident), ClientPIN
protocol 2, credProtect, hmac-secret(+mc), credMgmt, largeBlobs,
authenticatorConfig/minPinLength/alwaysUv. Acceptance suite in
`tools/test_ctap.py` passes in full, including hostile-input and
libfido2/systemd key-agreement-reuse regressions. Verified in Firefox
(webauthn.io) and enrolled as a LUKS2 FIDO2 unlock token
(systemd-cryptenroll, PIN + touch). No FIDO certification claim;
packed self-attestation, dev AAGUID/VID/PID. BLE transport (NimBLE,
FIDO GATT service 0xFFFD, pairing only in the first 5 minutes after
plug-in, bonded peers after that) and the LED status states landed
2026-12-18. The eFuse lockdown ceremony (Secure Boot V2, flash/NVS
encryption) is a future milestone — master secret and PIN verifier are still
plaintext in NVS until then, so treat physical possession accordingly.

## Hardware

- ESP32-S3 QFN56 rev v0.2, 16MB quad flash, 8MB embedded PSRAM
  (PSRAM deliberately never enabled)
- Native USB (OTG) for CTAPHID; BLE (NimBLE) secondary transport
- WS2812 status LED on GPIO48 (Kconfig `FIDO_LED_GPIO`): idle white
  10%, BLE connected blinking blue 10%, waiting for touch solid blue,
  success green fade, new credential purple fade, failure red
- eFuses virgin as of 2026-12-16; full flash backup taken before dev work

## Architecture

```
main/
  app_main.c            boot + main loop
  transport/
    usb_descriptors.*   TinyUSB composite: FIDO HID (0xF1D0/0x01,
                        64B in/out) + dev-only CDC
    ctaphid.*           CTAPHID framing, reassembly, TX queue
  ctap/                 CTAP2 core            (milestone 2)
  crypto/               P-256/HKDF/AES-GCM    (milestone 2)
  storage/              resident credentials  (milestone 2/3)
  ble/                  CTAP over BLE GATT (NimBLE, 0xFFFD)
  led/                  WS2812 status LED state machine
```

Transports are dumb pipes; all authenticator logic will live behind the
ctap/ boundary so USB and BLE share one audited core.

### Dev-only CDC interface

The composite device includes a CDC serial interface for boot logs and
1200-baud-touch reflashing. **It must be removed in the production
build** — a security key must not expose a serial console. It accepts
no commands (only `?` reprints the banner); there is no shell even in dev.

## Threat model

In scope:
- Stolen/lost key: PIN verification with retry counter + lockout that
  survives power cycling; resident keys encrypted at rest.
- Malicious host: strict CTAPHID/CBOR parsing, hard size caps, no
  command surface beyond CTAP; user-presence button for assertions.
- Flash readout: flash encryption + NVS encryption at lockdown.
- Firmware substitution: Secure Boot V2 (RSA) at lockdown; no OTA ever,
  updates are physical-access only.
- Radio attack surface: Wi-Fi/802.15.4/BT-Classic compiled out forever;
  BLE is NimBLE peripheral only, new bonding only in the first
  5 minutes after plug-in, encrypted characteristics, bonded peers
  only after the window.

Out of scope / accepted limits:
- Lab-grade physical attacks (fault injection, decapping, side channels
  beyond the chip's built-in countermeasures). This is an ESP32-S3, not
  a certified secure element, and it will never be FIDO-certified.
- A compromised host can still ask the key to sign while it is plugged
  in and unlocked; user presence + PIN mitigate, not eliminate.

## Hardening posture (from the first commit)

- Wi-Fi and PSRAM: excluded from the build entirely via
  `set(COMPONENTS main bt)` (top-level `CMakeLists.txt`). The bt
  component drags in coexistence/PHY tables, but the final ELF has
  zero lwIP symbols and no Wi-Fi stack. `CONFIG_ESP_WIFI_ENABLED` is
  promptless in IDF 5.5, so component exclusion is the real switch.
- Heap poisoning is LIGHT, not comprehensive: comprehensive poisoning
  broke NimBLE connection handling (disconnect during GATT discovery,
  found 2026-12-18).
- Single factory app partition, no OTA slots (`partitions.csv`)
- Memory protection (PMS), strong stack canaries, heap poisoning (dev),
  brownout detector at highest threshold, panic = reboot
- No console shell, no network stack, no debug command surface
- Production lockdown (Secure Boot V2, flash/NVS encryption, JTAG and
  download-mode eFuse disables) is a separate, irreversible ceremony
  performed last, on frozen+tested firmware. See `docs/HARDENING.md`.

## Phase plan

1. **Skeleton (done):** ESP-IDF, CTAPHID INIT/PING/WINK over
   USB HID, hardening defaults, partition layout.
2. **CTAP core (done, see below):** CBOR, MakeCredential/GetAssertion/GetInfo/ClientPIN/
   Reset/Selection, ES256, PIN + user presence, python-fido2 harness,
   webauthn.io test.
3. **Storage:** resident credentials in encrypted-ready NVS, retry
   counters, credential management if needed.
4. **BLE transport (done 2026-12-18):** NimBLE, CTAP GATT service
   0xFFFD, 5-minute pairing window, LED status states.
5. **Hardening pass:** fuzz CTAPHID/CBOR, audit, remove CDC, prod config.
6. **Lockdown ceremony:** eFuses, per `docs/HARDENING.md`. Irreversible;
   rehearse on a sacrificial board (the C6) first.

## Build / flash (dev)

```sh
. ~/esp/esp-idf/export.sh
idf.py set-target esp32s3   # first time only
idf.py build
idf.py -p /dev/ttyACM0 flash monitor
```

Dev builds (CONFIG_FIDO_DEV_VENDOR_REBOOT=y) reflash hands-free via
CTAPHID vendor command 0x40; `tools/build-flash.sh` does the whole
cycle. The final/prod build has that and CONFIG_FIDO_DEV_AUTO_UP off,
so reflashing it requires ROM download mode: hold BOOT, tap RST,
release BOOT (native USB port), then flash with
`esptool --after watchdog-reset` (plain hard-reset re-enters download
on this board — GPIO0 samples low).

## Milestone 2 status (2026-12-17)

CTAP2 core implemented and acceptance-tested green
(`tools/test_ctap.py`, python-fido2): GetInfo (FIDO_2_1/2_0),
MakeCredential/GetAssertion/GetNextAssertion (ES256, packed
self-attestation, resident + non-resident, excludeList),
ClientPIN protocol 2 (setPIN/changePIN/getPinUvAuthToken with
permissions+RP binding, wrong-PIN retry decrement), Reset,
Selection. Credential keys are HKDF-derived from an on-device master
secret (never stored); resident metadata AES-256-GCM-wrapped in the
`creds` NVS partition (not yet NVS-encrypted — lockdown milestone).
HID-only enumeration (no CDC), Wi-Fi/BT/PSRAM compiled out, zero
non-ROM Wi-Fi/BT/lwIP symbols in the ELF. Final build flashed with
dev auto-presence and vendor-reboot OFF, board left reset, PIN unset.

Known limits: no BLE transport yet, no credential management
(credMgmt=false), no credProtect/largeBlob/hmac-secret extensions
(unsupported extension inputs are ignored per CTAP2, with no
extension outputs and the ED flag clear — a credProtect "enforce"
request is therefore NOT enforced, and an RP checking for the
credProtect output will see it absent; erroring with 0x16 instead
broke Firefox, whose authenticator-rs sends extensions regardless
of the empty GetInfo list), packed
self-attestation only (no FIDO certification / MDS), PIN KDF is
slow (~6s per PBKDF2 at 240MHz; processing keepalives sent).

### Manual browser test (webauthn.io)

1. Plug the S3 into the **native USB port** (the other USB-C is a
   UART bridge and will never show the key). It enumerates as
   `303a:4001` HID.
2. Open https://webauthn.io in Chrome/Chromium, enter a username,
   Register. When prompted for the security key, **press the BOOT
   button** on the board (fresh press; 30s window).
3. Set a PIN when the browser/OS asks (first registration), or enter
   it on later logins. PIN operations take several seconds — that is
   the KDF, keepalives are sent; do not unplug.
4. Authenticate with the same username + BOOT press to verify.

### Board quirks (learned the hard way)

- Two USB-C ports: native USB (key lives here) vs QinHeng UART bridge.
- Download mode: hold BOOT, tap RST, release BOOT. BOOT-hold replug
  timing is unreliable on this board.
- Flash exit: `esptool --after watchdog-reset`; hard-reset re-enters
  download (GPIO0 sampled low).
- Linux hidraw writes must be 65 bytes with a leading 0x00 report-ID
  byte, else reports whose CID starts 0x00 arrive truncated.
- Long PIN KDF must feed + yield to the task watchdog (idle-task
  watchdog included); pdMS_TO_TICKS(1)==0 at 100Hz tick.

## CTAP 2.1 compliance package (2026-12-17, hardware-verified)

Implemented on top of milestone 2, each with acceptance tests in
`tools/test_ctap.py`, run green against hardware on 2026-12-17
(dev build acceptance, then final build with dev paths off):

| Feature | Status |
|---|---|
| credProtect 1/2/3 | Implemented. Policy bound into credential-ID tag (tamper-evident, works non-resident) + stored in resident record; enforced in GA (L2 hidden w/o UV, L3 unusable w/o UV) and excludeList (L3 only counts with UV); output + ED flag in MC |
| hmac-secret | Implemented. CredRandomWith/WithoutUV HKDF-derived from master (never stored); saltEnc/saltAuth protocol 2; GetNextAssertion per-credential outputs |
| hmac-secret-mc | Implemented (evaluated at MC, encrypted output) |
| minPinLength ext | Implemented (output only for RP IDs authorized via setMinPINLength) |
| authenticatorConfig | toggleAlwaysUv + setMinPINLength implemented (acfg token, or UP if no PIN); enableEnterpriseAttestation returns UNSUPPORTED_OPTION honestly |
| alwaysUv | Implemented + enforced in MC/GA; GetInfo option reflects state |
| forcePINChange | Implemented (auto when min length exceeds current PIN; blocks token issuance until changePIN) |
| credMgmt (0x0A) | Implemented: metadata, enumerate RPs/credentials, delete (with revocation denylist so allowList use also dies), updateUserInformation; cm-permission token required, RP-bound tokens restricted |
| largeBlobKey + largeBlobs (0x0C) | Implemented: per-credential derived key, 2048-byte serialized array stored AES-GCM-wrapped, lbw token for writes when PIN set, trailing-hash integrity check |
| GetInfo | Extensions/options accurate; maxSerializedLargeBlobArray, forcePINChange, minPINLength, firmwareVersion, maxRPIDsForSetMinPINLength, attestationFormats, authenticatorConfigCommands added |
| Options/list validation | MC rejects `up`, GA rejects `rk`; allow/exclude lists capped at maxCredentialCountInList=8 (LIMIT_EXCEEDED) |

Not implemented / honest limits: bio enrollment,
enterprise attestation, pinComplexityPolicy (UNSUPPORTED_OPTION),
credBlob, thirdPartyPayment, CTAP1/U2F, pinUvAuthProtocol 1 (protocol
2 only), FIDO certification/MDS (packed self-attestation only, dev
AAGUID/VID/PID). No certification claim is made or implied.
Revocation denylist holds 64 credential hashes (oldest dropped);
resident capacity 32. Master secret + PIN verifier still plaintext in
NVS until lockdown (flash/NVS encryption) — unchanged.

Known limits from the 2026-12-17 review, deliberately deferred (not
fixed, do not claim otherwise):

- Error codes: no renumbering sweep has been done; some CTAP 2.1
  error-code assignments may still differ from the spec's exact
  values in edge cases not covered by the harness.
- credMgmt RP-bound semantics: RP-bound vs unbound token behaviour
  for credential management (enumeration/deletion scoping) has not
  been fully audited against CTAP 2.1; legacy unbound tokens now bind
  to the first RP used for MC/GA, but credMgmt-specific binding rules
  remain a known gap.
- largeBlobs fragment rules: sequential writes + trailing-hash check
  are enforced, but the full CTAP fragment rules (offset/length edge
  cases, interleaved reads/writes) are not.
- Denylist resurrection: the revocation denylist holds 64 credential
  hashes, oldest dropped. After 64 later revocations a revoked
  credential ID can become usable again via allowList (if its
  resident record is gone, discoverable use stays dead). Unbounded
  revocation needs a different design (e.g. master-secret rotation).
- Config-state invalidation: authenticatorConfig changes
  (toggleAlwaysUv, setMinPINLength) do not invalidate an existing
  pinUvAuthToken, pending GetNextAssertion state, or the ClientPIN
  ephemeral key; they take effect on the next command that checks
  them.

## Companion app channel (Android)

Separate custom BLE GATT service (`8f2e0001-5c3a-4d1e-9a77-2b6f0c1d4e50`),
distinct from the FIDO `0xFFFD` service, for the Android companion app
in `companion-app/`. Exactly one companion app pairs at a time.

Pairing flow, in order:

1. Hold BOOT for 3 seconds. The LED rapidly blinks blue and a 120
   second pairing window opens. If a companion is already paired, the
   hold is ignored completely.
2. The app connects over the BLE companion channel and starts pairing
   with an ECDH exchange. The key returns a session id. Nothing is
   stored yet.
3. The app prompts for the key PIN if one is set.
4. Plug the key into the phone over USB OTG. The app proves
   possession of the tentative auth key for that exact session id
   over CTAPHID vendor command `0x41`. The key verifies the proof,
   verifies the PIN with the ClientPIN verifier and retry counter,
   and requires a touch. Only then is the companion credential stored.

This is not FIDO authentication and not passkey enrollment. No
MakeCredential or GetAssertion runs, and no resident credential is
created for the app. The protocol reuses ClientPIN components (P-256
ECDH, HKDF, PIN hash verification, HMAC) inside a custom protocol.
The USB step binds physical approval to the specific Bluetooth
session that started pairing, so a nearby attacker cannot substitute
their own session.

After pairing, BLE management sessions authenticate by
challenge-response with the stored auth key, fresh nonces, strictly
increasing sequence numbers and HMAC tags. Commands: status, start
or stop FIDO BLE advertising, set PIN only if no PIN is set, list and
delete resident credentials, unpair. List, delete and unpair verify
the key PIN and require a touch. The companion channel is never a
PIN bypass. Unpair from the paired app, or run authenticatorReset,
which wipes the companion slot with everything else.


Power note: the key has no battery. Bluetooth, companion and FIDO
alike, only works while the key is plugged into USB power: phone
OTG, computer, or power bank. The pairing plug-in can be that same
connection. If the app cannot find the key over Bluetooth, plug it
into power first.
