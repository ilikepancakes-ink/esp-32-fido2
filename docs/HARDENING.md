# Hardening checklist

Two columns that must never be confused: the **dev build** (what we run
while developing; eFuses untouched, everything reversible) and the
**production lockdown** (irreversible eFuse ceremony, performed once,
last, on frozen firmware — ideally rehearsed on a sacrificial board).

## Dev build (current)

- [x] Wi-Fi excluded from build (`set(COMPONENTS main)`; the Kconfig
      symbol is promptless in IDF 5.5) — forever; zero Wi-Fi symbols in ELF
- [x] Bluetooth excluded until BLE milestone; then NimBLE only,
      never Bluedroid / BT-Classic
- [x] PSRAM component excluded, never enabled
- [x] Single factory partition, no OTA slots, no rollback machinery
- [x] Memory protection (PMS) enabled
- [x] Strong stack canaries
- [x] Heap poisoning comprehensive (dev; light in prod)
- [x] Brownout detector enabled, highest threshold
- [x] Panic = reboot (never halt on a console with keys in RAM)
- [x] No shell / command surface on any interface; CDC removed entirely
      (HID-only device, milestone 2)
- [x] CTAPHID: strict length/sequence validation, message size cap,
      fixed buffers, no heap in the transport hot path
- [x] CTAP CBOR decoder: strict types, depth/size caps, duplicate-key /
      indefinite-length / non-canonical rejection (fuzz pass still TODO)
- [x] PIN retry counter + lockout persisted across power cycles
      (PBKDF2-HMAC-SHA256 60k verifier; KDF feeds+yields to watchdog and
      emits processing keepalives — changePIN runs it twice, ~12s)
- [x] User-presence button required for MakeCredential/GetAssertion
      (GPIO0 fresh press edge, 30s timeout, UP-needed keepalives;
      CONFIG_FIDO_DEV_AUTO_UP exists for tests, OFF in final build)
- [x] RNG health checks, fail closed
- [x] Constant-time compares, zeroization of key material
- [x] Remove dev CDC interface and 1200-baud touch from prod build
      (dev reflash is CTAPHID vendor cmd 0x40 behind
      CONFIG_FIDO_DEV_VENDOR_REBOOT, OFF in final build)
- [x] Unknown CTAP extensions ignored (no outputs, ED flag clear),
      never 0x16 — Firefox sends extension inputs regardless of the
      GetInfo list. Known extensions implemented 2026-12-17:
      credProtect (policy bound into credential-ID tag, enforced in
      GA/excludeList), hmac-secret + hmac-secret-mc (derived
      CredRandom pair, never stored), largeBlobKey + largeBlobs
      (wrapped storage, lbw token), minPinLength (authorized RPs only)
- [x] credMgmt / authenticatorConfig gated by pinUvAuthToken
      permission bits (cm/acfg) with spec HMAC constructions;
      RP-bound tokens restricted to their RP; deleteCredential also
      revokes the credential ID (denylist) so allowList use dies too
- [x] alwaysUv + forcePINChange + setMinPINLength (floor only rises)
      enforced; enterprise attestation / pinComplexityPolicy honestly
      UNSUPPORTED_OPTION
- [ ] Known deferred limits (2026-12-17 review, see README): CTAP
      error-code renumbering sweep not done; credMgmt RP-bound token
      semantics not fully audited; largeBlobs fragment rules only
      partially enforced; 64-entry revocation denylist can resurrect
      a revoked credential after 64 later revocations;
      authenticatorConfig changes do not invalidate existing
      pinUvAuthToken/pending-assertion/ephemeral state
- [ ] Log level: none/warn in prod, no key material ever logged
- [ ] Real VID/PID allocation before any distribution

## Production lockdown (IRREVERSIBLE — last step, explicit sign-off)

Order matters; follow Espressif's host-based security workflow for
ESP32-S3. Every burn below is permanent. Rehearse the whole sequence on
the sacrificial ESP32-C6 first, verify the key still works after each
stage, and keep signed/encrypted images + keys backed up offline.

1. [ ] Freeze firmware; full CTAP test suite + fuzz pass green
2. [ ] Generate Secure Boot V2 RSA-3072 signing key (offline custody)
3. [ ] Generate flash-encryption key; decide host-side vs first-boot
       encryption; enable flash encryption (release mode)
4. [ ] Enable NVS encryption for `creds` (nvs_keys partition reserved)
5. [ ] Enable Secure Boot V2; burn key digest; aggressive revoke policy
6. [ ] Anti-rollback: set app security version, burn eFuse counter
7. [ ] Disable JTAG (pad + USB): `DIS_PAD_JTAG`, `DIS_USB_JTAG`,
       soft-disable bits
8. [ ] Disable download-mode access paths: `DIS_DOWNLOAD_ICACHE`,
       `DIS_DOWNLOAD_DCACHE`, `DIS_DOWNLOAD_MANUAL_ENCRYPT`,
       secure download mode or `DIS_DOWNLOAD_MODE` /
       `DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE` /
       `DIS_USB_OTG_DOWNLOAD_MODE` as applicable
       (keep `DIS_USB_OTG` UNburned — the key needs USB OTG for CTAPHID)
9. [ ] Disable direct boot: `DIS_DIRECT_BOOT`
10. [ ] Write-protect security eFuses; read-protect key blocks
11. [ ] Verify: signed firmware boots, unsigned firmware rejected,
        flash dump is ciphertext, JTAG dead, CTAPHID + BLE still work,
        PIN/presence flows intact
12. [ ] Record final eFuse summary + image hashes in the project log

## Never do

- Never burn eFuses during development "to test" — there is no undo.
- Never enable secure boot / flash encryption before the firmware is
  frozen; a bug after lockdown can brick the key permanently.
- Never ship the dev CDC interface, dev VID/PID, or verbose logs.
- Never add Wi-Fi/OTA "for convenience" — physical updates only.
