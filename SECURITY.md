# Security Policy

## Supported builds

This project publishes a firmware release for every commit on `main`.
Builds are identified by commit SHA, tagged `build-<full-sha>`.

The table below is the safe list for **new users** choosing a build to
flash for the first time. It is updated automatically after every
release. It lists the five most recent builds. Only the three most
recent builds carry a safe checkmark.

<!-- SAFE-LIST:START -->
| Build | Released | Safe for new users |
|---|---|---|
| [`172c592e36ab`](https://github.com/ilikepancakes-ink/esp-32-fido2/releases/tag/build-172c592e36ab7ba6acb6fcd31d8e0e529c2cd0f2) | 2026-12-17 | ✅ Safe |
| [`f2d0e17c7189`](https://github.com/ilikepancakes-ink/esp-32-fido2/releases/tag/build-f2d0e17c7189c8c6b4e062f6d62f99767979bce2) | 2026-12-17 | ✅ Safe |
| [`30f1dd2d4bcb`](https://github.com/ilikepancakes-ink/esp-32-fido2/releases/tag/build-30f1dd2d4bcbf813483947718c9d71158135654e) | 2026-12-17 | ✅ Safe |
| [`093e958aa5f6`](https://github.com/ilikepancakes-ink/esp-32-fido2/releases/tag/build-093e958aa5f64a7842fec0e31765adefd6579a87) | 2026-12-17 | ❌ Superseded |
| [`8650d77b3976`](https://github.com/ilikepancakes-ink/esp-32-fido2/releases/tag/build-8650d77b3976edc09b70e34ac5fb4de8dc8a1f66) | 2026-12-17 | ❌ Superseded |
<!-- SAFE-LIST:END -->

> **Disclaimer:** The safe list above is automated. It only applies to
> new users picking a first build to flash. A checkmark means "recent
> build", not "audited build". It is not a security guarantee. Current
> users must not use this list to decide whether to update. Current
> users must read the Security Bulletin below to know when an update
> is required, recommended, or optional.

## Security Bulletin

Security fixes and update guidance for current users are recorded
here, newest first. If a bulletin entry says update required, update
even if your current build still shows a checkmark above. If no
bulletin entry covers your build, no security update is required for
it.

### 2026-12-17: Initial policy

- No security bulletin entries yet.
- Builds before 2026-12-17 must not be used. Early development builds
  contained a critical stack overflow in PIN decryption and several
  authorization leaks. Those builds were never published as releases.
  If you flashed a development build from before this date, update to
  a current release, then reset the key and re-enroll everywhere.

## Reporting a vulnerability

Do not open a public issue for a security vulnerability.

Report privately through GitHub: open the repository Security tab and
choose "Report a vulnerability" (private vulnerability reporting). If
that option is unavailable, contact the repository owner through the
contact address on their GitHub profile and ask for a private channel
before sending details.

Include:

- The build SHA (`build-<sha>` tag, or the firmware version from
  GetInfo if you do not know the build).
- Board type and flash size.
- Steps to reproduce, ideally with a script or captured CTAP traffic.
- Impact: what an attacker gains, and what access they need first
  (physical possession, local process, browser, network).

Expect an acknowledgement within 7 days. This is a personal project,
not a company. There is no bug bounty. Credit is given in the bulletin
entry unless you ask otherwise.

Please allow time for a fix and a release before public disclosure.
90 days is the default target. Critical issues that put enrolled
credentials at risk get fixed first, ahead of features.

## Scope

In scope:

- Firmware in this repository: CTAP2 implementation, CBOR parser,
  CTAPHID transport, PIN handling, credential storage, crypto usage.
- Release images published from this repository.
- The setup guide in `docs/how-to.md` where following it would weaken
  security.

Out of scope:

- Attacks that need the PIN and physical possession of the key. That
  combination is the intended authentication factor.
- Side channel attacks against ESP32-S3 silicon itself. Report silicon
  issues to Espressif. Firmware mitigations for known silicon issues
  are in scope.
- Third party clients: browsers, libfido2, systemd, password manager
  extensions. Report those upstream. Compatibility bugs in this
  firmware are in scope.
- Social engineering, phishing sites, and compromised host operating
  systems.

## Known security limits

These are documented limits, not vulnerabilities. Reports that only
restate them will be closed as known issues:

- No eFuse lockdown by default. Secure Boot and flash encryption stay
  off until a deliberate lockdown ceremony. Until then the master
  secret and PIN verifier sit in plaintext NVS. A flash dump extracts
  them.
- Packed self-attestation only. No FIDO certification and no MDS
  entry. Some services reject unknown AAGUIDs.
- The revocation denylist holds 64 credential hashes. After 64 later
  revocations, the oldest revoked credential can work again through
  an allowList.
- USB only. No BLE, NFC, or CTAP1/U2F transport.
- PIN retry limit is 8 total attempts, with a replug required after 3
  consecutive failures. A weak PIN is still weak. Use a longer PIN
  than the 4 character minimum for anything serious.

## Update guidance

- New users: flash the newest build with a safe checkmark. Verify
  `SHA256SUMS.txt` before flashing.
- Current users: watch the Security Bulletin above. Update when an
  entry says required or recommended for your build. Routine builds
  with no bulletin entry do not require an update.
- After any update that fixes a credential or PIN issue, follow the
  bulletin entry exactly. Some fixes require a key reset and full
  re-enrollment. The entry will say so.
- Flashing an update does not burn eFuses and does not wipe
  credentials, unless the bulletin entry says otherwise.
