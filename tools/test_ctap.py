#!/usr/bin/env python3
"""Acceptance test for esp32-fido-key CTAP2.1 compliance package.

Run on bleh with the AUTO-UP dev build flashed:
  ~/.local/share/esp32-tools/venv/bin/python tools/test_ctap.py
WARNING: resets the authenticator at start and end (wipes PIN+creds).
"""
import hashlib
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.blob import LargeBlobs
from fido2.ctap2.config import Config
from fido2.ctap2.credman import CredentialManagement
from fido2.ctap2.pin import ClientPin
from fido2.hid import CtapHidDevice

RP = {"id": "example.com", "name": "Example"}
USER = {"id": b"user-0001", "name": "vel", "displayName": "Vel"}
USER2 = {"id": b"user-0002", "name": "vel2", "displayName": "Vel Two"}
USER3 = {"id": b"user-0003", "name": "vel3", "displayName": "Vel Three"}
USER4 = {"id": b"user-0004", "name": "vel4", "displayName": "Vel Four"}
PARAMS = [{"type": "public-key", "alg": -7}]
# Firmware dev AAGUID (main/ctap/ctap.c AAGUID). The suite resets the
# device, so refuse to run against anything else that enumerates first.
EXPECTED_AAGUID = bytes.fromhex("65737033322d6669646f2d6b65790001")


def cdh(tag):
    return hashlib.sha256(b"client-data-" + tag).digest()


def pubkey_from_cose(cose):
    return ec.EllipticCurvePublicNumbers(
        int.from_bytes(cose[-2], "big"),
        int.from_bytes(cose[-3], "big"),
        ec.SECP256R1(),
    ).public_key()


def verify_sig(pub, sig, auth_data, client_hash):
    pub.verify(sig, auth_data + client_hash,
               ec.ECDSA(hashes.SHA256()))  # raises on failure


def expect_error(code, fn, label):
    try:
        fn()
    except CtapError as e:
        assert e.code == code, f"{label}: expected {code:#x}, got {e.code:#x}"
        print(f"PASS {label} (error {code:#04x} as expected)")
        return
    raise AssertionError(f"{label}: expected CtapError {code:#x}, succeeded")


def main():
    devices = list(CtapHidDevice.list_devices())
    assert devices, "no CTAPHID device found"
    ctap = Ctap2(devices[0])
    print("device:", devices[0])
    aaguid = ctap.get_info().aaguid
    if aaguid != EXPECTED_AAGUID:
        raise SystemExit(
            f"refusing to reset: AAGUID {aaguid.hex()} != expected "
            f"{EXPECTED_AAGUID.hex()} (not the esp32-fido-key dev build)")
    print("PASS AAGUID guard before reset")

    ctap.reset()
    print("PASS reset (clean state)")

    info = ctap.get_info()
    print("info versions:", info.versions, "options:", info.options)
    print("info aaguid:", info.aaguid.hex(), "algorithms:", info.algorithms)
    assert "FIDO_2_1" in info.versions and "FIDO_2_0" in info.versions
    assert info.options["rk"] is True and info.options["up"] is True
    assert "uv" not in info.options, "PIN-only: uv option must be omitted"
    assert info.options["plat"] is False
    assert info.options["clientPin"] is False  # supported, not set
    assert info.pin_uv_protocols == [2]
    for ext_name in ("credProtect", "hmac-secret", "hmac-secret-mc",
                     "largeBlobKey", "minPinLength"):
        assert ext_name in info.extensions, info.extensions
    assert info.options["credMgmt"] is True
    assert info.options["authnrCfg"] is True
    assert info.options["largeBlobs"] is True
    assert info.options["setMinPINLength"] is True
    assert info.options["alwaysUv"] is False
    assert info.max_large_blob == 2048
    assert info.min_pin_length == 4
    assert info.force_pin_change is False
    assert info.firmware_version == 0x00030000
    assert info.attestation_formats == ["packed"]
    assert info.authenticator_config_commands == [2, 3]
    print("PASS GetInfo (extensions/options/config fields)")

    # Non-discoverable credential, no PIN.
    h = cdh(b"mc1")
    att = ctap.make_credential(h, RP, USER, PARAMS)
    assert att.fmt == "packed", att.fmt
    cred = att.auth_data.credential_data
    assert cred is not None and len(cred.credential_id) == 32
    assert att.auth_data.rp_id_hash == hashlib.sha256(b"example.com").digest()
    assert att.auth_data.flags & 0x01, "UP flag"
    assert att.auth_data.flags & 0x40, "AT flag"
    pub = pubkey_from_cose(cred.public_key)
    verify_sig(pub, att.att_stmt["sig"], bytes(att.auth_data), h)
    print("PASS MakeCredential non-rk, packed self-attestation verified")

    # Assertion via allowList, signature verified host-side.
    h = cdh(b"ga1")
    assertion = ctap.get_assertion(
        RP["id"], h,
        [{"type": "public-key", "id": cred.credential_id}])
    assert assertion.credential["id"] == cred.credential_id
    assert assertion.auth_data.flags & 0x01
    counter1 = assertion.auth_data.counter
    verify_sig(pub, assertion.signature, bytes(assertion.auth_data), h)
    print(f"PASS GetAssertion allowList, signature verified, counter={counter1}")

    # Regression (Firefox/authenticator-rs): unknown extensions must be
    # IGNORED, not CTAP error 0x16. credProtect is now implemented, so
    # its output appears with the ED flag; dummyExt produces nothing.
    h = cdh(b"mc-ext")
    att_ext = ctap.make_credential(
        h, RP, USER2, PARAMS,
        extensions={"credProtect": 1, "largeBlob": {"support": True},
                    "dummyExt": True})
    assert att_ext.auth_data.flags & 0x80, "ED flag for credProtect output"
    assert att_ext.auth_data.extensions["credProtect"] == 1
    cred_ext = att_ext.auth_data.credential_data
    pub_ext = pubkey_from_cose(cred_ext.public_key)
    verify_sig(pub_ext, att_ext.att_stmt["sig"], bytes(att_ext.auth_data), h)
    h = cdh(b"ga-ext")
    assertion_ext = ctap.get_assertion(
        RP["id"], h,
        [{"type": "public-key", "id": cred_ext.credential_id}],
        extensions={"largeBlob": {"read": True}, "dummyExt": True})
    assert not (assertion_ext.auth_data.flags & 0x80), "ED flag must stay clear"
    verify_sig(pub_ext, assertion_ext.signature,
               bytes(assertion_ext.auth_data), h)
    print("PASS unknown extensions ignored, credProtect output in MC (no 0x16)")

    # Discoverable credential + assertion without allowList.
    h = cdh(b"mc2")
    att2 = ctap.make_credential(h, RP, USER, PARAMS, options={"rk": True})
    cred2 = att2.auth_data.credential_data
    pub2 = pubkey_from_cose(cred2.public_key)
    verify_sig(pub2, att2.att_stmt["sig"], bytes(att2.auth_data), h)
    h = cdh(b"ga2")
    assertion2 = ctap.get_assertion(RP["id"], h)
    assert assertion2.credential["id"] == cred2.credential_id
    assert assertion2.user["id"] == USER["id"], assertion2.user
    assert assertion2.auth_data.counter > counter1
    verify_sig(pub2, assertion2.signature, bytes(assertion2.auth_data), h)
    print("PASS MakeCredential rk + discoverable GetAssertion with user")

    # excludeList must refuse re-registering the same credential.
    expect_error(
        0x19,
        lambda: ctap.make_credential(
            cdh(b"mc-excl"), RP, USER, PARAMS,
            exclude_list=[{"type": "public-key", "id": cred2.credential_id}]),
        "excludeList rejection")

    # PIN flows.
    pin = ClientPin(ctap)
    assert pin.get_pin_retries()[0] == 8
    pin.set_pin("1234")
    info = ctap.get_info()
    assert info.options["clientPin"] is True
    print("PASS ClientPIN setPIN, GetInfo clientPin=true")

    expect_error(0x31, lambda: pin.get_pin_token("9999"),
                 "wrong PIN rejection")
    assert pin.get_pin_retries()[0] == 7
    print("PASS PIN retry counter decremented to 7")

    # MakeCredential without PIN token now refused.
    expect_error(
        0x36,
        lambda: ctap.make_credential(cdh(b"mc-nopin"), RP, USER2, PARAMS),
        "MakeCredential without pinUvAuthParam")

    token = pin.get_pin_token(
        "1234",
        ClientPin.PERMISSION.MAKE_CREDENTIAL |
        ClientPin.PERMISSION.GET_ASSERTION,
        RP["id"])
    assert len(token) == 32
    print("PASS getPinUvAuthTokenUsingPinWithPermissions")
    protocol = pin.protocol

    h = cdh(b"mc3")
    att3 = ctap.make_credential(
        h, RP, USER2, PARAMS, options={"rk": True},
        pin_uv_param=protocol.authenticate(token, h),
        pin_uv_protocol=protocol.VERSION)
    assert att3.auth_data.flags & 0x04, "UV flag"
    cred3 = att3.auth_data.credential_data
    pub3 = pubkey_from_cose(cred3.public_key)
    verify_sig(pub3, att3.att_stmt["sig"], bytes(att3.auth_data), h)
    print("PASS MakeCredential with PIN token, UV flag set")

    # The UP-tested MC above cleared the token's permissions except
    # lbw (clearPinUvAuthTokenPermissionsExceptLbw): reusing it for GA
    # must fail, a fresh token is required per MC/GA.
    expect_error(
        0x40,
        lambda: ctap.get_assertion(
            RP["id"], cdh(b"ga3-reuse"),
            [{"type": "public-key", "id": cred3.credential_id}],
            options={"uv": True},
            pin_uv_param=protocol.authenticate(
                token, cdh(b"ga3-reuse")),
            pin_uv_protocol=protocol.VERSION),
        "pinUvAuthToken reuse after MakeCredential")
    token = pin.get_pin_token(
        "1234",
        ClientPin.PERMISSION.MAKE_CREDENTIAL |
        ClientPin.PERMISSION.GET_ASSERTION,
        RP["id"])
    h = cdh(b"ga3")
    assertion3 = ctap.get_assertion(
        RP["id"], h,
        [{"type": "public-key", "id": cred3.credential_id}],
        options={"uv": True},
        pin_uv_param=protocol.authenticate(token, h),
        pin_uv_protocol=protocol.VERSION)
    assert assertion3.auth_data.flags & 0x04
    verify_sig(pub3, assertion3.signature, bytes(assertion3.auth_data), h)
    print("PASS GetAssertion with PIN token + UV")

    # Multiple discoverable credentials: first + GetNextAssertion.
    h = cdh(b"ga-multi")
    first = ctap.get_assertion(RP["id"], h)
    assert first.number_of_credentials == 2, first.number_of_credentials
    second = ctap.get_next_assertion()
    ids = {first.credential["id"], second.credential["id"]}
    assert ids == {cred2.credential_id, cred3.credential_id}, ids
    print("PASS multi-credential GetAssertion + GetNextAssertion")

    # changePIN: old stops working, new works.
    pin.change_pin("1234", "5678")
    expect_error(0x31, lambda: pin.get_pin_token("1234"),
                 "old PIN rejected after changePIN")
    token2 = pin.get_pin_token("5678")
    assert len(token2) == 32
    print("PASS changePIN")


    # ---- CTAP 2.1 compliance package (PIN is now "5678") ----
    PERM = ClientPin.PERMISSION

    def mc_token(pin_str="5678", rp_id=RP["id"]):
        return pin.get_pin_token(
            pin_str, PERM.MAKE_CREDENTIAL | PERM.GET_ASSERTION, rp_id)

    def mc_with_token(user, tag, options=None, extensions=None,
                      pin_str="5678", rp=RP):
        h = cdh(tag)
        tok = mc_token(pin_str, rp["id"])
        # Extensions may be a callable evaluated after token issuance.
        if callable(extensions):
            extensions = extensions()
        return ctap.make_credential(
            h, rp, user, PARAMS, options=options, extensions=extensions,
            pin_uv_param=protocol.authenticate(tok, h),
            pin_uv_protocol=protocol.VERSION)

    def ga_with_token(tag, allow=None, extensions=None, pin_str="5678"):
        h = cdh(tag)
        # Token first, then extension callable, then GA.
        tok = mc_token(pin_str)
        if callable(extensions):
            extensions = extensions()
        return ctap.get_assertion(
            RP["id"], h, allow, options={"uv": True},
            extensions=extensions,
            pin_uv_param=protocol.authenticate(tok, h),
            pin_uv_protocol=protocol.VERSION)

    # credProtect level 2 (discoverable): hidden without UV, usable
    # via allowList without UV, discoverable with UV.
    att_cp2 = mc_with_token(USER3, b"mc-cp2", options={"rk": True},
                            extensions={"credProtect": 2})
    assert att_cp2.auth_data.extensions["credProtect"] == 2
    cred_cp2 = att_cp2.auth_data.credential_data
    h = cdh(b"ga-cp2-allow")
    a = ctap.get_assertion(
        RP["id"], h, [{"type": "public-key", "id": cred_cp2.credential_id}])
    assert a.credential["id"] == cred_cp2.credential_id
    first = ctap.get_assertion(RP["id"], cdh(b"ga-cp2-disc-nouv"))
    seen = {first.credential["id"]}
    for _ in range((first.number_of_credentials or 1) - 1):
        seen.add(ctap.get_next_assertion().credential["id"])
    assert cred_cp2.credential_id not in seen, "level2 leaked w/o UV"
    first = ga_with_token(b"ga-cp2-disc-uv")
    seen = {first.credential["id"]}
    for _ in range((first.number_of_credentials or 1) - 1):
        seen.add(ctap.get_next_assertion().credential["id"])
    assert cred_cp2.credential_id in seen
    print("PASS credProtect level 2 enforcement")

    # credProtect level 3 (resident + non-resident): UV always required.
    att_cp3 = mc_with_token(USER4, b"mc-cp3", options={"rk": True},
                            extensions={"credProtect": 3})
    cred_cp3 = att_cp3.auth_data.credential_data
    expect_error(
        0x2e,
        lambda: ctap.get_assertion(
            RP["id"], cdh(b"ga-cp3-nouv"),
            [{"type": "public-key", "id": cred_cp3.credential_id}]),
        "credProtect level 3 without UV")
    a = ga_with_token(
        b"ga-cp3-uv",
        allow=[{"type": "public-key", "id": cred_cp3.credential_id}])
    assert a.credential["id"] == cred_cp3.credential_id
    assert a.auth_data.flags & 0x04
    att_cp3nr = mc_with_token(USER4, b"mc-cp3nr",
                              extensions={"credProtect": 3})
    cred_cp3nr = att_cp3nr.auth_data.credential_data
    expect_error(
        0x2e,
        lambda: ctap.get_assertion(
            RP["id"], cdh(b"ga-cp3nr-nouv"),
            [{"type": "public-key", "id": cred_cp3nr.credential_id}]),
        "credProtect level 3 non-resident without UV")
    print("PASS credProtect level 3 enforcement (rk + non-rk)")

    # hmac-secret + hmac-secret-mc.
    def hmac_ext(salts):
        ka, shared = pin._get_shared_secret()
        salt_enc = protocol.encrypt(shared, b"".join(salts))
        return ({"hmac-secret": {
                    1: ka, 2: salt_enc,
                    3: protocol.authenticate(shared, salt_enc),
                    4: protocol.VERSION}}, shared)

    salt1, salt2 = b"\x11" * 32, b"\x22" * 32
    shared_holder = {}

    def mc_hmac_ext():
        ka, shared = pin._get_shared_secret()
        shared_holder["shared"] = shared
        salt_enc = protocol.encrypt(shared, salt1 + salt2)
        return {"hmac-secret": True,
                "hmac-secret-mc": {
                    1: ka, 2: salt_enc,
                    3: protocol.authenticate(shared, salt_enc),
                    4: protocol.VERSION}}

    att_hm = mc_with_token(USER2, b"mc-hmac", extensions=mc_hmac_ext)
    shared = shared_holder["shared"]
    assert att_hm.auth_data.extensions["hmac-secret"] is True
    mc_out = protocol.decrypt(
        shared, att_hm.auth_data.extensions["hmac-secret-mc"])
    assert len(mc_out) == 64
    cred_hm = att_hm.auth_data.credential_data
    allow_hm = [{"type": "public-key", "id": cred_hm.credential_id}]

    def ga_hmac(tag, salts, with_uv):
        holder = {}

        def make_ext():
            ext, shared_secret = hmac_ext(salts)
            holder["shared"] = shared_secret
            return ext

        if with_uv:
            a = ga_with_token(tag, allow=allow_hm, extensions=make_ext)
        else:
            a = ctap.get_assertion(RP["id"], cdh(tag), allow_hm,
                                   extensions=make_ext())
        shared_secret = holder["shared"]
        assert a.auth_data.flags & 0x80, "ED flag for hmac-secret"
        return protocol.decrypt(
            shared_secret, a.auth_data.extensions["hmac-secret"])

    out_uv = ga_hmac(b"ga-hmac-uv", [salt1, salt2], True)
    assert out_uv == mc_out, "hmac-secret-mc must match GA with UV"
    assert ga_hmac(b"ga-hmac-uv2", [salt1, salt2], True) == out_uv
    out_nouv = ga_hmac(b"ga-hmac-nouv", [salt1], False)
    assert len(out_nouv) == 32 and out_nouv != out_uv[:32]
    assert ga_hmac(b"ga-hmac-nouv2", [salt2], False) != out_nouv
    print("PASS hmac-secret + hmac-secret-mc (UV/non-UV secrets differ)")

    # Regression (libfido2/systemd LUKS flow): ONE key agreement reused
    # for getPinUvAuthTokenUsingPinWithPermissions AND the hmac-secret
    # extension in the following GA (and hmac-secret-mc in MC). The
    # authenticator must retain its ephemeral keypair until the next
    # getKeyAgreement; single-use zeroization made GA fail 0x02.
    from hashlib import sha256 as _sha256
    ka, shared = pin._get_shared_secret()
    pin_hash_enc = protocol.encrypt(shared, _sha256(b"5678").digest()[:16])
    resp = ctap.client_pin(
        protocol.VERSION, ClientPin.CMD.GET_TOKEN_USING_PIN,
        key_agreement=ka, pin_hash_enc=pin_hash_enc,
        permissions=int(PERM.GET_ASSERTION), permissions_rpid=RP["id"])
    tok = protocol.validate_token(
        protocol.decrypt(shared, resp[ClientPin.RESULT.PIN_UV_TOKEN]))
    salt_enc = protocol.encrypt(shared, salt1)
    h = cdh(b"ga-hmac-reuse-ka")
    a = ctap.get_assertion(
        RP["id"], h, allow_hm, options={"uv": True},
        extensions={"hmac-secret": {
            1: ka, 2: salt_enc,
            3: protocol.authenticate(shared, salt_enc),
            4: protocol.VERSION}},
        pin_uv_param=protocol.authenticate(tok, h),
        pin_uv_protocol=protocol.VERSION)
    assert protocol.decrypt(
        shared, a.auth_data.extensions["hmac-secret"]) == out_uv[:32]
    print("PASS key-agreement reuse: PIN token + hmac-secret GA (libfido2 flow)")

    ka, shared = pin._get_shared_secret()
    pin_hash_enc = protocol.encrypt(shared, _sha256(b"5678").digest()[:16])
    resp = ctap.client_pin(
        protocol.VERSION, ClientPin.CMD.GET_TOKEN_USING_PIN,
        key_agreement=ka, pin_hash_enc=pin_hash_enc,
        permissions=int(PERM.MAKE_CREDENTIAL), permissions_rpid=RP["id"])
    tok = protocol.validate_token(
        protocol.decrypt(shared, resp[ClientPin.RESULT.PIN_UV_TOKEN]))
    salt_enc = protocol.encrypt(shared, salt1)
    h = cdh(b"mc-hmac-reuse-ka")
    att = ctap.make_credential(
        h, RP, USER2, PARAMS,
        extensions={"hmac-secret": True,
                    "hmac-secret-mc": {
                        1: ka, 2: salt_enc,
                        3: protocol.authenticate(shared, salt_enc),
                        4: protocol.VERSION}},
        pin_uv_param=protocol.authenticate(tok, h),
        pin_uv_protocol=protocol.VERSION)
    assert len(protocol.decrypt(
        shared, att.auth_data.extensions["hmac-secret-mc"])) == 32
    print("PASS key-agreement reuse: PIN token + hmac-secret-mc MC")

    # getPINRetries with protocol 1 (libfido2 hardcodes it).
    resp = ctap.client_pin(1, ClientPin.CMD.GET_PIN_RETRIES)
    assert resp[3] == 8, resp
    print("PASS getPINRetries protocol 1 (libfido2 -I)")

    # largeBlobKey extension + authenticatorLargeBlobs read/write.
    att_lb = mc_with_token(USER2, b"mc-lb",
                           extensions={"largeBlobKey": True})
    lbk = att_lb.large_blob_key
    assert lbk is not None and len(lbk) == 32
    cred_lb = att_lb.auth_data.credential_data
    a = ctap.get_assertion(
        RP["id"], cdh(b"ga-lb"),
        [{"type": "public-key", "id": cred_lb.credential_id}],
        extensions={"largeBlobKey": True})
    assert a.large_blob_key == lbk
    lb_token = pin.get_pin_token("5678", PERM.LARGE_BLOB_WRITE)
    blobs = LargeBlobs(ctap, protocol, lb_token)
    assert blobs.get_blob(lbk) is None
    blobs.put_blob(lbk, b"hello large blob" * 10)
    assert blobs.get_blob(lbk) == b"hello large blob" * 10
    blobs.put_blob(lbk, None)
    assert blobs.get_blob(lbk) is None
    print("PASS largeBlobKey + largeBlobs write/read/delete")

    # Credential management.
    cm_token = pin.get_pin_token("5678", PERM.CREDENTIAL_MGMT)
    cm = CredentialManagement(ctap, protocol, cm_token)
    meta = cm.get_metadata()
    existing = meta[CredentialManagement.RESULT.EXISTING_CRED_COUNT]
    remaining = meta[CredentialManagement.RESULT.MAX_REMAINING_COUNT]
    assert existing >= 3 and existing + remaining == 32, meta
    rps = cm.enumerate_rps()
    assert any(r[CredentialManagement.RESULT.RP]["id"] == RP["id"]
               for r in rps), rps
    creds = cm.enumerate_creds(hashlib.sha256(RP["id"].encode()).digest())
    cred_ids = {c[CredentialManagement.RESULT.CREDENTIAL_ID]["id"]
                for c in creds}
    assert cred_cp2.credential_id in cred_ids
    cp2_entry = next(c for c in creds
                     if c[CredentialManagement.RESULT.CREDENTIAL_ID]["id"]
                     == cred_cp2.credential_id)
    assert cp2_entry[CredentialManagement.RESULT.CRED_PROTECT] == 2
    assert len(cp2_entry[CredentialManagement.RESULT.LARGE_BLOB_KEY]) == 32
    cm.update_user_info(
        {"type": "public-key", "id": cred_cp2.credential_id},
        {"id": USER3["id"], "name": "vel3-renamed",
         "displayName": "Vel Three Renamed"})
    creds = cm.enumerate_creds(hashlib.sha256(RP["id"].encode()).digest())
    renamed = next(c for c in creds
                   if c[CredentialManagement.RESULT.CREDENTIAL_ID]["id"]
                   == cred_cp2.credential_id)
    assert renamed[CredentialManagement.RESULT.USER]["name"] == \
        "vel3-renamed"
    cm.delete_cred({"type": "public-key", "id": cred_cp2.credential_id})
    creds = cm.enumerate_creds(hashlib.sha256(RP["id"].encode()).digest())
    assert cred_cp2.credential_id not in {
        c[CredentialManagement.RESULT.CREDENTIAL_ID]["id"] for c in creds}
    expect_error(
        0x2e,
        lambda: ctap.get_assertion(
            RP["id"], cdh(b"ga-deleted"),
            [{"type": "public-key", "id": cred_cp2.credential_id}]),
        "deleted credential unusable")
    # Wrong-permission token and missing token are refused.
    bad_cm = CredentialManagement(ctap, protocol, mc_token())
    expect_error(0x40, bad_cm.get_metadata,
                 "credMgmt with mc/ga-only token")
    expect_error(0x36, lambda: ctap.credential_mgmt(0x01),
                 "credMgmt without pinUvAuthParam")
    print("PASS credential management (metadata/enumerate/update/delete)")

    # Options validation + list limits.
    expect_error(0x2c, lambda: ctap.make_credential(
        cdh(b"mc-up-opt"), RP, USER, PARAMS, options={"up": True}),
        "MC with up option")
    expect_error(0x2c, lambda: ctap.get_assertion(
        RP["id"], cdh(b"ga-rk-opt"), options={"rk": True}),
        "GA with rk option")
    big_list = [{"type": "public-key", "id": bytes([i]) * 32}
                for i in range(9)]
    expect_error(0x15, lambda: ctap.get_assertion(
        RP["id"], cdh(b"ga-biglist"), big_list),
        "allowList over maxCredentialCountInList")
    print("PASS options validation + list limits")

    # authenticatorConfig: setMinPINLength + minPinLength extension +
    # forcePINChange. Current PIN "5678" is shorter than the new floor.
    acfg_token = pin.get_pin_token("5678", PERM.AUTHENTICATOR_CFG)
    config = Config(ctap, protocol, acfg_token)
    expect_error(0x2b, lambda: ctap.config(0x01),
                 "enableEnterpriseAttestation unsupported")
    config.set_min_pin_length(6, rp_ids=[RP["id"]])
    info = ctap.get_info()
    assert info.min_pin_length == 6, info.min_pin_length
    assert info.force_pin_change is True
    expect_error(0x37, lambda: pin.get_pin_token("5678"),
                 "token issuance blocked by forcePINChange")
    expect_error(0x37, lambda: pin.change_pin("5678", "12345"),
                 "changePIN below minPINLength")
    pin.change_pin("5678", "567890")
    info = ctap.get_info()
    assert info.force_pin_change is False
    att_mp = mc_with_token(USER2, b"mc-minpin", pin_str="567890",
                           extensions={"minPinLength": True})
    assert att_mp.auth_data.extensions["minPinLength"] == 6
    other_rp = {"id": "other.example", "name": "Other"}
    att_mp2 = mc_with_token(USER2, b"mc-minpin-other", pin_str="567890",
                            rp=other_rp,
                            extensions={"minPinLength": True})
    assert not (att_mp2.auth_data.extensions or {}).get("minPinLength")
    print("PASS setMinPINLength + minPinLength ext + forcePINChange")

    # alwaysUv toggle.
    acfg_token = pin.get_pin_token("567890", PERM.AUTHENTICATOR_CFG)
    config = Config(ctap, protocol, acfg_token)
    config.toggle_always_uv()
    assert ctap.get_info().options["alwaysUv"] is True
    expect_error(
        0x36,
        lambda: ctap.get_assertion(
            RP["id"], cdh(b"ga-alwaysuv"),
            [{"type": "public-key", "id": cred.credential_id}]),
        "GA without UV under alwaysUv")
    expect_error(
        0x36,
        lambda: ctap.make_credential(cdh(b"mc-alwaysuv"), RP, USER2,
                                     PARAMS),
        "MC without UV under alwaysUv")
    # Silent preflight (up=false, no uv requested) under alwaysUv must
    # still succeed without a token: no UP/UV flags, no user
    # name/displayName, no largeBlobKey, and GetNextAssertion keeps
    # up=false for the remaining credentials.
    first = ctap.get_assertion(RP["id"], cdh(b"ga-alwaysuv-preflight"),
                               options={"up": False},
                               extensions={"largeBlobKey": True})
    pending = [first]
    for _ in range((first.number_of_credentials or 1) - 1):
        pending.append(ctap.get_next_assertion())
    for a_pre in pending:
        assert not (a_pre.auth_data.flags & 0x01), "preflight UP flag"
        assert not (a_pre.auth_data.flags & 0x04), "preflight UV flag"
        assert a_pre.large_blob_key is None, "LBK leaked on silent GA"
        assert "name" not in (a_pre.user or {}), a_pre.user
        assert "displayName" not in (a_pre.user or {}), a_pre.user
    print("PASS alwaysUv silent preflight (no token, no name/LBK leak)")
    a = ga_with_token(b"ga-alwaysuv-uv", pin_str="567890",
                      allow=[{"type": "public-key",
                              "id": cred.credential_id}])
    assert a.auth_data.flags & 0x04
    acfg_token = pin.get_pin_token("567890", PERM.AUTHENTICATOR_CFG)
    Config(ctap, protocol, acfg_token).toggle_always_uv()
    assert ctap.get_info().options["alwaysUv"] is False
    print("PASS alwaysUv toggle + enforcement")

    # Reset wipes PIN + credentials.
    ctap.reset()
    info = ctap.get_info()
    assert info.options["clientPin"] is False
    expect_error(0x2e, lambda: ctap.get_assertion(RP["id"], cdh(b"ga-none")),
                 "no credentials after reset")
    print("PASS Reset wipes PIN and credentials")
    print("\nALL TESTS PASSED")


if __name__ == "__main__":
    main()
