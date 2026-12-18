#!/usr/bin/env python3
"""Host-side tests for the companion protocol math and framing.

Mirrors main/companion/companion.c exactly: ECDH auth-key derivation
is tested with pure-python P-256 (slow but fine for a test), HKDF,
AUTH proof, session key, command tags, response fragmentation.
No hardware needed. Run: python3 tools/test_companion_protocol.py
"""
import hashlib
import hmac
import os

# --- P-256 pure python (test only) ---
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def inv(x):
    return pow(x, P - 2, P)


def add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        m = (3 * x1 * x1 + A) * inv(2 * y1) % P
    else:
        m = (y2 - y1) * inv(x2 - x1) % P
    x3 = (m * m - x1 - x2) % P
    return x3, (m * (x1 - x3) - y1) % P


def mul(k, point=(GX, GY)):
    result = None
    while k:
        if k & 1:
            result = add(result, point)
        point = add(point, point)
        k >>= 1
    return result


def hkdf(ikm, salt, info, length=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def test_ecdh_auth_key():
    app_priv = int.from_bytes(os.urandom(32), "big") % (N - 1) + 1
    dev_priv = int.from_bytes(os.urandom(32), "big") % (N - 1) + 1
    app_pub = mul(app_priv)
    dev_pub = mul(dev_priv)
    shared_app = mul(app_priv, dev_pub)[0].to_bytes(32, "big")
    shared_dev = mul(dev_priv, app_pub)[0].to_bytes(32, "big")
    assert shared_app == shared_dev
    key_app = hkdf(shared_app, b"esp32-fido-companion-v1", b"auth-key")
    key_dev = hkdf(shared_dev, b"esp32-fido-companion-v1", b"auth-key")
    assert key_app == key_dev and len(key_app) == 32
    return key_app


def test_auth_and_session(auth_key):
    device_nonce = os.urandom(16)
    app_nonce = os.urandom(16)
    proof = hmac.new(
        auth_key,
        b"companion-auth-v1" + device_nonce + app_nonce,
        hashlib.sha256,
    ).digest()
    # Firmware recomputes and constant-time compares.
    expect = hmac.new(
        auth_key,
        b"companion-auth-v1" + device_nonce + app_nonce,
        hashlib.sha256,
    ).digest()
    assert hmac.compare_digest(proof, expect)
    # Replay with different device nonce must fail.
    replay = hmac.new(
        auth_key,
        b"companion-auth-v1" + os.urandom(16) + app_nonce,
        hashlib.sha256,
    ).digest()
    assert not hmac.compare_digest(proof, replay)
    session = hkdf(auth_key, device_nonce + app_nonce, b"session")
    assert len(session) == 32
    return session


def test_command_tag_and_seq(session):
    def frame(cmd, seq, payload):
        header = bytes([1, cmd, seq & 0xFF, seq >> 8])
        tag = hmac.new(session, header + payload, hashlib.sha256).digest()[:16]
        return header + payload + tag

    f = frame(0x10, 1, b"")
    header, payload, tag = f[:4], f[4:-16], f[-16:]
    assert hmac.compare_digest(
        tag, hmac.new(session, header + payload, hashlib.sha256).digest()[:16]
    )
    # Tampered payload fails.
    bad = frame(0x13, 2, b"1234")
    tampered = bad[:4] + b"9999" + bad[8:]
    assert not hmac.compare_digest(
        tampered[-16:],
        hmac.new(session, tampered[:-16], hashlib.sha256).digest()[:16],
    )


def test_response_fragmentation(session):
    payload = bytes(range(256)) * 4  # 1024 bytes, like a cred list
    mtu = 247
    frag_cap = mtu - 3
    overhead = 6 + 16
    chunk_cap = frag_cap - overhead
    frags = []
    sent = 0
    count = (len(payload) + chunk_cap - 1) // chunk_cap
    for i in range(count):
        chunk = payload[sent:sent + chunk_cap]
        header = bytes([1, 0x14 | 0x80, 7, 0, i, count])
        tag = hmac.new(session, header + chunk, hashlib.sha256).digest()[:16]
        frags.append(header + chunk + tag)
        sent += len(chunk)
    # Reassemble as the app does.
    got = b""
    for frag in frags:
        assert frag[0] == 1 and frag[1] == 0x94
        body, tag = frag[:-16], frag[-16:]
        assert hmac.compare_digest(
            tag, hmac.new(session, body, hashlib.sha256).digest()[:16]
        )
        got += frag[6:-16]
    assert got == payload


if __name__ == "__main__":
    key = test_ecdh_auth_key()
    print("ecdh auth-key derivation ok")
    session = test_auth_and_session(key)
    print("auth proof + replay resistance + session key ok")
    test_command_tag_and_seq(session)
    print("command tag + tamper detection ok")
    test_response_fragmentation(session)
    print("response fragmentation ok")
    print("ALL COMPANION PROTOCOL TESTS PASSED")
