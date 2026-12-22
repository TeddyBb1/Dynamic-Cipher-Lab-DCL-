#!/usr/bin/env python3
"""Independent oracle for the DCLX M07 envelope (AEAD_SPECIFICATION.md), deterministic: salt, nonce, seed are inputs.

AES-256-GCM and ChaCha20-Poly1305 come from the `cryptography` package (primitives only); HKDF is the hand-written one.
Usage:
  python -I dcl_envelope_oracle.py                       self-test
  python -I dcl_envelope_oracle.py --write FILE.json     regenerate all M07 vectors
  python -I dcl_envelope_oracle.py --check FILE.json     regenerate and compare with FILE.json (exit 1 on difference)
Every function accepts `mut` (mutant name) for mutation tests only; mut=None is the specification.
"""
import hashlib
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dcl_keyschedule_oracle as ks  # noqa: E402
import dcl_engine_oracle as eng  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305  # noqa: E402
from cryptography.exceptions import InvalidTag  # noqa: E402

MAGIC = b"DCLX"
HEADER_LEN = 90
TAG_LEN = 16
MAX_PLAINTEXT = 64 * 1024 * 1024


class EnvelopeFormatError(Exception):
    pass


class DecryptionFailed(Exception):
    pass


def build_header(mode, aead_id, salt, nonce, seed, payload_len, mut=None):
    gen = 4 if mode == 2 else 0
    if mode == 1:
        seed = bytes(32)
    h = (MAGIC + bytes([0, mode, aead_id, 0]) + struct.pack(">H", gen) + salt + nonce + seed
         + struct.pack(">I", payload_len))
    assert len(h) == HEADER_LEN
    return h


def _aad(header, mut):
    if mut == "aad_excl_mode_byte":
        return header[:5] + header[6:]
    if mut == "aad_excl_last_byte":
        return header[:-1]
    if mut == "aad_excl_first_byte":
        return header[1:]
    if mut == "aad_empty":
        return b""
    return header


def _aead(aead_id, key):
    return AESGCM(key) if aead_id == 1 else ChaCha20Poly1305(key)


def encrypt(mk, plaintext, mode, aead_id, salt, nonce, seed, mut=None):
    if len(mk) != 32 or len(salt) != 32 or len(nonce) != 12 or len(seed) != 32:
        raise ValueError("length")
    if mode not in (1, 2) or aead_id not in (1, 2) or len(plaintext) > MAX_PLAINTEXT:
        raise ValueError("argument")
    if mode == 1:
        payload = bytes(plaintext)
        seed = bytes(32)
    else:
        payload = eng.cbc_encrypt(mk, salt, seed, plaintext, mut)
    header = build_header(mode, aead_id, salt, nonce, seed, len(payload))
    k_a = ks.derive_aead_key(mk, salt, mode, aead_id, mut)
    return header + _aead(aead_id, k_a).encrypt(nonce, payload, _aad(header, mut))


def parse_header(env):
    """Bounded public parse (steps 1-2, default policy). Raises EnvelopeFormatError."""
    if len(env) < HEADER_LEN + TAG_LEN:
        raise EnvelopeFormatError("too short")
    if env[:4] != MAGIC:
        raise EnvelopeFormatError("magic")
    if env[4] != 0:
        raise EnvelopeFormatError("version")
    mode, aead_id, flags = env[5], env[6], env[7]
    if mode not in (1, 2):
        raise EnvelopeFormatError("mode")
    if aead_id not in (1, 2):
        raise EnvelopeFormatError("aeadId")
    if flags != 0:
        raise EnvelopeFormatError("flags")
    gen = struct.unpack(">H", env[8:10])[0]
    if gen != (4 if mode == 2 else 0):
        raise EnvelopeFormatError("generatorVersion")
    salt, nonce, seed = env[10:42], env[42:54], env[54:86]
    if mode == 1 and any(seed):
        raise EnvelopeFormatError("seed")
    p = struct.unpack(">I", env[86:90])[0]
    if mode == 1 and p > MAX_PLAINTEXT:
        raise EnvelopeFormatError("payloadLength")
    if mode == 2 and not (16 <= p <= MAX_PLAINTEXT + 16 and p % 16 == 0):
        raise EnvelopeFormatError("payloadLength")
    if len(env) != HEADER_LEN + p + TAG_LEN:
        raise EnvelopeFormatError("total length")
    return dict(mode=mode, aead_id=aead_id, salt=salt, nonce=nonce, seed=seed, payload_len=p)


def decrypt(mk, env, mut=None):
    """Returns plaintext. Raises EnvelopeFormatError (public structure) or DecryptionFailed (after key use)."""
    if len(mk) != 32:
        raise ValueError("master key length")
    env = bytes(env)
    h = parse_header(env)
    header = env[:HEADER_LEN]
    k_a = ks.derive_aead_key(mk, h["salt"], h["mode"], h["aead_id"], mut)
    try:
        payload = _aead(h["aead_id"], k_a).decrypt(h["nonce"], env[HEADER_LEN:], _aad(header, mut))
    except InvalidTag:
        raise DecryptionFailed("decryption failed") from None
    if h["mode"] == 1:
        return payload
    try:  # only after the tag verified
        return eng.cbc_decrypt(mk, h["salt"], h["seed"], payload)
    except Exception:
        raise DecryptionFailed("decryption failed") from None


MK = bytes(range(32))
SALT = bytes(range(0x80, 0xA0))
NONCE = bytes(range(0xA0, 0xAC))
SEED = bytes(range(32))
ENV_LENGTHS = (0, 33, 100)


def envelope_vectors():
    out = []
    for mode in (1, 2):
        for aead in (1, 2):
            for length in ENV_LENGTHS:
                pt = eng.plaintext(length)
                env = encrypt(MK, pt, mode, aead, SALT, NONCE, SEED)
                assert decrypt(MK, env) == pt
                out.append(dict(mode=mode, aead_id=aead, plaintext_length=length, payload_length=len(env) - 106,
                                total_length=len(env), envelope=env.hex(), sha256=hashlib.sha256(env).hexdigest()))
    return out


DESCRIPTION = """DCL M07 frozen vectors, generated by tools/research/dcl_envelope_oracle.py (independent Python oracle, no C# code). All binary values are lowercase hex strings. Reproduce: python -I tools/research/dcl_envelope_oracle.py --write docs/crypto/data/m07_vectors.json ; verify: --check.
rfc5869: HKDF-SHA-256 Test Cases 1-3 of RFC 5869 (name; ikm, salt, info inputs; length = OKM length L; prk = Extract output; okm = Expand output).
keyschedule: KEY_SCHEDULE_SPECIFICATION.md section 3. Per entry: name; mk (32 bytes master key); salt (32 bytes); mode (1 or 2) and aead_id (1 or 2) as in the header, used only in k_a; n (number of round keys, 1..256); k_a = HKDF(salt, mk, 'DCL-128/v1/aead'||mode||aeadId, 32); k_t = HKDF(salt, mk, 'DCL-128/v1/transform', 32); round_keys = list of n hex strings of 16 bytes, K[k] = Expand(k_t, 'DCL-128/v1/roundkeys'||U16BE(k)||U16BE(n), 16); iv = Expand(k_t, 'DCL-128/v1/iv'||U16BE(n), 16). Entry research_5_2_n8 equals KEY_SCHEDULE_RESEARCH.md section 5.2 (k_t starts 0ff80b0b). Entries n255 and n256 exercise two-byte index/count (n=256 -> U16 0100; k=255 -> 00ff; k=256 does not exist because k<n<=256).
engine: ENCRYPTION_ENGINE_SPECIFICATION.md. Fixed mk and salt (hex, top level of the section), plaintext_rule = byte i of the plaintext is i mod 251, seeds = named 32-byte generator seeds (profile = Generator V4 of the seed, 8 XorRoundKey, round keys K[0..7] and IV from the key schedule with n=8 and k_t of mk/salt). Per vector: seed_name, seed, length (plaintext length), payload_length (padded CBC ciphertext length, = length + 16 - length%16), payload (hex of the CBC payload: PKCS#7 pad, C_i = E_K(P_i xor C_{i-1}), C_0 = IV), payload_sha256 (SHA-256 of payload bytes). Decrypt of payload returns the plaintext (checked by the generator).
envelope: AEAD_SPECIFICATION.md. Fixed mk, salt, nonce (12 bytes), seed (32 bytes; ignored and written as zero in mode 1), plaintext_rule as above. Per vector: mode, aead_id, plaintext_length, payload_length (P in the header), total_length (= 106 + P), envelope (full hex: 90-byte header || ciphertext || 16-byte tag; AAD = the 90 header bytes), sha256 (SHA-256 of the envelope bytes). Header layout: 'DCLX', version 00, mode, aeadId, flags 00, generatorVersion U16 (0004 in mode 2, 0000 in mode 1), salt 32, nonce 12, seed 32, payloadLength U32 BE.
envelope_rejections: lists the checks every decrypt must reject (header_byte_flips: every header offset 0..89 with XOR masks 01 and ff; truncation: every length 0..total-1; trailing_byte: one appended 00; tag_flip: each of the 16 tag bytes XOR 01; wrong_key: mk with first byte XOR 01) applied to every envelope vector; expected = all rejected; counts record how many cases the generator executed.
"""


def rejection_checks():
    """Runs every negative case on every envelope vector; returns counts. Asserts each raises."""
    counts = dict(header_byte_flips=0, truncations=0, trailing_byte=0, tag_flips=0, wrong_key=0, positive=0)
    wrong = bytes([MK[0] ^ 1]) + MK[1:]
    for v in envelope_vectors():
        env = bytes.fromhex(v["envelope"])
        assert decrypt(MK, env) == eng.plaintext(v["plaintext_length"])
        counts["positive"] += 1
        for off in range(HEADER_LEN):
            for mask in (0x01, 0xFF):
                b = bytearray(env)
                b[off] ^= mask
                _must_reject(MK, bytes(b))
                counts["header_byte_flips"] += 1
        for cut in range(len(env)):
            _must_reject(MK, env[:cut])
            counts["truncations"] += 1
        _must_reject(MK, env + b"\x00")
        counts["trailing_byte"] += 1
        for i in range(TAG_LEN):
            b = bytearray(env)
            b[-1 - i] ^= 0x01
            _must_reject(MK, bytes(b))
            counts["tag_flips"] += 1
        _must_reject(wrong, env)
        counts["wrong_key"] += 1
    return counts


def _must_reject(mk, env):
    try:
        decrypt(mk, env)
    except (EnvelopeFormatError, DecryptionFailed):
        return
    raise AssertionError("tampered envelope accepted")


def all_vectors():
    return dict(
        description=DESCRIPTION,
        rfc5869=ks.rfc_vectors(),
        keyschedule=ks.ks_vectors(),
        engine=dict(mk=eng.MK.hex(), salt=eng.SALT.hex(), plaintext_rule="byte i = i mod 251",
                    vectors=eng.engine_vectors()),
        envelope=dict(mk=MK.hex(), salt=SALT.hex(), nonce=NONCE.hex(), seed=SEED.hex(),
                      plaintext_rule="byte i = i mod 251", vectors=envelope_vectors()),
        envelope_rejections=dict(rejection_checks(), expected="all rejected; positive = plaintext returned"),
    )


def dump(obj):
    return json.dumps(obj, indent=1, sort_keys=True) + "\n"


def selftest():
    ks.selftest()
    eng.selftest()
    c = rejection_checks()
    print("selftest ok: envelope vectors", len(envelope_vectors()), "rejection cases", c)


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) == 2 and a[0] == "--write":
        with open(a[1], "w", newline="\n") as f:
            f.write(dump(all_vectors()))
        print("written", a[1])
    elif len(a) == 2 and a[0] == "--check":
        with open(a[1], newline="") as f:
            old = f.read()
        new = dump(all_vectors())
        if old != new:
            print("MISMATCH: regenerated vectors differ from", a[1])
            sys.exit(1)
        print("check ok: regenerated vectors identical to", a[1])
    elif not a:
        selftest()
    else:
        print(__doc__)
        sys.exit(2)
