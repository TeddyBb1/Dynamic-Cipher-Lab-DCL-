#!/usr/bin/env python3
"""Independent reference of the `.dcl` container, format version 1 (docs/crypto/DCL_CONTAINER_SPECIFICATION.md).

Written from the specification only. HKDF and the DCL-128 CBC layer come from the existing Python oracles; the
`cryptography` package supplies AES-256-GCM and ChaCha20-Poly1305 and nothing else.

  python -I dcl_container_reference.py                              self-test
  python -I dcl_container_reference.py --write FILE | --check FILE  test vectors (byte for byte)
  python -I dcl_container_reference.py encrypt KEYFILE IN OUT --mode 1|2 --aead 1|2
  python -I dcl_container_reference.py decrypt KEYFILE IN OUT
  python -I dcl_container_reference.py --fuzz-cases SEED COUNT FILE header parser corpus (JSON lines)

KEYFILE holds exactly 32 raw bytes. Exit codes: 0 ok, 1 self-test or check failure, 2 usage, key or file error,
3 format rejected, 4 decryption failed.
"""
import argparse
import collections
import hashlib
import json
import os
import random
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dcl_engine_oracle as engine  # noqa: E402
import dcl_keyschedule_oracle as ks  # noqa: E402
from cryptography.exceptions import InvalidTag  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305  # noqa: E402

HEADER = 96
TAG = 16
MAX_PLAINTEXT = 67_108_864
MAX_PAYLOAD = {1: 67_108_864, 2: 67_108_880}
GENERATOR = {1: 0, 2: 4}
LAYOUT = struct.Struct(">4sHBBBBH32s12s32sQ")
assert LAYOUT.size == HEADER
REASONS = ("TooShort", "Magic", "Version", "Mode", "AeadId", "KeyScheduleVersion", "Flags", "GeneratorVersion",
           "Seed", "PayloadLength", "TotalLength")
Header = collections.namedtuple(
    "Header", "magic version mode aead_id key_schedule flags generator salt nonce seed payload_length")


class FormatRejected(Exception):
    def __init__(self, reason):
        assert reason in REASONS
        super().__init__(reason)
        self.reason = reason


class DecryptionFailed(Exception):
    def __init__(self):
        super().__init__("decryption failed")


def parse(header_bytes, total_length):
    """Section 3 checks in order. header_bytes: leading bytes of the container (anything after 96 is ignored)."""
    if total_length < HEADER or len(header_bytes) < HEADER:
        raise FormatRejected("TooShort")
    h = Header(*LAYOUT.unpack(bytes(header_bytes[:HEADER])))
    if h.magic != b"DCLC":
        raise FormatRejected("Magic")
    if h.version != 1:
        raise FormatRejected("Version")
    if h.mode not in (1, 2):
        raise FormatRejected("Mode")
    if h.aead_id not in (1, 2):
        raise FormatRejected("AeadId")
    if h.key_schedule != 1:
        raise FormatRejected("KeyScheduleVersion")
    if h.flags != 0:
        raise FormatRejected("Flags")
    if h.generator != GENERATOR[h.mode]:
        raise FormatRejected("GeneratorVersion")
    if h.mode == 1 and h.seed != bytes(32):
        raise FormatRejected("Seed")
    if h.payload_length > MAX_PAYLOAD[h.mode]:
        raise FormatRejected("PayloadLength")
    if h.mode == 2 and (h.payload_length < 16 or h.payload_length % 16):
        raise FormatRejected("PayloadLength")
    if total_length != HEADER + h.payload_length + TAG:
        raise FormatRejected("TotalLength")
    return h


def _aead(aead_id, key):
    return ChaCha20Poly1305(key) if aead_id == 2 else AESGCM(key)


def build_header(mode, aead_id, salt, nonce, seed, payload_length):
    return LAYOUT.pack(b"DCLC", 1, mode, aead_id, 1, 0, GENERATOR[mode], salt, nonce, seed, payload_length)


def encode(mk, plaintext, mode, aead_id, salt, nonce, seed):
    """seed: 32 bytes in mode 2; None or 32 zero bytes in mode 1."""
    if mode not in (1, 2) or aead_id not in (1, 2):
        raise ValueError("mode or AEAD id")
    if mode == 1 and seed is None:
        seed = bytes(32)
    if (len(mk), len(salt), len(nonce), len(seed)) != (32, 32, 12, 32):
        raise ValueError("field length")
    if mode == 1 and bytes(seed) != bytes(32):
        raise ValueError("the seed must be zero in mode 1")
    if len(plaintext) > MAX_PLAINTEXT:
        raise ValueError("plaintext too long")
    payload = bytes(plaintext) if mode == 1 else engine.cbc_encrypt(mk, salt, seed, plaintext)
    header = build_header(mode, aead_id, salt, nonce, seed, len(payload))
    key = ks.derive_aead_key(mk, salt, mode, aead_id)
    return header + _aead(aead_id, key).encrypt(bytes(nonce), payload, header)


def decode(mk, container):
    if len(mk) != 32:
        raise ValueError("the master key must be 32 bytes")
    header = bytes(container[:HEADER])
    h = parse(header, len(container))
    key = ks.derive_aead_key(mk, h.salt, h.mode, h.aead_id)
    try:
        payload = _aead(h.aead_id, key).decrypt(h.nonce, bytes(container[HEADER:]), header)
    except InvalidTag:
        raise DecryptionFailed() from None
    if h.mode == 1:
        return payload
    try:
        plaintext = engine.cbc_decrypt(mk, h.salt, h.seed, payload)
    except engine.PaddingError:
        raise DecryptionFailed() from None
    if len(plaintext) > MAX_PLAINTEXT:  # maximum P with a pad below 16; section 7 limits the plaintext
        raise DecryptionFailed()
    return plaintext


def outcome(mk, container):
    try:
        decode(mk, container)
        return "ok"
    except FormatRejected as e:
        return e.reason
    except DecryptionFailed:
        return "DecryptionFailed"


# ---------------------------------------------------------------- vectors

MK = bytes(range(32))
SALT = bytes(range(0x80, 0xA0))
NONCE = bytes(range(0xA0, 0xAC))
SEED = bytes(range(32))
LENGTHS = (0, 1, 15, 16, 17, 33, 100)
MODE_NAME = {1: "mode1", 2: "mode2"}
AEAD_NAME = {1: "aes256gcm", 2: "chacha20poly1305"}

DESCRIPTION = (
    "Test vectors of the .dcl container, format version 1 (docs/crypto/DCL_CONTAINER_SPECIFICATION.md). "
    "Produced by tools/research/dcl_container_reference.py: '--write FILE' generates this file, '--check FILE' "
    "regenerates it and compares byte for byte. All values are synthetic. "
    "mk, salt, nonce, seed: hex inputs of every case; in mode 1 the seed is not used and the header field is zero. "
    "plaintext_rule: the plaintext of every valid case. "
    "valid: name, mode (1 AEAD only, 2 DCL-128 CBC inside the AEAD), aead_id (1 AES-256-GCM, 2 ChaCha20-Poly1305), "
    "plaintext_length, payload_length (header field P), container (hex of the whole file), sha256 (of the container "
    "bytes). Encoding must give exactly container; decoding must give the plaintext. "
    "invalid: name, container (hex of the whole file), expected (a reject reason of section 3, or DecryptionFailed) "
    "when decoded with mk. Names that start with 'sealed_' carry a tag computed over the altered header, with K_A "
    "derived from its mode and AEAD id bytes (AES-256-GCM for an unknown id), so only the header check can reject "
    "them; the other cases alter a valid container after sealing.")

OFFSET = dict(magic=(0, 4), version=(4, 2), mode=(6, 1), aead_id=(7, 1), key_schedule=(8, 1), flags=(9, 1),
              generator=(10, 2), salt=(12, 32), nonce=(44, 12), seed=(56, 32), payload_length=(88, 8))


def _set(data, **fields):
    """Copy of data with header fields replaced (integers are big-endian)."""
    b = bytearray(data)
    for name, value in fields.items():
        off, size = OFFSET[name]
        b[off:off + size] = value if isinstance(value, bytes) else value.to_bytes(size, "big")
    return bytes(b)


def _flip(data, offset, mask=1):
    b = bytearray(data)
    b[offset] ^= mask
    return bytes(b)


def _seal_raw(header, payload):
    """Seals payload under ANY header, valid or not. For negative vectors only."""
    key = ks.hkdf(header[12:44], MK, ks.L_AEAD + header[6:8], 32)
    return header + _aead(header[7], key).encrypt(header[44:56], payload, header)


def valid_vectors():
    out = []
    for mode in (1, 2):
        for aead in (1, 2):
            for n in LENGTHS:
                c = encode(MK, engine.plaintext(n), mode, aead, SALT, NONCE, SEED if mode == 2 else None)
                out.append(dict(name=f"{MODE_NAME[mode]}_{AEAD_NAME[aead]}_{n}", mode=mode, aead_id=aead,
                                plaintext_length=n, payload_length=len(c) - HEADER - TAG, container=c.hex(),
                                sha256=hashlib.sha256(c).hexdigest()))
    return out


def invalid_vectors():
    out = []

    def add(name, container, expected):
        out.append(dict(name=name, container=container.hex(), expected=expected))

    c1 = encode(MK, engine.plaintext(33), 1, 1, SALT, NONCE, None)
    c1c = encode(MK, engine.plaintext(33), 1, 2, SALT, NONCE, None)
    c1b = encode(MK, engine.plaintext(16), 1, 1, SALT, NONCE, None)
    c2 = encode(MK, engine.plaintext(33), 2, 1, SALT, NONCE, SEED)
    c2c = encode(MK, engine.plaintext(33), 2, 2, SALT, NONCE, SEED)
    base = {1: c1, 2: c2}
    payload = {1: engine.plaintext(33), 2: engine.cbc_encrypt(MK, SALT, SEED, engine.plaintext(33))}

    def sealed(name, expected, of=1, body=None, **fields):
        body = payload[of] if body is None else body
        add("sealed_" + name, _seal_raw(_set(base[of][:HEADER], **fields), body), expected)

    # header field rules
    sealed("legacy_magic_DCLX", "Magic", magic=b"DCLX")
    sealed("magic_lowercase", "Magic", magic=b"dclc")
    for v in (0, 2, 0x0100, 0xFFFF):
        sealed(f"version_{v:04x}", "Version", version=v)
    for v in (0, 3, 0xFF):
        sealed(f"mode_{v:02x}", "Mode", mode=v)
        sealed(f"aead_id_{v:02x}", "AeadId", aead_id=v)
    for v in (0, 2):
        sealed(f"key_schedule_{v:02x}", "KeyScheduleVersion", key_schedule=v)
    for v in (1, 0x80):
        sealed(f"flags_{v:02x}", "Flags", flags=v)
    for v in (0, 1, 2, 3, 5, 0x0400):
        sealed(f"mode2_generator_{v:04x}", "GeneratorVersion", of=2, generator=v)
    sealed("mode1_generator_0004", "GeneratorVersion", generator=4)
    sealed("mode1_seed_first_byte", "Seed", seed=b"\x01" + bytes(31))
    sealed("mode1_seed_last_byte", "Seed", seed=bytes(31) + b"\x01")

    # payload length and total length
    sealed("mode2_payload_length_0", "PayloadLength", of=2, body=b"", payload_length=0)
    sealed("mode2_payload_length_15", "PayloadLength", of=2, body=payload[2][:15], payload_length=15)
    sealed("mode2_payload_length_17", "PayloadLength", of=2, body=payload[2][:17], payload_length=17)
    sealed("mode1_payload_length_cap_plus_1", "PayloadLength", payload_length=MAX_PAYLOAD[1] + 1)
    sealed("mode2_payload_length_cap_plus_16", "PayloadLength", of=2, payload_length=MAX_PAYLOAD[2] + 16)
    sealed("mode1_payload_length_2pow32_plus_33", "PayloadLength", payload_length=2**32 + 33)
    sealed("mode2_payload_length_2pow32_plus_48", "PayloadLength", of=2, payload_length=2**32 + 48)
    sealed("mode1_payload_length_2pow63", "PayloadLength", payload_length=2**63)
    sealed("mode1_payload_length_2pow64_minus_1", "PayloadLength", payload_length=2**64 - 1)
    sealed("mode2_payload_length_2pow64_minus_16", "PayloadLength", of=2, payload_length=2**64 - 16)
    sealed("mode1_payload_length_cap_on_small_file", "TotalLength", payload_length=MAX_PAYLOAD[1])
    sealed("mode2_payload_length_cap_on_small_file", "TotalLength", of=2, payload_length=MAX_PAYLOAD[2])
    sealed("mode1_payload_length_minus_1", "TotalLength", payload_length=32)
    sealed("mode1_payload_length_plus_1", "TotalLength", payload_length=34)
    sealed("mode2_payload_length_plus_16", "TotalLength", of=2, payload_length=64)

    # structure
    for n in (0, 95):
        add(f"truncated_to_{n}", c1[:n], "TooShort")
    for n in (96, 111):
        add(f"truncated_to_{n}", c1[:n], "TotalLength")
    add("last_byte_missing", c1[:-1], "TotalLength")
    add("trailing_byte", c1 + b"\x00", "TotalLength")
    add("mode2_trailing_byte", c2 + b"\x00", "TotalLength")
    add("two_containers", c1 + c1, "TotalLength")
    add("duplicated_header", c1[:HEADER] + c1, "TotalLength")
    add("salt_duplicated_inside_header", c1[:44] + c1[12:44] + c1[44:], "Seed")

    # valid field values that do not belong to the sealed container
    add("mode1_aead_id_1_to_2", _set(c1, aead_id=2), "DecryptionFailed")
    add("mode1_aead_id_2_to_1", _set(c1c, aead_id=1), "DecryptionFailed")
    add("mode2_aead_id_1_to_2", _set(c2, aead_id=2), "DecryptionFailed")
    add("mode_1_to_2", _set(c1, mode=2), "GeneratorVersion")  # checked before the payload length
    add("mode_2_to_1", _set(c2, mode=1), "GeneratorVersion")  # checked before the seed
    add("mode_1_to_2_with_generator", _set(c1b, mode=2, generator=4), "DecryptionFailed")
    add("mode_2_to_1_with_generator_and_seed", _set(c2, mode=1, generator=0, seed=bytes(32)), "DecryptionFailed")
    for label, c in (("mode1", c1), ("mode1_chacha", c1c), ("mode2", c2), ("mode2_chacha", c2c)):
        add(f"{label}_salt_modified", _flip(c, 12), "DecryptionFailed")
        add(f"{label}_nonce_modified", _flip(c, 55, 0x80), "DecryptionFailed")
        if label.startswith("mode2"):
            add(f"{label}_seed_modified", _flip(c, 56), "DecryptionFailed")
        add(f"{label}_ciphertext_modified", _flip(c, HEADER), "DecryptionFailed")
        add(f"{label}_tag_first_byte_modified", _flip(c, len(c) - TAG), "DecryptionFailed")
        add(f"{label}_tag_last_byte_modified", _flip(c, len(c) - 1, 0x80), "DecryptionFailed")

    # the tag is valid but the inner PKCS#7 padding is not
    for label, block in (("00", bytes(16)), ("11", bytes(15) + b"\x11"), ("mixed", bytes(14) + b"\x01\x02")):
        body = engine.cbc_encrypt(MK, SALT, SEED, block)[:16]
        sealed(f"mode2_inner_padding_{label}", "DecryptionFailed", of=2, body=body, payload_length=16)
    return out


def vector_bytes():
    doc = dict(description=DESCRIPTION, mk=MK.hex(), salt=SALT.hex(), nonce=NONCE.hex(), seed=SEED.hex(),
               plaintext_rule="byte i of the plaintext is i mod 251", valid=valid_vectors(),
               invalid=invalid_vectors())
    return (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode("ascii")


# ---------------------------------------------------------------- fuzz corpus

BOUNDARY = [0, 1, 15, 16, 17, 32] + [c + d for c in MAX_PAYLOAD.values() for d in (-1, 0, 1, 15, 16)] + [
    2**31 - 1, 2**31, 2**31 + 1, 2**32 - 1, 2**32, 2**32 + 1, 2**63, 2**64 - 1]
BYTES = (0, 1, 2, 3, 4, 5, 0x7F, 0x80, 0xFE, 0xFF)
FIELDS = list(OFFSET)
MAX_TOTAL = 2**63 - 1


def _mutate(rng, b):
    kind = rng.choices(("flip", "field", "byte", "swap", "truncate", "insert", "random", "legacy"),
                       (30, 34, 8, 8, 7, 6, 1, 2))[0]
    if kind == "random":
        b[:] = rng.randbytes(HEADER)
    elif kind == "legacy":
        b[0:4] = b"DCLX"
    elif kind == "truncate":
        del b[rng.choice((0, 1, 4, 6, 12, 44, 56, 88, 94, 95, rng.randrange(97))):]
    elif kind == "insert":
        at = rng.choice([off for off, _ in OFFSET.values()] + [HEADER, rng.randrange(HEADER + 1)])
        b[at:at] = rng.choice((b"\x00", b"\xff", rng.randbytes(rng.randint(1, 20)), bytes(b[:HEADER])))
    elif not b:
        return
    elif kind == "byte":
        b[rng.randrange(len(b))] = rng.choice(BYTES)
    elif kind == "swap":
        (o1, s1), (o2, s2) = (OFFSET[f] for f in rng.sample(FIELDS, 2))
        n = min(s1, s2)
        if max(o1, o2) + n <= len(b):
            b[o1:o1 + n], b[o2:o2 + n] = b[o2:o2 + n], b[o1:o1 + n]
    else:
        off, size = OFFSET[rng.choice(FIELDS)]
        if off + size > len(b):
            return
        if kind == "flip":
            b[off + rng.randrange(size)] ^= 1 << rng.randrange(8)
        elif off == 88:
            b[off:off + 8] = rng.choice(BOUNDARY).to_bytes(8, "big")
        elif size <= 2:
            value = rng.choice(BYTES if size == 1 else BYTES + (0x0100, 0x0400, 0xFFFF))
            b[off:off + size] = value.to_bytes(size, "big")
        else:
            b[off:off + size] = rng.choice((bytes(size), b"\xff" * size, rng.randbytes(size)))


def fuzz_cases(seed, count):
    rng = random.Random(seed)
    for _ in range(count):
        mode = rng.choice((1, 2))
        if rng.random() < 0.6:  # a length that the mode accepts
            n = rng.choice((0, 1, 15, 16, 17, 32, MAX_PAYLOAD[1] - 1, MAX_PAYLOAD[1]) if mode == 1 else
                           (16, 32, MAX_PAYLOAD[1], MAX_PAYLOAD[2]))
        else:
            n = rng.choice(BOUNDARY)
        b = bytearray(build_header(mode, rng.choice((1, 2)), rng.randbytes(32), rng.randbytes(12),
                                   rng.randbytes(32) if mode == 2 else bytes(32), n))
        for _ in range(rng.choices((0, 1, 2, 3, 4), (30, 38, 14, 10, 8))[0]):
            _mutate(rng, b)
        # the total that fits the length field now present, or the original one
        if len(b) >= HEADER and rng.random() < 0.8:
            n = int.from_bytes(b[88:96], "big")
        right = HEADER + n + TAG
        pick = rng.random()
        if pick < 0.78:
            t = right
        elif pick < 0.90:
            t = right + rng.choice((-112, -96, -17, -16, -15, -1, 1, 15, 16, 17, 96, 112))
        elif pick < 0.94:  # what 32-bit or 64-bit wrap-around would give
            t = rng.choice((right % 2**32, right % 2**64, n, right + 2**32))
        else:
            t = rng.choice((0, 1, 95, 96, 111, 112, len(b), right + 2**31, 2**62, MAX_TOTAL, rng.randrange(2**63)))
        t = min(max(t, 0), MAX_TOTAL)
        try:
            parse(b, t)
            r = "ok"
        except FormatRejected as e:
            r = e.reason
        yield dict(h=b.hex(), t=t, r=r)


def write_fuzz(seed, count, path):
    hist = collections.Counter()
    with open(path, "w", encoding="ascii", newline="\n") as f:
        for case in fuzz_cases(seed, count):
            hist[case["r"]] += 1
            f.write(json.dumps(case, separators=(",", ":")) + "\n")
    for r in REASONS + ("ok",):
        print(f"{r:20s} {hist[r]:8d} {100 * hist[r] / max(count, 1):6.2f}%")


# ---------------------------------------------------------------- self-test and CLI

def selftest():
    def check(condition, what):  # not `assert`, so -O cannot disable it
        if not condition:
            raise AssertionError(what)

    ks.check_rfc5869()
    valid, invalid = valid_vectors(), invalid_vectors()
    for v in valid:
        c = bytes.fromhex(v["container"])
        check(decode(MK, c) == engine.plaintext(v["plaintext_length"]), v["name"])
        check(outcome(b"\x01" + MK[1:], c) == "DecryptionFailed", v["name"] + " wrong key")
    for v in invalid:
        got = outcome(MK, bytes.fromhex(v["container"]))
        check(got == v["expected"], f"{v['name']}: {got}, expected {v['expected']}")
    check(set(REASONS) | {"DecryptionFailed"} == {v["expected"] for v in invalid}, "reason coverage")
    names = [v["name"] for v in valid + invalid]
    check(len(set(names)) == len(names), "duplicate names")
    check(len({v["container"] for v in invalid}) == len(invalid), "duplicate invalid containers")
    # every single-bit change of a whole container is refused
    flips = 0
    for mode, seed in ((1, None), (2, SEED)):
        c = encode(MK, b"x", mode, 1, SALT, NONCE, seed)
        for bit in range(8 * len(c)):
            check(outcome(MK, _flip(c, bit // 8, 1 << bit % 8)) != "ok", f"mode {mode} bit {bit}")
            flips += 1
    # length limits, header only
    for mode, n, want in ((1, MAX_PAYLOAD[1], "ok"), (1, MAX_PAYLOAD[1] + 1, "PayloadLength"),
                          (2, MAX_PAYLOAD[2], "ok"), (2, MAX_PAYLOAD[2] + 16, "PayloadLength")):
        h = build_header(mode, 1, SALT, NONCE, bytes(32) if mode == 1 else SEED, n)
        try:
            parse(h, n + 112)
            got = "ok"
        except FormatRejected as e:
            got = e.reason
        check(got == want, f"limit {mode} {n}")
    check(decode(MK, encode(MK, b"abc", 2, 2, SALT, NONCE, bytes(32))) == b"abc", "zero seed in mode 2")
    print(f"selftest ok: {len(valid)} valid, {len(invalid)} invalid vectors, {flips} single-bit changes refused")


def _write_new(path, data):
    with open(path, "xb") as f:  # never overwrites
        f.write(data)


def _file_command(argv):
    ap = argparse.ArgumentParser(prog="dcl_container_reference.py")
    ap.add_argument("command", choices=("encrypt", "decrypt"))
    for name in ("keyfile", "input", "output"):
        ap.add_argument(name)
    ap.add_argument("--mode", type=int, choices=(1, 2))
    ap.add_argument("--aead", type=int, choices=(1, 2))
    a = ap.parse_args(argv)
    if a.command == "encrypt" and (a.mode is None or a.aead is None):
        ap.error("encrypt needs --mode and --aead")
    if a.command == "decrypt" and (a.mode is not None or a.aead is not None):
        ap.error("--mode and --aead are only for encrypt")
    try:
        with open(a.keyfile, "rb") as f:
            mk = f.read(33)
        if len(mk) != 32:
            raise ValueError("the key file must hold exactly 32 bytes")
        if os.path.lexists(a.output):
            raise FileExistsError("the output exists")
        with open(a.input, "rb") as f:
            if a.command == "encrypt":
                data = f.read(MAX_PLAINTEXT + 1)
                result = encode(mk, data, a.mode, a.aead, os.urandom(32), os.urandom(12),
                                os.urandom(32) if a.mode == 2 else None)
            else:
                header = f.read(HEADER)
                h = parse(header, os.fstat(f.fileno()).st_size)  # before the rest is read
                result = decode(mk, header + f.read(h.payload_length + TAG + 1))
        _write_new(a.output, result)
    except FormatRejected as e:
        print(f"format rejected: {e.reason}", file=sys.stderr)
        return 3
    except DecryptionFailed as e:
        print(e, file=sys.stderr)
        return 4
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


def main(argv):
    if not argv:
        try:
            selftest()
        except AssertionError as e:
            print(f"selftest FAILED: {e}", file=sys.stderr)
            return 1
        return 0
    if argv[0] in ("encrypt", "decrypt"):
        return _file_command(argv)
    if argv[0] == "--write" and len(argv) == 2:
        data = vector_bytes()
        with open(argv[1], "wb") as f:
            f.write(data)
        print(f"written: {len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}")
        return 0
    if argv[0] == "--check" and len(argv) == 2:
        with open(argv[1], "rb") as f:
            same = f.read() == vector_bytes()
        print("check ok: identical" if same else "check FAILED: the file differs")
        return 0 if same else 1
    if argv[0] == "--fuzz-cases" and len(argv) == 4:
        write_fuzz(int(argv[1]), int(argv[2]), argv[3])
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
