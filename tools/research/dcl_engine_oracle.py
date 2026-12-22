#!/usr/bin/env python3
"""Independent oracle for the DCL-128 CBC engine (ENCRYPTION_ENGINE_SPECIFICATION.md).

Profile: dcl_generator_v4_oracle.generate_v4(seed) (profile generation only). Block function E_K = forward() of the v3/v4
oracle with subkeys K[0..n-1] concatenated (k-th XorRoundKey descriptor in profile order uses K[k]); D_K is the
inverse written here (DCL128_SPECIFICATION.md section 5, executed backwards) and checked against the library inverse.
Every function accepts `mut` (mutant name) for mutation tests only; mut=None is the specification.
"""
import functools
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dcl_generator_v4_oracle as v4  # noqa: E402
import dcl_generator_v3_oracle as v3  # noqa: E402
import dcl_keyschedule_oracle as ks  # noqa: E402

BLOCK = 16
MAX_PLAINTEXT = 64 * 1024 * 1024


class PaddingError(Exception):
    pass


@functools.lru_cache(maxsize=64)
def _profile(seed):
    return v4.generate_v4(seed)


def profile(seed):
    return _profile(bytes(seed))


def key_count(rounds):
    return sum(1 for r in rounds for t, _ in r if t == 5)


def _inv_sbox(p):
    inv = [0] * 256
    for x, y in enumerate(p):
        inv[y] = x
    return inv


def _mat_inverse(m):
    """4x4 matrix inverse over GF(2^8) (0x11B) by Gauss-Jordan; independent of dd.invert4."""
    a = [[m[4 * r + c] for c in range(4)] + [1 if r == c else 0 for c in range(4)] for r in range(4)]
    for col in range(4):
        piv = next(r for r in range(col, 4) if a[r][col])
        a[col], a[piv] = a[piv], a[col]
        iv = v3.ginv(a[col][col])
        a[col] = [v3.gmul(iv, x) for x in a[col]]
        for r in range(4):
            if r != col and a[r][col]:
                f = a[r][col]
                a[r] = [x ^ v3.gmul(f, y) for x, y in zip(a[r], a[col])]
    return [a[r][4 + c] for r in range(4) for c in range(4)]


def block_forward(rounds, block, subkeys):
    return bytes(v3.forward(rounds, list(block), subkeys))


def block_inverse(rounds, block, subkeys):
    s, k = list(block), key_count(rounds) - 1
    for r in reversed(rounds):
        for t, p in reversed(r):
            if t == 5:
                s = [a ^ b for a, b in zip(s, subkeys[16 * k:16 * k + 16])]
                k -= 1
            elif t == 1:
                inv = _inv_sbox(p)
                s = [inv[x] for x in s]
            elif t == 2:  # forward out[i] = in[p[i]] -> inverse out[p[i]] = in[i]
                out = [0] * 16
                for i in range(16):
                    out[p[i]] = s[i]
                s = out
            elif t == 3:  # rotate right = rotate left by 32-r
                s = v3.apply_stage(3, [(32 - n) % 32 for n in p], s)
            elif t == 4:
                s = v3.apply_stage(4, _mat_inverse(list(p)), s)
            else:
                raise ValueError("stage")
    return bytes(s)


def pad(data, mut=None):
    if mut == "pad_0_15":
        n = (-len(data)) % 16  # 0..15: no padding on a block boundary
        return bytes(data) + bytes([n]) * n
    n = 16 - len(data) % 16
    return bytes(data) + bytes([n]) * n


def unpad(data):
    if len(data) < 16 or len(data) % 16:
        raise PaddingError("length")
    n = data[-1]
    bad = (n < 1) | (n > 16)
    for i in range(1, 17):  # no early exit on pad bytes
        if i <= n:
            bad |= data[-i] != n
    if bad:
        raise PaddingError("padding")
    return bytes(data[:-n])


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _material(mk, salt, seed, mut):
    rounds = profile(seed)
    n = key_count(rounds)
    k_t = ks.derive_transform_key(mk, salt, mut)
    keys = ks.derive_round_keys(k_t, n, mut=mut, mk=mk)
    iv = ks.derive_iv(k_t, n, mut=mut, mk=mk)
    return rounds, b"".join(keys), iv


def cbc_encrypt(mk, salt, seed, plaintext, mut=None):
    """Returns the padded CBC payload (length multiple of 16, > len(plaintext))."""
    if len(plaintext) > MAX_PLAINTEXT:
        raise ValueError("plaintext too long")
    rounds, subkeys, iv = _material(mk, salt, seed, mut)
    data = pad(plaintext, mut)
    prev = bytes(16) if mut == "iv_not_xored" else iv
    out = []
    for i in range(0, len(data), 16):
        c = block_forward(rounds, _xor(data[i:i + 16], prev), subkeys)
        out.append(c)
        prev = c
    return b"".join(out)


def cbc_decrypt(mk, salt, seed, payload):
    if len(payload) < 16 or len(payload) % 16:
        raise PaddingError("payload length")
    rounds, subkeys, iv = _material(mk, salt, seed, None)
    prev, out = iv, []
    for i in range(0, len(payload), 16):
        c = payload[i:i + 16]
        out.append(_xor(block_inverse(rounds, c, subkeys), prev))
        prev = c
    return unpad(b"".join(out))


MK = bytes(range(32))
SALT = bytes(range(0x80, 0xA0))
ENGINE_SEEDS = (("A", bytes(32)), ("B", bytes(range(32))), ("C", b"\xff" * 32))
ENGINE_LENGTHS = (0, 1, 15, 16, 17, 33, 100)


def plaintext(length):
    return bytes(i % 251 for i in range(length))


def engine_vectors():
    out = []
    for name, seed in ENGINE_SEEDS:
        for length in ENGINE_LENGTHS:
            p = cbc_encrypt(MK, SALT, seed, plaintext(length))
            assert cbc_decrypt(MK, SALT, seed, p) == plaintext(length)
            out.append(dict(seed_name=name, seed=seed.hex(), length=length, payload_length=len(p),
                            payload=p.hex(), payload_sha256=hashlib.sha256(p).hexdigest()))
    return out


def selftest():
    import random
    rng = random.Random(7)
    n = 0
    for i in range(12):
        seed = v3.study_seed(2000 + i)
        rounds = profile(seed)
        assert key_count(rounds) == 8
        sub = bytes(rng.randrange(256) for _ in range(128))
        for _ in range(5):
            b = bytes(rng.randrange(256) for _ in range(16))
            c = block_forward(rounds, b, sub)
            assert block_inverse(rounds, c, sub) == b
            assert v4.inverse_forward(rounds, list(c), sub) == list(b)  # library inverse agrees
            n += 1
    for length in range(0, 70):
        assert cbc_decrypt(MK, SALT, ENGINE_SEEDS[1][1], cbc_encrypt(MK, SALT, ENGINE_SEEDS[1][1], plaintext(length))) == plaintext(length)
    # padding table from the specification
    assert pad(b"") == b"\x10" * 16 and pad(b"a") == b"a" + b"\x0f" * 15 and pad(bytes(15))[-1] == 1
    assert pad(bytes(16)) == bytes(16) + b"\x10" * 16 and pad(bytes(17))[-1] == 15
    for bad in (b"\x00", b"\x11", b"\x20"):
        try:
            unpad(bytes(15) + bad); raise AssertionError("pad accepted")
        except PaddingError:
            pass
    try:
        unpad(bytes(14) + b"\x01\x02"); raise AssertionError("mixed pad accepted")
    except PaddingError:
        pass
    print(f"selftest ok: {n} block round trips (own inverse == library inverse), 70 CBC round trips, padding cases")


if __name__ == "__main__":
    selftest()
