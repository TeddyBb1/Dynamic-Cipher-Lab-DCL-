#!/usr/bin/env python3
"""Independent reference implementation of the DCL-128 profile generator, version 4 (standard library only).

Usage: python -I dcl_generator_v4_oracle.py   -> runs selftest(), prints the three vectors (text and JSON lines).

Written from GENERATOR_V4_SPECIFICATION.md (section 3 and 3.1). Steps A, D, E and the serialisation reuse helpers of
dcl_generator_v3_oracle.py (they take any stream object with byte()/sample()); the stream (label DCL-128/v4/profile),
step B (column-complete permutation) and step C (byte-aligned rotations) are written here.
"""
import hashlib
import hmac
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dcl_generator_v3_oracle as v3  # noqa: E402
import dcl_diffusion_oracle as dd  # noqa: E402
from dcl_generator_v3_oracle import (GenerationError, MAX_BLOCKS, MAX_CANDIDATES, MAX_SAMPLE_ATTEMPTS,  # noqa: E402
                                     affine_sbox, draw_binary_matrix, cauchy_matrix_from_stream, apply_stage,
                                     forward, study_seed, holdout_m04_seed, holdout_m05_seed)

LABEL = b"DCL-128/v4/profile"


class Stream:
    def __init__(self, seed):
        if len(seed) != 32:
            raise ValueError("seed must have 32 bytes")
        self.seed = bytes(seed)
        self.counter = 0
        self.buf = b""
        self.pos = 0
        self.consumed = 0
        self.samples = 0  # number of sample() calls

    def byte(self):
        if self.pos == len(self.buf):
            if self.counter >= MAX_BLOCKS:
                raise GenerationError("stream exhausted")
            self.buf = hmac.new(self.seed, LABEL + struct.pack(">I", self.counter) + b"\x01", hashlib.sha256).digest()
            self.counter += 1
            self.pos = 0
        b = self.buf[self.pos]
        self.pos += 1
        self.consumed += 1
        return b

    def sample(self, n):
        if not 1 <= n <= 256:
            raise ValueError("sample range")
        self.samples += 1
        limit = (256 // n) * n
        for _ in range(MAX_SAMPLE_ATTEMPTS):
            x = self.byte()
            if x < limit:
                return x % n
        raise GenerationError("sample exhausted")


def column_complete_perm(s):
    """Section 3.1: 24 draws Sample(4), Sample(3), Sample(2) per shuffle, order sigma_0..3, src_0..3."""
    sigma = []
    for _c in range(4):
        sg = [0, 1, 2, 3]
        for i in range(3):
            j = i + s.sample(4 - i)
            sg[i], sg[j] = sg[j], sg[i]
        sigma.append(sg)
    p = [0] * 16
    for o in range(4):
        src = [0, 1, 2, 3]
        for i in range(3):
            j = i + s.sample(4 - i)
            src[i], src[j] = src[j], src[i]
        for slot in range(4):
            c = src[slot]
            jj = sigma[c].index(o)
            p[4 * o + slot] = 4 * c + jj
    return p


def draw_rotations(s):
    for attempt in range(MAX_CANDIDATES + 1):
        if attempt == MAX_CANDIDATES:
            raise GenerationError("rotation cap")
        rot = [8 * s.sample(4) for _ in range(4)]
        if any(rot):
            return rot


def generate_v4(seed, stream_factory=Stream):
    s = stream_factory(seed)
    rounds = []
    for _ in range(8):
        a = draw_binary_matrix(s)
        b = draw_binary_matrix(s)
        u = s.byte()
        v = s.byte()
        sub = affine_sbox(a, u, b, v)
        perm = column_complete_perm(s)
        rot = draw_rotations(s)
        mat, _, _ = cauchy_matrix_from_stream(s)
        order = [2, 3, 4]
        for i in range(2, 0, -1):
            j = s.sample(i + 1)
            order[i], order[j] = order[j], order[i]
        params = {2: perm, 3: rot, 4: mat}
        rounds.append([(5, [])] + [(1, sub)] + [(t, params[t]) for t in order])
    return rounds


def serialize(seed, rounds):
    return v3.serialize(seed, rounds, version=4)


def order_signature(rounds):
    return v3.order_signature(rounds)


def first_block(seed):
    return hmac.new(bytes(seed), LABEL + struct.pack(">I", 0) + b"\x01", hashlib.sha256).hexdigest()


def vector(seed):
    rounds = generate_v4(seed)
    data = serialize(seed, rounds)
    r0 = rounds[0]
    return {"seed": bytes(seed).hex(), "first_block": first_block(seed), "length": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "order": order_signature(rounds),
            "first_matrix": bytes(next(p for t, p in r0 if t == 4)).hex(),
            "first_permutation": list(next(p for t, p in r0 if t == 2)),
            "first_rotations": list(next(p for t, p in r0 if t == 3)),
            "final_state": bytes(forward(rounds, list(range(16)), bytes(range(128)))).hex()}


def inverse_stage(t, p, s):
    if t == 2:
        out = [0] * 16
        for i in range(16):
            out[p[i]] = s[i]
        return out
    if t == 3:
        return apply_stage(3, [(32 - n) % 32 for n in p], s)
    if t == 4:
        inv = dd.invert4(list(p))
        return apply_stage(4, inv, s)  # same convention; inverse matrix over the same field (0x11B)
    raise ValueError


def inverse_forward(rounds, state, subkeys):
    """Executes the rounds backwards."""
    s, k = list(state), 8 * 0 + len(rounds) - 1
    for r in reversed(rounds):
        for t, p in reversed(r):
            if t == 5:
                s = [a ^ b for a, b in zip(s, subkeys[16 * k:16 * k + 16])]
                k -= 1
            elif t == 1:
                inv = [0] * 256
                for x, y in enumerate(p):
                    inv[y] = x
                s = [inv[x] for x in s]
            else:
                s = inverse_stage(t, p, s)
    return s


def selftest():
    import random
    # (a) structural properties, 300 seeds
    n_perm = n_rot = n_mat = n_b = 0
    for i in range(300):
        seed = study_seed(i)
        rounds = generate_v4(seed)
        assert len(serialize(seed, rounds)) == 2505
        for rd in rounds:
            assert [t for t, _ in rd][:2] == [5, 1] and sorted(t for t, _ in rd[2:]) == [2, 3, 4]
            perm = next(p for t, p in rd if t == 2)
            rot = next(p for t, p in rd if t == 3)
            mat = list(next(p for t, p in rd if t == 4))
            assert sorted(perm) == list(range(16)); n_perm += 1
            assert perm != list(range(16))
            N = [[0] * 4 for _ in range(4)]
            for o in range(16):
                N[perm[o] // 4][o // 4] += 1  # input byte perm[o] goes to output position o
            assert all(v == 1 for row in N for v in row), "not column-complete"
            assert all(x in (0, 8, 16, 24) for x in rot) and any(rot); n_rot += 1
            assert dd.is_mds_minors(mat); n_mat += 1
    # step B consumption: exactly 24 Sample calls, bytes equal to a replay of the 24 draws with fixed ranges
    for i in range(300):
        seed = study_seed(i)
        s = Stream(seed)
        for _ in range(i % 11):
            s.byte()
        c0, n0 = s.consumed, s.samples
        p = column_complete_perm(s)
        assert s.samples - n0 == 24, "step B sample count"
        s2 = Stream(seed)
        for _ in range(i % 11):
            s2.byte()
        for _ in range(8):
            for n in (4, 3, 2):
                s2.sample(n)
        assert s2.consumed == s.consumed and s2.samples == s.samples
        n_b += 1
    # (b) layer branch numbers, 40 seeds x 8 rounds, cap 5
    layers = 0
    for i in range(40):
        seed = study_seed(i)
        rounds = generate_v4(seed)
        for r, rd in enumerate(rounds):
            res = dd.wholeround_analysis(rd, 5)
            for d in ("diff", "lin"):
                assert res[d]["invertible"], (seed.hex(), r, d, "not invertible")
                assert res[d]["exact"] == 5, f"LAYER FAILS seed={seed.hex()} round={r} dir={d} exact={res[d]['exact']} order={[t for t,_ in rd[2:]]}"
            layers += 1
    # (c) inverse round trips
    rng = random.Random(4)
    rt = 0
    for i in range(40):
        seed = study_seed(1000 + i)
        rounds = generate_v4(seed)
        keys = bytes(rng.randrange(256) for _ in range(128))
        st = [rng.randrange(256) for _ in range(16)]
        ct = forward(rounds, st, keys)
        assert inverse_forward(rounds, ct, keys) == st, "round trip"
        rt += 1
    print(f"selftest ok: {n_perm} permutations (valid, column-complete, non-identity), {n_rot} rotation vectors "
          f"(multiples of 8, non-zero), {n_mat} MDS matrices over 300 seeds; step B = 24 Sample draws on {n_b} stream offsets; "
          f"{layers} layers x 2 directions exact branch number 5 (cap 5); {rt} inverse round trips")


FROZEN_SEEDS = (("A", bytes(32)), ("B", bytes(range(32))), ("C", b"\xff" * 32))

if __name__ == "__main__":
    try:
        selftest()
    except AssertionError as e:
        print("SELFTEST FAILED:", e)
        sys.exit(1)
    for name, sd in FROZEN_SEEDS:
        v = vector(sd)
        print(f"seed {name}:")
        for k, val in v.items():
            print(f"  {k}: {val}")
    for name, sd in FROZEN_SEEDS:
        print(json.dumps(dict(name=name, **vector(sd)), sort_keys=True))
