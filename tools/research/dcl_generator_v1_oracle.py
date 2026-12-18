#!/usr/bin/env python3
"""Independent reference implementation of the DCL-128 profile generator, version 1 (standard library only).

Usage: python -I dcl_generator_v1_oracle.py            -> prints the three reference vectors as JSON
       python -I dcl_generator_v1_oracle.py --study    -> regenerates the 1,000-seed M03 study as CSV (index,seed,fingerprint,descriptor_fingerprint_v0,order_signature)
       python -I dcl_generator_v1_oracle.py <seed-hex> -> prints one vector for a 64-hex-character seed
It shares no code with the C# implementation; it is written from GENERATOR_V1_SPECIFICATION.md.
"""
import hashlib, hmac, json, struct, sys

LABEL = b"DCL-128/v1/profile"
MAX_BLOCKS = 65536
MAX_SAMPLE_ATTEMPTS = 1024
MAX_CANDIDATES = 128


class GenerationError(Exception):
    pass


class Stream:
    def __init__(self, seed):
        if len(seed) != 32:
            raise ValueError("seed must have 32 bytes")
        self.seed, self.counter, self.buf, self.pos = bytes(seed), 0, b"", 0
        self.blocks = []

    def byte(self):
        if self.pos == len(self.buf):
            if self.counter >= MAX_BLOCKS:
                raise GenerationError("stream exhausted")
            self.buf = hmac.new(self.seed, LABEL + struct.pack(">I", self.counter) + b"\x01", hashlib.sha256).digest()
            self.counter += 1
            self.pos = 0
        b = self.buf[self.pos]
        self.pos += 1
        return b

    def sample(self, n):
        assert 1 <= n <= 256
        limit = (256 // n) * n
        for _ in range(MAX_SAMPLE_ATTEMPTS):
            x = self.byte()
            if x < limit:
                return x % n
        raise GenerationError("sample exhausted")

    def shuffled(self, n):
        a = list(range(n))
        for i in range(n - 1, 0, -1):
            j = self.sample(i + 1)
            a[i], a[j] = a[j], a[i]
        return a


def gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def ginv(a):
    return next(b for b in range(1, 256) if gmul(a, b) == 1)


def invertible(m):
    a = [m[4 * r:4 * r + 4] for r in range(4)]
    for c in range(4):
        piv = next((r for r in range(c, 4) if a[r][c]), None)
        if piv is None:
            return False
        a[c], a[piv] = a[piv], a[c]
        inv = ginv(a[c][c])
        a[c] = [gmul(inv, x) for x in a[c]]
        for r in range(4):
            if r != c and a[r][c]:
                f = a[r][c]
                a[r] = [x ^ gmul(f, y) for x, y in zip(a[r], a[c])]
    return True


def generate(seed):
    s = Stream(seed)
    stats = {"substitution": 0, "permutation": 0, "rotation": 0, "matrix": 0}
    rounds = []
    for _ in range(8):
        for attempt in range(MAX_CANDIDATES + 1):
            if attempt == MAX_CANDIDATES:
                raise GenerationError("substitution cap")
            sub = s.shuffled(256)
            if sub != list(range(256)):
                break
            stats["substitution"] += 1
        for attempt in range(MAX_CANDIDATES + 1):
            if attempt == MAX_CANDIDATES:
                raise GenerationError("permutation cap")
            perm = s.shuffled(16)
            if perm != list(range(16)):
                break
            stats["permutation"] += 1
        for attempt in range(MAX_CANDIDATES + 1):
            if attempt == MAX_CANDIDATES:
                raise GenerationError("rotation cap")
            rot = [s.sample(32) for _ in range(4)]
            if any(rot):
                break
            stats["rotation"] += 1
        for attempt in range(MAX_CANDIDATES + 1):
            if attempt == MAX_CANDIDATES:
                raise GenerationError("matrix cap")
            mat = [s.byte() for _ in range(16)]
            if invertible(mat) and mat != [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1]:
                break
            stats["matrix"] += 1
        order = [2, 3, 4]
        for i in range(2, 0, -1):
            j = s.sample(i + 1)
            order[i], order[j] = order[j], order[i]
        params = {2: perm, 3: rot, 4: mat}
        rounds.append([(5, [])] + [(1, sub)] + [(t, params[t]) for t in order])
    return rounds, stats


def serialize(seed, rounds):
    out = bytearray(b"DCLP") + bytes([1]) + struct.pack(">H", 1) + bytes([32]) + bytes(seed) + bytes([len(rounds)])
    for r in rounds:
        out.append(len(r))
        for t, p in r:
            out += bytes([t]) + struct.pack(">H", len(p)) + bytes(p)
    return bytes(out)


def serialize_manual(rounds):
    out = bytearray(b"DCLP") + bytes([1]) + struct.pack(">H", 0) + bytes([0]) + bytes([len(rounds)])
    for r in rounds:
        out.append(len(r))
        for t, p in r:
            out += bytes([t]) + struct.pack(">H", len(p)) + bytes(p)
    return bytes(out)


def study():
    print("index,seed,fingerprint,descriptor_fingerprint_v0,order_signature")
    for i in range(1000):
        seed = hashlib.sha256(b"DCL-M03-study-v1" + struct.pack(">I", i)).digest()
        rounds, _ = generate(seed)
        sig = "-".join("".join(str(t) for t, _ in r) for r in rounds)
        print(",".join([str(i), seed.hex(), hashlib.sha256(serialize(seed, rounds)).hexdigest(),
                        hashlib.sha256(serialize_manual(rounds)).hexdigest(), sig]))


def forward(rounds, state, subkeys):
    s, k = list(state), 0
    for r in rounds:
        for t, p in r:
            if t == 1:
                s = [p[x] for x in s]
            elif t == 2:
                s = [s[p[i]] for i in range(16)]
            elif t == 3:
                for w in range(4):
                    v = int.from_bytes(bytes(s[4 * w:4 * w + 4]), "little")
                    n = p[w]
                    v = ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF if n else v
                    s[4 * w:4 * w + 4] = list(v.to_bytes(4, "little"))
            elif t == 4:
                out = []
                for c in range(4):
                    col = s[4 * c:4 * c + 4]
                    for row in range(4):
                        acc = 0
                        for j in range(4):
                            acc ^= gmul(p[4 * row + j], col[j])
                        out.append(acc)
                s = out
            else:
                s = [a ^ b for a, b in zip(s, subkeys[16 * k:16 * k + 16])]
                k += 1
    return s


def vector(seed):
    rounds, stats = generate(seed)
    data = serialize(seed, rounds)
    first = hmac.new(bytes(seed), LABEL + struct.pack(">I", 0) + b"\x01", hashlib.sha256).hexdigest()
    final = forward(rounds, list(range(16)), bytes(range(128)))
    return {
        "seed": bytes(seed).hex(), "first_block": first, "length": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "order": ["".join(str(t) for t, _ in r) for r in rounds],
        "final_state": bytes(final).hex(), "rejections": stats,
    }


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--study":
        study()
    elif len(sys.argv) > 1:
        print(json.dumps(vector(bytes.fromhex(sys.argv[1])), indent=1))
    else:
        print(json.dumps([vector(bytes(32)), vector(bytes(range(32))), vector(b"\xff" * 32)], indent=1))
