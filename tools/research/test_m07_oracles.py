"""Self-tests of the M07 oracles (key schedule, engine, envelope) and mutation checks of the oracles themselves.
Run: python -I tools/research/test_m07_oracles.py
"""
import hashlib
import json
import os
import random
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dcl_keyschedule_oracle as ks  # noqa: E402
import dcl_engine_oracle as eng  # noqa: E402
import dcl_envelope_oracle as env  # noqa: E402
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402

VEC_PATH = os.path.join(HERE, "..", "..", "docs", "crypto", "data", "m07_vectors.json")

# Mutants of the key schedule / engine / envelope. Each must change at least one frozen vector.
KS_MUTANTS = ["k_little_endian", "n_little_endian", "k_one_byte", "n_one_byte", "k_omitted", "n_omitted",
              "iv_n_omitted", "label_aead", "label_transform", "label_roundkeys", "label_iv", "last16", "mk_as_prk",
              "reused_aead_label", "reused_aead_label_roundkeys", "wrong_mode_byte", "wrong_aead_byte",
              "aead_mode_omitted", "reversed_order"]
ENGINE_MUTANTS = ["iv_not_xored", "pad_0_15"]
ENVELOPE_MUTANTS = ["aad_excl_mode_byte", "aad_excl_last_byte", "aad_excl_first_byte", "aad_empty"]


def load():
    with open(VEC_PATH) as f:
        return json.load(f)


def ks_differs(mut, V):
    """True if mutated key schedule differs from at least one frozen KS vector."""
    for v in V["keyschedule"]:
        mk, salt, n = bytes.fromhex(v["mk"]), bytes.fromhex(v["salt"]), v["n"]
        try:
            ka = ks.derive_aead_key(mk, salt, v["mode"], v["aead_id"], mut).hex()
            kt = ks.derive_transform_key(mk, salt, mut)
            rk = [k.hex() for k in ks.derive_round_keys(kt, n, mut, mk)]
            iv = ks.derive_iv(kt, n, mut, mk).hex()
        except ValueError:
            return True
        if (ka, kt.hex(), rk, iv) != (v["k_a"], v["k_t"], v["round_keys"], v["iv"]):
            return True
    return False


def engine_differs(mut, V):
    E = V["engine"]
    mk, salt = bytes.fromhex(E["mk"]), bytes.fromhex(E["salt"])
    for v in E["vectors"]:
        p = eng.cbc_encrypt(mk, salt, bytes.fromhex(v["seed"]), eng.plaintext(v["length"]), mut)
        if p.hex() != v["payload"]:
            return True
    return False


def envelope_differs(mut, V):
    E = V["envelope"]
    mk, salt, nonce, seed = (bytes.fromhex(E[k]) for k in ("mk", "salt", "nonce", "seed"))
    for v in E["vectors"]:
        e = env.encrypt(mk, eng.plaintext(v["plaintext_length"]), v["mode"], v["aead_id"], salt, nonce, seed, mut)
        if e.hex() != v["envelope"]:
            return True
    return False


class KeyScheduleTests(unittest.TestCase):
    def test_rfc5869_hand_hkdf(self):
        self.assertEqual(ks.check_rfc5869(), 3)

    def test_second_implementation_cryptography_hkdf(self):
        # RFC cases and the schedule itself against the library HKDF (second implementation only)
        for c in ks.RFC5869:
            lib = HKDF(hashes.SHA256(), c["L"], c["salt"] or None, c["info"]).derive(c["ikm"])
            self.assertEqual(lib, c["okm"], c["name"])
            self.assertEqual(HKDFExpand(hashes.SHA256(), c["L"], c["info"]).derive(c["prk"]), c["okm"])
        rng = random.Random(1)
        for _ in range(200):
            mk, salt = rng.randbytes(32), rng.randbytes(32)
            n = rng.choice([1, 2, 8, 9, 255, 256, rng.randint(1, 256)])
            mode, aead = rng.choice([1, 2]), rng.choice([1, 2])
            s = ks.schedule(mk, salt, mode, aead, n)
            self.assertEqual(s["k_a"], HKDF(hashes.SHA256(), 32, salt, b"DCL-128/v1/aead" + bytes([mode, aead])).derive(mk))
            kt = HKDF(hashes.SHA256(), 32, salt, b"DCL-128/v1/transform").derive(mk)
            self.assertEqual(s["k_t"], kt)
            for k in {0, n - 1, n // 2}:
                info = b"DCL-128/v1/roundkeys" + k.to_bytes(2, "big") + n.to_bytes(2, "big")
                self.assertEqual(s["round_keys"][k], HKDFExpand(hashes.SHA256(), 16, info).derive(kt))
            self.assertEqual(s["iv"], HKDFExpand(hashes.SHA256(), 16, b"DCL-128/v1/iv" + n.to_bytes(2, "big")).derive(kt))

    def test_research_5_2(self):
        s = ks.schedule(bytes(range(32)), bytes(range(0x80, 0xA0)), 2, 1, 8)
        self.assertTrue(s["k_t"].hex().startswith("0ff80b0b"))
        self.assertEqual(s["k_t"].hex(), ks.RESEARCH_KT)
        self.assertEqual([k.hex() for k in s["round_keys"]], ks.RESEARCH_RK)

    def test_info_lengths_and_bounds(self):
        self.assertEqual([len(ks.L_AEAD) + 2, len(ks.L_TRANSFORM), len(ks.L_ROUNDKEYS) + 4, len(ks.L_IV) + 2], [17, 20, 24, 15])
        kt = bytes(32)
        for bad in (0, 257, -1):
            with self.assertRaises(ValueError):
                ks.derive_round_keys(kt, bad)
            with self.assertRaises(ValueError):
                ks.derive_iv(kt, bad)
        with self.assertRaises(ValueError):
            ks.derive_transform_key(bytes(31), bytes(32))
        self.assertEqual(len(ks.derive_round_keys(kt, 256)), 256)
        self.assertEqual(len(set(ks.derive_round_keys(kt, 256))), 256)
        self.assertNotEqual(ks.derive_round_keys(kt, 8)[0], ks.derive_round_keys(kt, 9)[0])  # n bound into info

    def test_frozen_file_matches_oracle(self):
        V = load()
        self.assertEqual(V["keyschedule"], ks.ks_vectors())
        self.assertEqual(V["rfc5869"], ks.rfc_vectors())
        self.assertEqual(len(V["keyschedule"]), 9)
        self.assertEqual({v["n"] for v in V["keyschedule"]} & {1, 8, 256, 255}, {1, 8, 255, 256})


class EngineTests(unittest.TestCase):
    def test_vectors_and_roundtrip(self):
        V = load()["engine"]
        self.assertEqual(len(V["vectors"]), 21)
        for v in V["vectors"]:
            p = bytes.fromhex(v["payload"])
            self.assertEqual(hashlib.sha256(p).hexdigest(), v["payload_sha256"])
            self.assertEqual(len(p), v["length"] + 16 - v["length"] % 16)
            self.assertEqual(eng.cbc_decrypt(eng.MK, eng.SALT, bytes.fromhex(v["seed"]), p), eng.plaintext(v["length"]))

    def test_regenerated_equals_frozen(self):
        self.assertEqual(load()["engine"]["vectors"], eng.engine_vectors())

    def test_block_inverse_matches_library_inverse(self):
        import dcl_generator_v4_oracle as v4
        import dcl_generator_v3_oracle as v3
        rng = random.Random(3)
        for i in range(10):
            r = eng.profile(v3.study_seed(3000 + i))
            sub = rng.randbytes(128)
            b = rng.randbytes(16)
            c = eng.block_forward(r, b, sub)
            self.assertEqual(eng.block_inverse(r, c, sub), b)
            self.assertEqual(bytes(v4.inverse_forward(r, list(c), sub)), b)

    def test_cbc_chain_and_iv_dependence(self):
        seed = bytes(32)
        a = eng.cbc_encrypt(eng.MK, eng.SALT, seed, bytes(64))
        blocks = [a[i:i + 16] for i in range(0, 80, 16)]
        self.assertEqual(len(set(blocks)), 5)  # chaining: equal plaintext blocks give distinct ciphertext blocks
        salt2 = bytes([eng.SALT[0] ^ 1]) + eng.SALT[1:]
        self.assertNotEqual(a, eng.cbc_encrypt(eng.MK, salt2, seed, bytes(64)))

    def test_padding_validation(self):
        for last in (0, 17, 32):
            with self.assertRaises(eng.PaddingError):
                eng.unpad(bytes(15) + bytes([last]))
        with self.assertRaises(eng.PaddingError):
            eng.unpad(bytes(14) + b"\x01\x02")
        with self.assertRaises(eng.PaddingError):
            eng.unpad(bytes(15))


class EnvelopeTests(unittest.TestCase):
    def test_vectors(self):
        V = load()["envelope"]
        self.assertEqual(len(V["vectors"]), 12)
        mk = bytes.fromhex(V["mk"])
        for v in V["vectors"]:
            e = bytes.fromhex(v["envelope"])
            self.assertEqual(len(e), 106 + v["payload_length"])
            self.assertEqual(hashlib.sha256(e).hexdigest(), v["sha256"])
            self.assertEqual(e[:5], b"DCLX\x00")
            self.assertEqual(env.decrypt(mk, e), eng.plaintext(v["plaintext_length"]))
            if v["mode"] == 1:
                self.assertEqual(v["payload_length"], v["plaintext_length"])
                self.assertEqual(e[8:10], b"\x00\x00")
                self.assertEqual(e[54:86], bytes(32))
            else:
                self.assertEqual(e[8:10], b"\x00\x04")
                self.assertEqual(v["payload_length"], v["plaintext_length"] + 16 - v["plaintext_length"] % 16)

    def test_regenerated_equals_frozen(self):
        self.assertEqual(load()["envelope"]["vectors"], env.envelope_vectors())

    def test_rejections(self):
        c = env.rejection_checks()  # asserts internally that each case raises
        self.assertEqual(c["positive"], 12)
        self.assertEqual(c["header_byte_flips"], 12 * 90 * 2)
        self.assertEqual(c["tag_flips"], 12 * 16)
        self.assertEqual(c["wrong_key"], 12)
        self.assertEqual(load()["envelope_rejections"]["header_byte_flips"], c["header_byte_flips"])

    def test_exception_classes(self):
        v = bytes.fromhex(load()["envelope"]["vectors"][0]["envelope"])
        with self.assertRaises(env.EnvelopeFormatError):
            env.decrypt(env.MK, v[:-1] + b"")  # total length mismatch with header
        with self.assertRaises(env.EnvelopeFormatError):
            env.decrypt(env.MK, b"XXXX" + v[4:])
        b = bytearray(v); b[-1] ^= 1
        with self.assertRaises(env.DecryptionFailed):
            env.decrypt(env.MK, bytes(b))
        with self.assertRaises(ValueError):
            env.decrypt(bytes(31), v)

    def test_aead_independent_check(self):
        # re-encrypt the first mode-1 vector directly with the primitives
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        V = load()["envelope"]
        v = next(x for x in V["vectors"] if x["mode"] == 1 and x["aead_id"] == 1 and x["plaintext_length"] == 33)
        e = bytes.fromhex(v["envelope"])
        k = ks.hkdf(bytes.fromhex(V["salt"]), bytes.fromhex(V["mk"]), b"DCL-128/v1/aead\x01\x01", 32)
        self.assertEqual(AESGCM(k).decrypt(bytes.fromhex(V["nonce"]), e[90:], e[:90]), eng.plaintext(33))


class MutationTests(unittest.TestCase):
    """Each mutant of the oracle must produce output different from the frozen vectors."""
    results = {}

    def test_every_mutant_differs(self):
        V = load()
        detected = {}
        for m in KS_MUTANTS:
            detected[m] = ks_differs(m, V)
        for m in ENGINE_MUTANTS:
            detected[m] = engine_differs(m, V)
        for m in ENVELOPE_MUTANTS:
            detected[m] = envelope_differs(m, V)
        # layer propagation: KS mutants must also change engine payloads (mode 2 uses K_T, K[k], IV) or envelopes
        for m in KS_MUTANTS:
            detected[m] = detected[m] and envelope_differs(m, V)
        survivors = [m for m, d in detected.items() if not d]
        print(f"\nmutants: {len(detected)} total, {sum(detected.values())} differ from frozen vectors, survivors: {survivors}")
        self.assertEqual(survivors, [])
        self.assertEqual(len(detected), 25)

    def test_spec_variant_is_not_a_mutant(self):
        V = load()
        self.assertFalse(ks_differs(None, V))
        self.assertFalse(engine_differs(None, V))
        self.assertFalse(envelope_differs(None, V))

    def test_mutated_decryptor_rejects_frozen_envelopes(self):
        V = load()["envelope"]
        e = bytes.fromhex(V["vectors"][0]["envelope"])
        for m in ("aad_excl_mode_byte", "aad_empty", "wrong_mode_byte"):
            with self.assertRaises(env.DecryptionFailed):
                env.decrypt(bytes.fromhex(V["mk"]), e, m)


if __name__ == "__main__":
    unittest.main(verbosity=2)
