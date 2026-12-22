#!/usr/bin/env python3
"""Independent oracle for the DCL key schedule v1 (KEY_SCHEDULE_SPECIFICATION.md section 3).

HKDF-SHA-256 is implemented by hand on top of hmac/hashlib (RFC 5869). No library HKDF is used here
(the `cryptography` HKDF is used only in test_m07_oracles.py as a second implementation).
Every function accepts an optional `mut` (mutant name) used ONLY by the mutation tests; mut=None is the specification.
Usage: python -I dcl_keyschedule_oracle.py   -> self-test (RFC 5869 TC1-3 + research vectors)
"""
import hashlib
import hmac
import struct

HASH_LEN = 32
MAX_N = 256

L_AEAD = b"DCL-128/v1/aead"
L_TRANSFORM = b"DCL-128/v1/transform"
L_ROUNDKEYS = b"DCL-128/v1/roundkeys"
L_IV = b"DCL-128/v1/iv"


def hkdf_extract(salt, ikm):
    if len(salt) == 0:
        salt = bytes(HASH_LEN)  # RFC 5869 2.2
    return hmac.new(bytes(salt), bytes(ikm), hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    if length > 255 * HASH_LEN:
        raise ValueError("length too large")
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(bytes(prk), t + bytes(info) + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def hkdf(salt, ikm, info, length):
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


# RFC 5869 Appendix A, Test Cases 1-3 (SHA-256). Values written from memory of the RFC.
def _h(s):
    return bytes.fromhex(s)


RFC5869 = [
    dict(name="TC1", ikm=b"\x0b" * 22, salt=bytes(range(0x0d)), info=bytes(range(0xf0, 0xfa)), L=42,
         prk=_h("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"),
         okm=_h("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")),
    dict(name="TC2", ikm=bytes(range(0x00, 0x50)), salt=bytes(range(0x60, 0xb0)), info=bytes(range(0xb0, 0x100)), L=82,
         prk=_h("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"),
         okm=_h("b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09"
                "da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87")),
    dict(name="TC3", ikm=b"\x0b" * 22, salt=b"", info=b"", L=42,
         prk=_h("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"),
         okm=_h("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")),
]


def check_rfc5869():
    for c in RFC5869:
        assert hkdf_extract(c["salt"], c["ikm"]) == c["prk"], c["name"] + " PRK"
        assert hkdf_expand(c["prk"], c["info"], c["L"]) == c["okm"], c["name"] + " OKM"
        assert hkdf(c["salt"], c["ikm"], c["info"], c["L"]) == c["okm"], c["name"] + " full"
    return len(RFC5869)


def _u16(x, little=False):
    return struct.pack("<H" if little else ">H", x)


def _flip(label):
    """Mutant helper: change one byte of a label."""
    return label[:-1] + bytes([label[-1] ^ 0x01])


def _check_keys(mk, salt):
    if len(mk) != 32:
        raise ValueError("master key must be 32 bytes")
    if len(salt) != 32:
        raise ValueError("salt must be 32 bytes")


def derive_aead_key(mk, salt, mode, aead_id, mut=None):
    _check_keys(mk, salt)
    if mode not in (1, 2) and mut is None:
        raise ValueError("mode")
    if aead_id not in (1, 2) and mut is None:
        raise ValueError("aead id")
    label = _flip(L_AEAD) if mut == "label_aead" else L_AEAD
    m = (3 - mode) if mut == "wrong_mode_byte" else mode
    a = (3 - aead_id) if mut == "wrong_aead_byte" else aead_id
    info = label + bytes([m, a])
    if mut == "aead_mode_omitted":
        info = label + bytes([a])
    return hkdf(salt, mk, info, 32)


def derive_transform_key(mk, salt, mut=None):
    _check_keys(mk, salt)
    label = L_TRANSFORM
    if mut == "label_transform":
        label = _flip(label)
    info = label
    if mut == "reused_aead_label":
        info = L_AEAD + bytes([2, 1])  # K_T derived with an AEAD-style label (equals K_A for mode 2, aead 1)
    return hkdf(salt, mk, info, 32)


def _round_info(k, n, mut):
    label = _flip(L_ROUNDKEYS) if mut == "label_roundkeys" else L_ROUNDKEYS
    if mut == "reused_aead_label_roundkeys":
        label = L_AEAD
    ke = _u16(k, mut == "k_little_endian")
    ne = _u16(n, mut == "n_little_endian")
    if mut == "k_one_byte":
        ke = bytes([k & 0xFF])
    if mut == "n_one_byte":
        ne = bytes([n & 0xFF])
    if mut == "k_omitted":
        ke = b""
    if mut == "n_omitted":
        ne = b""
    return label + ke + ne


def _expand_block(prk, info, mut):
    """Expand 16 bytes; mutants take the last 16 bytes of the first 32-byte block."""
    if mut == "last16":
        return hkdf_expand(prk, info, 32)[16:]
    return hkdf_expand(prk, info, 16)


def derive_round_keys(k_t, n, mut=None, mk=None):
    if not 1 <= n <= MAX_N:
        raise ValueError("n out of range 1..256")
    if len(k_t) != 32:
        raise ValueError("transform key must be 32 bytes")
    prk = mk if (mut == "mk_as_prk" and mk is not None) else k_t
    keys = [_expand_block(prk, _round_info(k, n, mut), mut) for k in range(n)]
    if mut == "reversed_order":
        keys.reverse()
    return keys


def derive_iv(k_t, n, mut=None, mk=None):
    if not 1 <= n <= MAX_N:
        raise ValueError("n out of range 1..256")
    if len(k_t) != 32:
        raise ValueError("transform key must be 32 bytes")
    prk = mk if (mut == "mk_as_prk" and mk is not None) else k_t
    label = _flip(L_IV) if mut == "label_iv" else L_IV
    info = label + (b"" if mut == "iv_n_omitted" else _u16(n, mut == "n_little_endian"))
    return _expand_block(prk, info, mut)


def schedule(mk, salt, mode, aead_id, n):
    k_a = derive_aead_key(mk, salt, mode, aead_id)
    k_t = derive_transform_key(mk, salt)
    return dict(k_a=k_a, k_t=k_t, round_keys=derive_round_keys(k_t, n), iv=derive_iv(k_t, n))


MK_SEQ = bytes(range(32))
SALT_SEQ = bytes(range(0x80, 0xA0))

# KEY_SCHEDULE_RESEARCH.md section 5.2
RESEARCH_KT = "0ff80b0b069dd7021ed94830d8d68b1f77e2c4385f84adcf997876d187201117"
RESEARCH_RK = ["46eceb42c4738a9bfc8e77138b1d2b0c", "0e94d43e63eab3b74a5285e586ff0e74",
               "05cf53c2e221aef26fb1c97058b6b349", "ffe3ada63779c08bcbd6ed8661af19b3",
               "f1a2021c61e1a253fb4affac414419c2", "92f0da3fdebb734624bc0e9a7b5654f1",
               "10f89456a5c17c3f90fd5e1145a89abc", "dbeb18e338b4eb3c81ec10f58bf42322"]

# (name, MK, salt, mode, aeadId, n)
KS_INPUTS = [
    ("research_5_2_n8", MK_SEQ, SALT_SEQ, 2, 1, 8),
    ("seq_mode1_aes_n8", MK_SEQ, SALT_SEQ, 1, 1, 8),
    ("seq_mode1_chacha_n8", MK_SEQ, SALT_SEQ, 1, 2, 8),
    ("seq_mode2_chacha_n8", MK_SEQ, SALT_SEQ, 2, 2, 8),
    ("ff_zero_salt_n1", b"\xff" * 32, bytes(32), 2, 1, 1),
    ("zero_mk_ff_salt_n2", bytes(32), b"\xff" * 32, 1, 2, 2),
    ("hash_inputs_n9", hashlib.sha256(b"m07-mk").digest(), hashlib.sha256(b"m07-salt").digest(), 2, 2, 9),
    ("hash_inputs_n255", hashlib.sha256(b"m07-mk").digest(), hashlib.sha256(b"m07-salt").digest(), 2, 1, 255),
    ("hash_inputs_n256", hashlib.sha256(b"m07-mk").digest(), hashlib.sha256(b"m07-salt").digest(), 1, 1, 256),
]


def ks_vectors():
    out = []
    for name, mk, salt, mode, aead, n in KS_INPUTS:
        s = schedule(mk, salt, mode, aead, n)
        out.append(dict(name=name, mk=mk.hex(), salt=salt.hex(), mode=mode, aead_id=aead, n=n,
                        k_a=s["k_a"].hex(), k_t=s["k_t"].hex(),
                        round_keys=[k.hex() for k in s["round_keys"]], iv=s["iv"].hex()))
    return out


def rfc_vectors():
    return [dict(name=c["name"], ikm=c["ikm"].hex(), salt=c["salt"].hex(), info=c["info"].hex(), length=c["L"],
                 prk=c["prk"].hex(), okm=c["okm"].hex()) for c in RFC5869]


def selftest():
    n = check_rfc5869()
    s = schedule(MK_SEQ, SALT_SEQ, 2, 1, 8)
    assert s["k_t"].hex() == RESEARCH_KT
    assert [k.hex() for k in s["round_keys"]] == RESEARCH_RK
    assert len(derive_aead_key(MK_SEQ, SALT_SEQ, 1, 1)) == 32
    for bad in (0, 257):
        try:
            derive_round_keys(s["k_t"], bad)
            raise AssertionError("n bound")
        except ValueError:
            pass
    print(f"selftest ok: RFC 5869 TC1-{n} (SHA-256), research 5.2 vectors (K_T + 8 round keys), n bounds")


if __name__ == "__main__":
    selftest()
