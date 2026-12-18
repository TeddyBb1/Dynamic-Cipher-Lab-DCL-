#!/usr/bin/env python3
"""Independent exact diffusion analysis for DCL-128 (standard library only).

Usage: python -I dcl_diffusion_oracle.py     -> runs selftest(), exit code 1 on failure

Written from DIFFUSION_ANALYSIS.md. Field: GF(2^8), polynomial 0x11B. Matrices are 16-element row-major lists.

Three independent exact methods for the 4x4 byte-matrix branch number:
  (a) MDS test: all 69 square minors, Laplace-expansion determinants (is_mds_minors).
  (b) support-rank criterion (spec section 3): B_diff = min over (I, J), I != empty, with
      rank(M[J^c, I]) < |I| of |I| + |J|; a witness vector is returned (branch_support_rank).
  (c) small-weight enumeration (branch_small_weight), see its docstring for the exactness proof.
Linear branch number: B_lin(M) = B_diff(M^T) (trace pairing, spec section 2).

The whole-round part builds the 128x128 GF(2) matrix of a round's linear layer and computes the exact byte-weight
branch number up to a cap by the binary support-rank criterion (spec section 8 item 5).
"""
import itertools
import random
import sys

# ---------------------------------------------------------------- GF(2^8), 0x11B
def gmul_slow(a, b):
    """Bit-serial shift-and-add multiplication (reference)."""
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


# fast tables via log/exp with generator 3 (independent of the bit-serial routine; checked against it in selftest)
EXP = [0] * 510
LOG = [0] * 256
_x = 1
for _i in range(255):
    EXP[_i] = _x
    LOG[_x] = _i
    _x = gmul_slow(_x, 3)
for _i in range(255, 510):
    EXP[_i] = EXP[_i - 255]
MUL = [[0] * 256 for _ in range(256)]
for _a in range(1, 256):
    _row = MUL[_a]
    _la = LOG[_a]
    for _b in range(1, 256):
        _row[_b] = EXP[_la + LOG[_b]]
INV = [0] + [EXP[255 - LOG[a]] for a in range(1, 256)]


def wt(v):
    return sum(1 for e in v if e)


def matvec(m, x):
    return [MUL[m[4 * r]][x[0]] ^ MUL[m[4 * r + 1]][x[1]] ^ MUL[m[4 * r + 2]][x[2]] ^ MUL[m[4 * r + 3]][x[3]]
            for r in range(4)]


def transpose(m):
    return [m[4 * c + r] for r in range(4) for c in range(4)]


# ---------------------------------------------------------------- rank / kernel / inverse
def rank_rows(rows):
    """Rank of a list of rows (lists of bytes) over GF(2^8)."""
    a = [list(r) for r in rows]
    nr = len(a)
    nc = len(a[0]) if nr else 0
    rank = 0
    for c in range(nc):
        piv = None
        for r in range(rank, nr):
            if a[r][c]:
                piv = r
                break
        if piv is None:
            continue
        a[rank], a[piv] = a[piv], a[rank]
        inv = INV[a[rank][c]]
        a[rank] = [MUL[inv][e] for e in a[rank]]
        for r in range(rank + 1, nr):
            f = a[r][c]
            if f:
                a[r] = [e ^ MUL[f][g] for e, g in zip(a[r], a[rank])]
        rank += 1
    return rank


def kernel_vector(rows, ncols):
    """A non-zero vector v with rows * v = 0 (None if the columns are independent)."""
    a = [list(r) for r in rows]
    nr = len(a)
    pivcols = []
    rank = 0
    for c in range(ncols):
        piv = None
        for r in range(rank, nr):
            if a[r][c]:
                piv = r
                break
        if piv is None:
            continue
        a[rank], a[piv] = a[piv], a[rank]
        inv = INV[a[rank][c]]
        a[rank] = [MUL[inv][e] for e in a[rank]]
        for r in range(nr):
            if r != rank and a[r][c]:
                f = a[r][c]
                a[r] = [e ^ MUL[f][g] for e, g in zip(a[r], a[rank])]
        pivcols.append(c)
        rank += 1
    free = [c for c in range(ncols) if c not in pivcols]
    if not free:
        return None
    f = free[0]
    v = [0] * ncols
    v[f] = 1
    for i, pc in enumerate(pivcols):
        v[pc] = a[i][f]  # characteristic 2: -a = a
    return v


def invert4(m):
    a = [m[4 * r:4 * r + 4] + [1 if r == c else 0 for c in range(4)] for r in range(4)]
    for c in range(4):
        piv = next((r for r in range(c, 4) if a[r][c]), None)
        if piv is None:
            raise ValueError("singular matrix")
        a[c], a[piv] = a[piv], a[c]
        inv = INV[a[c][c]]
        a[c] = [MUL[inv][e] for e in a[c]]
        for r in range(4):
            if r != c and a[r][c]:
                f = a[r][c]
                a[r] = [e ^ MUL[f][g] for e, g in zip(a[r], a[c])]
    return [a[r][4 + c] for r in range(4) for c in range(4)]


# ---------------------------------------------------------------- (a) minors
def det_laplace(sub):
    """Determinant of a square matrix (list of rows) over GF(2^8) by Laplace expansion along the first row
    (characteristic 2: all signs are +)."""
    n = len(sub)
    if n == 1:
        return sub[0][0]
    d = 0
    for j in range(n):
        if sub[0][j]:
            minor = [[row[k] for k in range(n) if k != j] for row in sub[1:]]
            d ^= MUL[sub[0][j]][det_laplace(minor)]
    return d


def all_minors(m):
    """Yields (rows, cols, det) for all 69 square submatrices of a 4x4 matrix."""
    for k in range(1, 5):
        for R in itertools.combinations(range(4), k):
            for Q in itertools.combinations(range(4), k):
                yield R, Q, det_laplace([[m[4 * r + c] for c in Q] for r in R])


def is_mds_minors(m):
    n = 0
    for _, _, d in all_minors(m):
        n += 1
        if d == 0:
            return False
    assert n == 69
    return True


def is_invertible(m):
    return det_laplace([m[4 * r:4 * r + 4] for r in range(4)]) != 0


# ---------------------------------------------------------------- (b) support rank
_PAIRS = sorted(((I, J) for a in range(1, 5) for I in itertools.combinations(range(4), a)
                 for b in range(0, 5) for J in itertools.combinations(range(4), b)),
                key=lambda p: (len(p[0]) + len(p[1]), len(p[0])))


def branch_support_rank(m):
    """Exact B_diff(M) by the support-rank criterion. Returns (B, x, Mx); x is a witness with wt(x)+wt(Mx)=B.
    Raises ValueError for a singular matrix."""
    if not is_invertible(m):
        raise ValueError("branch number requires an invertible matrix")
    for I, J in _PAIRS:
        Jc = [r for r in range(4) if r not in J]
        sub = [[m[4 * r + c] for c in I] for r in Jc]
        if rank_rows(sub) < len(I) if sub else True:
            if sub:
                v = kernel_vector(sub, len(I))
            else:
                v = [1] + [0] * (len(I) - 1)
            x = [0] * 4
            for c, e in zip(I, v):
                x[c] = e
            y = matvec(m, x)
            return len(I) + len(J), x, y
    raise AssertionError("unreachable for an invertible matrix")


def verify_witness(m, x, y, B):
    """Recompute everything independently with the bit-serial multiplication."""
    assert any(x)
    yy = [0] * 4
    for r in range(4):
        for c in range(4):
            yy[r] ^= gmul_slow(m[4 * r + c], x[c])
    assert yy == list(y)
    return wt(x) + wt(yy) == B


def branch_diff(m):
    return branch_support_rank(m)[0]


def branch_linear(m):
    return branch_support_rank(transpose(m))[0]


# ---------------------------------------------------------------- (c) small weight enumeration
def _min_small_weight(m, cap):
    best = cap
    for i in range(4):  # weight 1: x = c * e_i; scaling by c does not change the weights, so c = 1
        x = [0] * 4
        x[i] = 1
        best = min(best, 1 + wt(matvec(m, x)))
    for i, j in itertools.combinations(range(4), 2):  # weight 2: x = c*(e_i + b e_j), b != 0
        ci = [m[4 * r + i] for r in range(4)]
        cj = [m[4 * r + j] for r in range(4)]
        for b in range(1, 256):
            w = 0
            for r in range(4):
                if ci[r] ^ MUL[b][cj[r]]:
                    w += 1
            best = min(best, 2 + w)
    return best


def branch_small_weight(m):
    """B_diff(M) = min( min_{wt(x)<=2} wt(x)+wt(Mx), min_{wt(y)<=2} wt(y)+wt(M^-1 y) ), capped at 5.

    Exactness. Let x != 0 with s = wt(x) + wt(Mx). If s <= 4 then min(wt(x), wt(Mx)) <= 2. Case wt(x) <= 2: x is enumerated
    in the first term. Case wt(Mx) <= 2: put y = Mx, then x = M^-1 y, wt(y) <= 2 and the pair is enumerated by the second
    term as wt(y) + wt(M^-1 y) = s. So if B_diff <= 4 the minimiser appears in one of the two sets and the minimum over the
    union is exactly B_diff (every enumerated value is the sum for a real non-zero vector, so it is >= B_diff). If B_diff > 4
    no pair gives <= 4; by the Singleton bound (x = e_0 gives 1 + wt(Mx) <= 5) B_diff <= 5, hence B_diff = 5, which is the cap.
    Scalar multiples c*x give the same weights (M(cx) = c Mx, c != 0), so for weight-2 vectors only x = e_i + b e_j with
    b != 0 (255 values per support) needs enumeration instead of 255^2."""
    if not is_invertible(m):
        raise ValueError("branch number requires an invertible matrix")
    return min(_min_small_weight(m, 5), _min_small_weight(invert4(m), 5))


def branch_diff_c(m):
    return branch_small_weight(m)


def branch_linear_c(m):
    return branch_small_weight(transpose(m))


# ---------------------------------------------------------------- Cauchy construction (independent of the generator)
def cauchy_matrix(xs, ys):
    return [INV[a ^ b] for a in xs for b in ys]


# ---------------------------------------------------------------- whole-round part
def bits_of_bytes(S, w=8):
    return [w * j + k for j in sorted(S) for k in range(w)]


def round_linear_columns(round_desc):
    """cols[p] = L(e_p) as a 128-bit int (bit i = output bit i), p = 8*byte + bit. The linear stages (types 2, 3, 4)
    are applied in the order they appear in the round descriptor list."""
    stages = [(t, p) for t, p in round_desc if t in (2, 3, 4)]
    cols = []
    for p in range(128):
        s = [0] * 16
        s[p // 8] = 1 << (p % 8)
        for t, par in stages:
            s = apply_stage(t, par, s)
        cols.append(int.from_bytes(bytes(s), "little"))
    return cols


def apply_stage(t, p, s):
    if t == 2:
        return [s[p[i]] for i in range(16)]
    if t == 3:
        s = list(s)
        for w in range(4):
            v = int.from_bytes(bytes(s[4 * w:4 * w + 4]), "little")
            n = p[w]
            v = ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF if n else v
            s[4 * w:4 * w + 4] = list(v.to_bytes(4, "little"))
        return s
    if t == 4:
        out = []
        for c in range(4):
            col = s[4 * c:4 * c + 4]
            for row in range(4):
                acc = 0
                for j in range(4):
                    acc ^= MUL[p[4 * row + j]][col[j]]
                out.append(acc)
        return out
    raise ValueError("not a linear stage")


def transpose_bits(cols, n):
    """cols[p] bit i = L[i][p]. Returns the columns of L^T: cols_T[q] bit p = L[q][p] (row q of L)."""
    rows = [0] * n
    for p, c in enumerate(cols):
        i = 0
        while c:
            if c & 1:
                rows[i] |= 1 << p
            c >>= 1
            i += 1
    return rows


def gf2_rank(vecs):
    basis = {}
    r = 0
    for v in vecs:
        while v:
            h = v.bit_length()
            b = basis.get(h)
            if b is None:
                basis[h] = v
                r += 1
                break
            v ^= b
    return r


def gf2_independent(vecs):
    basis = {}
    for v in vecs:
        while v:
            h = v.bit_length()
            b = basis.get(h)
            if b is None:
                basis[h] = v
                break
            v ^= b
        else:
            return False
    return True


def is_invertible_gf2(cols):
    return gf2_rank(cols) == len(cols)


def byte_dependency(cols, n=16, w=8):
    """dep[i][j] = 1 iff output byte i depends on input byte j (some bit of the w x w block is set)."""
    bm = (1 << w) - 1
    dep = [[0] * n for _ in range(n)]
    for j in range(n):
        for k in range(w):
            c = cols[w * j + k]
            for i in range(n):
                if (c >> (w * i)) & bm:
                    dep[i][j] = 1
    return dep


def dep_density(dep):
    return sum(map(sum, dep)) / (len(dep) * len(dep))


def byte_weight(v, n, w):
    bm = (1 << w) - 1
    return sum(1 for i in range(n) if (v >> (w * i)) & bm)


def single_byte_min(cols, n=16, w=8):
    """Per input byte: min over the 2^w - 1 non-zero values of wt(L x)."""
    res = []
    for j in range(n):
        best = n + 1
        for val in range(1, 1 << w):
            v = 0
            for k in range(w):
                if (val >> k) & 1:
                    v ^= cols[w * j + k]
            best = min(best, byte_weight(v, n, w))
        res.append(best)
    return res


def branch_exact_cols(cols, n=16, w=8, T=5):
    """Exact byte-weight branch number of the binary map with columns `cols` (cols[p] = image of basis vector p)
    up to the total cap T. Returns an int B if B <= T, else ('>=', T + 1).
    There is a non-zero x supported in byte set I with Lx supported in byte set J iff the columns of L restricted to the
    bits of I, after masking out the bits of J, are linearly dependent, i.e. iff rank(L[bits(J^c), bits(I)]) < w|I|."""
    full = (1 << (n * w)) - 1
    bm = (1 << w) - 1
    jmask = [bm << (w * j) for j in range(n)]
    for total in range(2, T + 1):
        for a in range(1, min(n, total - 1) + 1):
            b = total - a
            if b < 1 or b > n:
                continue
            for I in itertools.combinations(range(n), a):
                base = [cols[w * i + k] for i in I for k in range(w)]
                for J in itertools.combinations(range(n), b):
                    m = full
                    for j in J:
                        m ^= jmask[j]
                    if not gf2_independent([v & m for v in base]):
                        return total
    return ('>=', T + 1)


def branch_brute_cols(cols, n, w):
    """Brute force over all non-zero inputs (toy sizes only)."""
    best = None
    for x in range(1, 1 << (n * w)):
        v = 0
        p = 0
        t = x
        while t:
            if t & 1:
                v ^= cols[p]
            t >>= 1
            p += 1
        s = byte_weight(x, n, w) + byte_weight(v, n, w)
        if best is None or s < best:
            best = s
    return best


def wholeround_analysis(round_desc, T=5):
    """Returns dict per direction ('diff','lin'): invertible, per-byte minima, dependency density, exact branch."""
    cols = round_linear_columns(round_desc)
    inv = is_invertible_gf2(cols)
    colsT = transpose_bits(cols, 128)
    dep = byte_dependency(cols)
    depT = byte_dependency(colsT)
    return {
        "diff": dict(invertible=inv, single=single_byte_min(cols), density=dep_density(dep),
                     exact=branch_exact_cols(cols, 16, 8, T) if inv else None),
        "lin": dict(invertible=is_invertible_gf2(colsT), single=single_byte_min(colsT), density=dep_density(depT),
                    exact=branch_exact_cols(colsT, 16, 8, T) if inv else None),
    }


# ---------------------------------------------------------------- selftest
def random_invertible(rng):
    while True:
        m = [rng.randrange(256) for _ in range(16)]
        if is_invertible(m):
            return m


def selftest(n_random=2000, seed=12345):
    # field tables vs bit-serial
    rng = random.Random(seed)
    for _ in range(3000):
        a, b = rng.randrange(256), rng.randrange(256)
        assert MUL[a][b] == gmul_slow(a, b)
    assert all(MUL[a][INV[a]] == 1 for a in range(1, 256))

    def check(m, expected_b, expected_mds=None):
        bd, x, y = branch_support_rank(m)
        bl, xl, yl = branch_support_rank(transpose(m))
        assert verify_witness(m, x, y, bd) and verify_witness(transpose(m), xl, yl, bl)
        assert branch_diff_c(m) == bd and branch_linear_c(m) == bl, "methods disagree"
        assert (bd == 5) == (bl == 5) == is_mds_minors(m)
        if expected_b is not None:
            assert (bd, bl) == expected_b, (bd, bl, expected_b)
        if expected_mds is not None:
            assert is_mds_minors(m) == expected_mds

    ident = [1 if r == c else 0 for r in range(4) for c in range(4)]
    check(ident, (2, 2), False)
    diag = [0] * 16
    for i, d in enumerate((2, 7, 0x53, 0xFF)):
        diag[5 * i] = d
    check(diag, (2, 2), False)
    aes = [2, 3, 1, 1, 1, 2, 3, 1, 1, 1, 2, 3, 3, 1, 1, 2]
    check(aes, (5, 5), True)
    nonmds = [1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 1]  # unit upper bidiagonal
    assert is_invertible(nonmds)
    check(nonmds, (2, 2), False)
    # all entries non-zero but a 2x2 minor singular: first two rows proportional on columns 0,1 (rows [1,2,..],[3,6,..] scaled)
    m = [1, 2, 5, 9, MUL[3][1], MUL[3][2], 7, 11, 4, 8, 6, 3, 13, 2, 9, 5]
    assert is_invertible(m)
    check(m, None, False)
    assert branch_diff(m) <= 4
    singular = [1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 3, 4, 5, 6, 7, 8]
    assert not is_invertible(singular) and not is_mds_minors(singular)
    for f in (branch_support_rank, branch_small_weight, branch_diff, branch_linear):
        try:
            f(singular)
            raise AssertionError("expected ValueError")
        except ValueError:
            pass
    # Cauchy matrices built independently (several parameter sets, including zero)
    cs = 0
    for _ in range(300):
        pool = rng.sample(range(256), 8)
        xs, ys = pool[:4], pool[4:]
        cm = cauchy_matrix(xs, ys)
        check(cm, (5, 5), True)
        check(transpose(cm), (5, 5), True)
        cs += 1
    check(cauchy_matrix([0, 1, 2, 3], [4, 5, 6, 7]), (5, 5), True)
    # random invertible matrices
    cnt = {}
    for _ in range(n_random):
        m = random_invertible(rng)
        bd, bl = branch_diff(m), branch_linear(m)
        assert branch_diff_c(m) == bd and branch_linear_c(m) == bl
        mds = is_mds_minors(m)
        assert mds == (bd == 5) == (bl == 5), (m, mds, bd, bl)
        cnt[(bd, bl)] = cnt.get((bd, bl), 0) + 1
    # toy check of the binary support-rank criterion against brute force
    for (n, w) in ((4, 2), (3, 3), (4, 3), (5, 2)):
        N = n * w
        done = 0
        while done < 120:
            if done % 3 == 0:  # sparse-ish
                cols = [rng.getrandbits(N) & rng.getrandbits(N) | (1 << rng.randrange(N)) for _ in range(N)]
            else:
                cols = [rng.getrandbits(N) for _ in range(N)]
            if gf2_rank(cols) != N:
                continue
            brute = branch_brute_cols(cols, n, w)
            ex = branch_exact_cols(cols, n, w, T=2 * n)
            assert ex == brute, (n, w, ex, brute)
            capped = branch_exact_cols(cols, n, w, T=max(2, brute - 1))
            assert capped == ('>=', max(2, brute - 1) + 1) or brute <= max(2, brute - 1), (capped, brute)
            done += 1
    # whole-round sanity on an identity-like round: permutation only
    perm = list(range(1, 16)) + [0]
    cols = round_linear_columns([(2, perm)])
    assert is_invertible_gf2(cols) and branch_exact_cols(cols, 16, 8, 5) == 2
    print("diffusion selftest ok; random-matrix (B_diff, B_lin) counts:", dict(sorted(cnt.items())),
          "; Cauchy sets:", cs + 1, "; toy criterion cases: 480")


if __name__ == "__main__":
    try:
        selftest()
    except AssertionError as e:
        print("SELFTEST FAILED:", repr(e))
        sys.exit(1)
