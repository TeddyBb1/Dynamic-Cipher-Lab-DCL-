# Profile equivalence analysis (M06, proposal question 3: affine-layer absorption)

**Status: EXPERIMENTAL, unaudited.** Every profile uses an S-box affine-equivalent to the AES S-box; this document gives no evidence of added security. This document counts *structurally different objects* in the DCL-128 profile spaces of generators V2/V3/V4. It makes **no security claim** (section 8). Script: `tools/research/m06_equivalence.py` (Python 3.12, standard library plus numpy for layer matrices; `python -I m06_equivalence.py` about 1 minute, `--selftest` about 20 s). Data: `docs/crypto/data/m06_equivalence.json`. Every number below is read from that file; "exact", "bound" and "sampled" are used in the strict sense of section 7.

## 1. Notation and the cipher being analysed

A profile has 8 rounds. Round `r` (1..8) is `XorRoundKey(k_r)`, `SubstituteBytes(S_r)`, then the layer `L_r` = the three stages P (byte permutation), R (`RotateWords32`), M (`MixColumnsGf256`, matrix `I_4 (x) M`) in a drawn order. State `s_{r+1} = L_r(S_r(s_r + k_r))`, no key after round 8. `S_r(x) = B_r(AES(A_r x + u_r)) + v_r` (V2, V3, V4 alike), `A_r, B_r` in GL(8,2), `u_r, v_r` bytes, applied to each of the 16 bytes. Round keys are treated as 8 independent 128-bit values (the key schedule is out of scope).

Write `Inv(x) = x^254` (`Inv(0) = 0`) on GF(2^8) (polynomial 0x11B). The AES table is `AES(x) = Mc(Inv(x)) + 0x63` with `Mc` the linear (circulant) part. Hence

`S_r = beta_r o Inv o alpha_r`, `alpha_r(x) = A_r x + u_r`, `beta_r(y) = B_r Mc y + (B_r 0x63 + v_r)` (an affine bijection).

The map `(A,u,B,v) -> (alpha, beta)` is a bijection onto AGL(8,2)^2 (`B` -> `B Mc` and `v` -> `B 0x63 + v` are bijections). The generator draws A and B by rejection sampling, i.e. uniformly on GL(8,2).

## 2. Three notions of equivalence

| Name | Definition | Used for |
| :--- | :--- | :--- |
| **E1 literal** | Two objects (S-box tables, layers, round functions `L o S`) are the same function/matrix. | counts of distinct S-box tables, distinct layer matrices, distinct round functions |
| **E2 family** | Profiles P, P' give the same *family* of permutations `{E_k}` up to a bijective reparametrisation of the 8 round keys and fixed input/output maps (`E_k = E'_{kappa(k)}`). XorRoundKey absorbs constants. | which parameters are removable by key reparametrisation |
| **E3 conjugation** | As E2 but additionally the input map `In` and the output map `Out` may be any key-independent affine bijections of GF(2)^128 (equivalently: `E'_{k'} = Out o E_k o In`), and any S-box layer may be replaced by an affine-equivalent one with the neighbouring linear layers conjugated accordingly. | the profile-level class count (section 6) |

Profiles are never E1-identical as serialised objects (the 32-byte seed is part of the DCLP encoding), so "same cipher" always means the function, not the file. E1 is strictly finer than E2, which is finer than E3. Only E1 and E3-type counts are stated as numbers; the subtle part is that E3 does **not** make the profile space collapse (sections 3 and 6).

## 3. What the S-box affine parts can and cannot absorb

### 3.1 The S-box layer is one inversion network

Let `v'_r = B_r 0x63 + v_r`, `Bm_r = B_r Mc`, `T_r = (I_16 (x) A_{r+1}) L_r (I_16 (x) Bm_r)` for r = 1..7, and `kappa_1 = A_1 k_1 + u_1`, `kappa_{r+1} = A_{r+1}(L_r v'_r + k_{r+1}) + u_{r+1}`. Then (identity, finite check in the script)

`E_k = [z -> L_8 Bm_8 z + L_8 v'_8] o Inv_16 o (+kappa_8) o T_7 o Inv_16 o ... o T_1 o Inv_16 o (+kappa_1) o (I (x) A_1)`

where `Inv_16` is the bytewise inversion. Proof: substitute `S_r = Bm_r Inv + v'_r` (linear `L_r` passes `v'_r` through, `A_{r+1}` is linear so it passes the key), and `k -> kappa` is a bijection of GF(2)^128 per round because `A_{r+1}` is invertible. Verified: 40 V3 and 40 V4 profiles, 3 random (key, state) each, canonical form equals the oracle cipher 120/120 and 120/120 (`absorption.canonical_form_verification`).

**What is absorbed.** All constants: `u_1..u_8` and `v_1..v_8` (128 bits per profile) disappear into the round keys (`kappa`) and one key-independent output translation `L_8 v'_8` (public constant, absorbed in `Out` under E3). `A_1` becomes the input map, `L_8 Bm_8` the output map (E3). **What is not absorbed.** `A_{r+1}` and `Bm_r` (r = 1..7) are *moved* into the 128x128 matrices `T_r`, not removed: two profiles with different `A_{r+1}` have different `T_r` (they coincide only through the relations of section 3.3 and 5). The statement "the affine parts can be pushed into the linear layers" is true; the statement "they carry no information" is false at the level of the layer matrices `T_r`.

### 3.2 The irremovable part of an S-box

Every V2/V3/V4 S-box is `beta o AES o alpha`, i.e. in the affine-equivalence class of the AES S-box (equivalently of `Inv`); delta = 4, nonlinearity 112 and degree 7 are class invariants. Up to the affine bijections of the layer *all rounds of all profiles contain the same function `Inv`*. The only S-box information not removable by choice of neighbouring linear layers is therefore the class itself, which is **identical for all profiles**: zero bits of S-box diversity under E3. The S-box affine parts only matter through their products with the layers (`T_r`).

### 3.3 Exact count: how many `(A,u,B,v)` give the same table

Let `G = {(g1,g2) in AGL(8,2)^2 : g2 o AES o g1 = AES}`. Two tuples give the same table iff they differ by an element of `G` (`beta' AES alpha' = beta AES alpha  <=>  (alpha' alpha^-1, beta^-1 beta') in G`), and G acts freely, so every table has exactly `|G|` preimages.

Computation (`part_a`): `Inv o A o Inv` linear is necessary for `(A, u)` to be the input side of an element of G, because the DDT of Inv takes its maximum 4 only at `b = a^-1` (checked for all 255 values of `a`), so `beta Inv alpha = Inv` forces `(A a)^-1 = B^-1 (a^-1)`; an exhaustive constraint-propagation search over all linear bijections `A` with `Inv o A o Inv` linear, normalised by `A(1)=1` (the scalings `x -> c x` are automorphisms because `Inv(c x) = c^-1 Inv(x)`, so this loses nothing), found exactly **8** solutions, the Frobenius powers `x -> x^(2^i)`. Hence 255 x 8 = **2040** linear automorphisms, all of the form `x -> a x^(2^i)`. For each of the 2040 linear parts and each of the 256 translations `u`, the existence of an affine `beta` with `beta o AES o alpha = AES` was tested on the AES table: **only `u = 0` works**, so `|G| = 2040` exactly. (The search over A is exhaustive; its only assumption is the DDT necessity just stated, which was checked. The form `a x^(2^i)` of the solutions was found, not assumed.)

| Quantity | Value | Status |
| :--- | :--- | :--- |
| `|GL(8,2)|` | 5,348,063,769,211,699,200 = 2^62.2137 | exact |
| parameter tuples `(A,u,B,v)` per S-box | `|GL|^2 * 2^16` = 2^140.4274 | exact |
| `|G|` (tuples per table) | 2040 = 255 * 8 (10.994 bits) | exact |
| distinct S-box tables reachable | 918,846,398,289,071,790,808,843,401,377,611,776,000 = 2^129.4331 | exact |

Control: 400 random tuples, each moved by a random element of G, give an identical table in 400/400 cases. Concretely, replacing `alpha` by `alpha' = (x -> a x^(2^i)) o alpha` and `beta` by `beta' = beta o g2` (`g2` the conjugate map computed from the AES table) never changes the table.

### 3.4 How the freedom reduces when A and B are absorbed

* Under E1 for the S-box alone: 140.43 -> 129.43 bits (10.99 bits lost, factor 2040).
* In the network of 3.1 the pair `(A_{r+1}, Bm_r)` and the layer `L_r` enter only through `T_r`. For V4 (where `L_r` commutes with scalars and Frobenius) the relations `(A, L, B) ~ (A m_c^-1, L, m_c B) ~ (A, c^-1 L, m_c B) ~ (A F^-1, L^sigma, F B)` leave `T` unchanged (`m_c`: multiplication by c, `F`: squaring, `L^sigma`: layer with squared matrix entries, still a V4 layer). They generate a free group of order 255 * 255 * 8 = 520,200 (18.99 bits). Finite checks: 720/720 scalar-gauge round-function equalities (`L o S` unchanged when `S -> m_c S`, `L -> L m_c^-1`; the rescaled matrix `c^-1 M` is again a Cauchy matrix with `x -> c x, y -> c y`) and 160/160 Frobenius equalities. For V3 these relations hold only when R is byte-aligned or the scalar can reach M before any bit rotation; no reduction is claimed for V3 (upper bound).

## 4. Layers: exact counts for V4, bounds for V3

Notation: `CC` = column-complete byte permutations = `(4!)^8` = **110,075,314,176** (2^36.68; verified by exhaustive enumeration in the analogue `k = 2,3`: 16 and 46,656 = `(k!)^(2k)`; the V4 draw `24 x Sample` is a bijection onto CC). `|Mc|` below = the set of V3/V4 Cauchy matrices: the 8 elements are an ordered 8-tuple of distinct field elements (`256!/248!` = 16,517,640,193,528,320,000, 2^63.84), but `M_ij = 1/(x_i + y_j)` is unchanged by `(x, y) -> (x + t, y + t)`, and these differences determine `(x,y)` up to `t`, so **`|Mc| = 255*254*...*249` = 64,522,032,005,970,000** (factor 256 exact). W = byte-aligned rotation group (4^4 = 256 elements, 255 non-zero).

### 4.1 V4 (exact if the relation group is complete; otherwise an upper bound, see section 8(c))

Every V4 layer is `Q (I (x) M) P'` with Q, P' byte permutations. Group the six orders (application order) by the position of M:

* *left class* (row blocks are the standard columns): orders `PRM`, `RPM`, `PMR`; layer `= blockdiag(X_{s_w} M) * rho`, where `rho` in CC and `s` in Z4^4 (`s = 0` for `PRM`, `RPM` with `rho = RP` or `PR`; `s` = the rotation vector / 8 for `PMR`);
* *right class*: orders `MPR`, `MRP`, `RMP`; layer `= rho * blockdiag(M X_{s_w})`.

Facts proved in section 5 and checked here: (a) `R P` and `P R` with R in W\{0}, P in CC range over **all of CC**, each element reached by exactly 255 pairs (CC is closed under left and right multiplication by W, the action is free) - this is the specification's "255 rotation vectors give the same layer for every product `RP`"; (b) the group `Z4 x S4` (order 96) acts freely on the abstract triples `(s, M, rho)` with equal layers, and nothing else coincides except through the stabiliser of M; (c) left and right class layers are disjoint.

Distinct layers per round:

`N_V4 = 2 * (256 * CC / 96) * (|Mc| - (7/8) S)`, `S = 3*255*254*252*250 = 12,241,530,000` (Cauchy matrices with a non-trivial stabiliser; relative frequency 2^-22.4).

| Quantity | Value | log2 |
| :--- | :--- | :--- |
| raw draws per round excluding S-box: `CC * 255 * (256!/248!) * 6` | 2,781,822,183,635,595,556,908,800,409,600,000 | 111.0997 |
| **distinct layer matrices per round** `N_V4` | 37,878,836,081,477,851,231,027,200,000 (left = right = 18,939,418,040,738,925,615,513,600,000) | **94.9354** |
| generic formula `2*256*CC*|Mc|/96` (ignores symmetric M) | 37,878,842,369,765,734,707,363,840,000 | 94.9354 |
| draws per distinct layer | 73,440.012 (= 255 * 3 * 96 up to the 2^-22 correction) | 16.164 bits |

Per round the rotation vector (8 bits) is information-free in the 4 of 6 orders where R is adjacent to P (sampled fraction 0.6638, theory 2/3); in the other two it is reduced by the uniform shift (2 bits) that M absorbs. The permutation space 2^36.68 is further reduced by the 24 column permutations of M (4.58 bits) that move into P.

### 4.2 V3 (upper bound only)

V3 has P in S16 minus identity, rotation amounts `Sample(32)^4` (non-zero), same Cauchy step, six orders; raw draws per round 2^130.6757. Proved free actions: (a) a rotation `r_w = b_w + 8 q_w` (b_w < 8) is a bit rotation followed by a byte rotation; the byte part commutes with the bit part and is absorbed by P when R is adjacent to P (verified 335/335 on sampled rounds), so the layer depends on `(b, rho)` with only `8^4 = 4096` classes of R; (b) for M between R and P the group `Z4 x S4` of order 96 acts as in V4 (verified 145/145). With a further factor 4 (byte shift of M's columns) for the adjacent orders:

`N_V3 <= 4 * |Mc| * 4096 * 16! / 4 + 2 * |Mc| * 2^20 * 16! / 96` = 35,020,305,008,430,705,269,412,986,880,000,000 = **2^114.754** (raw draws per bound: 62,086.7, 15.92 bits). Overlaps between orders and symmetric M are not subtracted, so this is an upper bound; no exact count is claimed for V3.

### 4.3 Round functions

If `L o S = L' o S'` for all inputs then `S' o S^-1` is bytewise affine, so `S' = a o S` for an affine bijection `a` and `L' = L a^-1`. Inside the generator image `a` can only be a scalar `m_c` (255 choices; a byte-matrix `a` with `M a^-1` again a Cauchy matrix must be GF(256)-linear), for V4 always, for V3 in the 3 of 6 orders where M comes before R. So the number of distinct V4 round functions per round is `<= tables * N_V4 / 255 = 2^216.37` (bound), and the S-box and the layer cannot be separated by observing a round: only their combination matters.

## 5. Proofs behind sections 3 and 4

1. **Scalars and Frobenius are automorphisms of Inv**: `Inv(a x) = a^-1 Inv(x)`, `Inv(x^2) = Inv(x)^2`, giving 2040 pairs `(x -> a x^(2^i), x -> a^-1 x^(2^i))`. Completeness of the list is the exhaustive search of 3.3.
2. **CC closed under W**: R permutes bytes inside a column, so the column-assignment of every byte is unchanged; `W` acts freely (a non-identity rotation moves some byte inside a column). Hence `P -> RP` maps CC to itself and `{RP : R in W\{0}, P in CC} = CC`, each element 255 times.
3. **Pattern separation**: the byte-support pattern of a left-class layer has standard row blocks and spread column groups; a right-class layer the converse; a left layer equals a right layer only if a column-complete permutation is block structured, which is impossible.
4. **Free action and no other coincidence (left class)**: `blockdiag(X_{s_c} M) rho = blockdiag(X_{s'_c} M') rho'` forces `rho' rho^-1` to be block diagonal with blocks `(X_{s'_c} M')^-1 X_{s_c} M`, which must be permutation matrices `Pi_c`; so `M' = X_{s_c - s'_c} M Pi_c^-1` for every column c with the same M'. When the stabiliser of M in `Z4 x S4` is trivial this forces the same `(d, Pi)` for all four columns, and the relation group is exactly the diagonal `Z4 x S4` acting by `(s, M, rho) -> (s - d, X_d M Pi^-1, (I (x) Pi) rho)`; it is free because `s` and `rho` change. If M has a non-trivial stabiliser the class is larger: class size `96 |Stab|^3` (the correction in `N_V4`). The right class is symmetric (`M' = Pi M X_d`, `rho' = rho (I (x) Pi)^-1`).
5. **Stabiliser**: `X_d M Pi^-1 = M` means `x_{i-d} + x_i = y_j + y_{pi j} = delta` for all i, j. `d = 1,3` would force `x_0 = x_2`; so `d = 2`, `pi` a fixed-point-free involution (3 choices), `x_0 + x_2 = x_1 + x_3 = delta`, y-pairs differing by delta. Counting ordered tuples gives `3*256*255*254*252*250`, divided by 256 for translation = S. Check: the same formula `3 q (q-1)(q-2)(q-4)(q-6)` for q = 8 was confirmed by exhaustive enumeration of all 8! = 40,320 ordered tuples over GF(8) (8,064 symmetric on both sides, 5,040 distinct Cauchy matrices = 40,320 / 8). The stabiliser is at most {id, one involution}.
6. **Exhaustive slice (V4)**: a slice closed under the subgroup `Z4 x <(0 1)>` of order 8 (`s` in Z4^4, `M'` in 8 images of M, `rho` in 16 blockwise-swapped images; 32,768 triples) produced exactly 4,096 = 32,768 / 8 distinct 128x128 layer matrices for both the left and the right class and no overlap between them. So no coincidence beyond the relation group occurs inside the slice.
7. **All 96 images** of 30 sampled rounds (2,880 images) give the same layer matrix and are generator-realisable (Cauchy, column-complete): 2,880/2,880; 960/960 abstraction round trips; 650/650 re-draws of R with a recomputed P for the orders with R adjacent to P.

## 6. Bottom line: effective number of structurally different objects

All numbers are upper bounds on distinct mathematical objects (log2). "Raw" counts the parameter draws.

| Object | V4 | V3 | Status |
| :--- | :--- | :--- | :--- |
| S-box tables per round (E1) | 2^129.43 (raw tuples 2^140.43) | same | exact |
| layers per round (E1) | 2^94.94 (raw draws 2^111.10) | <= 2^114.75 (raw 2^130.68) | V4: exact if the relation group is complete (proved argument, exhaustive slice; completeness beyond the slice not established, section 8(c)), otherwise an upper bound; V3: bound |
| round functions `L o S` per round (E1) | <= 2^216.37 | no reduction claimed beyond layers x tables | bound |
| profile content: 8 x (tables x layers) | <= 2^1794.95 (raw per profile 2^2012.22) | <= 2^1953.49 (raw 2^2168.83) | bound |
| matrices `T_r` per interior round (E3 invariants) | <= 2^200.37 | <= 2^239.18 | bound |
| profile classes under E3: `(prod T_r points) / 2040^8` (division valid as an upper bound because the group acts freely on the T-tuples: a non-trivial `g1` or `g2` changes some `T_{r-1}` or `T_r`; stated here, argued in review A) | <= 2^1314.66 | <= 2^1586.31 | bound |
| profiles reachable by seeds | <= 2^256 | <= 2^256 | by construction |

Reading: (1) the S-box is **one** structure (the inversion) in every profile; its 2^129 table choices matter only through how `A`, `Bm` combine with the layers. (2) The proved equivalences remove 11.0 bits per S-box and 16.2 bits (V4) per layer, about 217 of 2012 raw bits per V4 profile, so the proved relations alone leave a very large parameter space. Whether distinct seeds yield functionally distinct profiles is **not established**: the class count 2^1314 is an upper bound (section 8) and was not shown to be a lower bound, so no statement about collisions between the 2^256 reachable profiles is made. (3) The structural diversity lives in the 128x128 binary matrices `T_r`; the diversity of *nonlinear* components is zero.

### Sampled evidence (2,048 seeds each, 16,384 rounds, status sampled)

| | V3 | V4 |
| :--- | :--- | :--- |
| distinct layer matrices | 16,384 (1.0) | 16,384 (1.0) |
| distinct (permutation, rotation) products | 16,384 | 16,384 |
| distinct S-box tables / Cauchy matrices | 16,384 / 16,384 | 16,384 / 16,384 |
| rotation vectors observed | 16,283 of 2^20 - 1 | 255 of 255 |
| rounds with R adjacent to P | 0.6642 | 0.6638 |
| orders (counts per 16,384) | 2677 - 2768 each | 2679 - 2803 each |
| non-column-complete permutations / symmetric M | - | 0 / 0 |

The sample is **saturated**: with 2^95 to 2^115 layers the expected number of collisions among 16,384 draws is far below 1, so the sampled fraction of distinct layers is 1.0 and the sampled entropy `log2(16,384) = 14` is only a lower bound. It confirms that nothing collides accidentally and that the structural collisions of section 4 are invisible to sampling; they are established by proof, the exhaustive slice and the constructive relation checks, not by the sample.

## 7. Exact, bound and sampled

* **Exact (given the stated hypothesis for the layer count):** `|GL(8,2)|`, `|G| = 2040`, the 2040 / 8 / u = 0 search, number of tables, `CC`, `|Mc|`, the V4 per-round layer count (given the proved stabiliser structure; the correction changes it by a relative 2^-22), the canonical-form identity (finite checks), the V4 relation group (relations checked on 2,880 images; completeness proved, checked exhaustively on a slice and on the GF(8) analogue).
* **Bound:** V3 layers, round functions, all profile-level class counts (they use only relations proved free; additional relations, see section 8, can only lower them).
* **Sampled:** every entry of the sample table; `log2(16,384)` is a lower bound of the entropy, not an estimate of it.

## 8. Non-claims and what is not established

* **No security claim.** Counting distinct objects says nothing about resistance to any attack. A large number of classes does not make an unkeyed or weakly mixing structure strong; equal classes would not make a design weak.
* **Not established:** (a) the exact V3 layer count (only the upper bound; cross-order overlaps and symmetric M not counted); (b) the class counts are upper bounds: *cross-round gauge* freedoms (a byte permutation can slide through a byte-uniform S layer; non-uniform per-byte automorphisms of the S layer and the full group `Aut(Inv_16)` of order `2040^16 * 16!`) were not quantified, because they leave the generator image and can only add coincidences between profiles inside it; the true class count may be smaller than the bounds, by an amount not measured; (c) completeness of the V4 relation group beyond the slice and the proof (a full enumeration of a 2^95 set is impossible); (d) the stabiliser frequency in GF(256) is derived and confirmed on GF(8), not enumerated in GF(256); (e) equivalence when the key schedule is not independent round keys (the key reparametrisation `k -> kappa` is a bijection only of independent 128-bit round keys); (f) V1 layers used by V2, and V2 as a whole, were not enumerated (V2 shares the S-box analysis of section 3); (g) any claim that two *seeds* collide: the 2^256 seed space was not searched.
* The absorption does not show that DCL "is" a standard SPN: it shows that the S-box layers can be taken as `Inv` while the information moves into `T_r`; the `T_r` are not arbitrary (they have the product form of section 3.1).

## 9. Reproduction

`python -I tools/research/m06_equivalence.py` rewrites `docs/crypto/data/m06_equivalence.json` and exits 1 if any check fails (`failed_checks` is empty in the committed JSON); `--selftest` runs a reduced version without writing. The script reuses `dcl_generator_v3_oracle.py`, `dcl_generator_v4_oracle.py` (parameter replay is asserted equal to the oracle output for 40 V3 and 40 V4 profiles) and `dcl_diffusion_oracle.py` (the numpy layer builder equals `round_linear_columns` on 16 layers). Seeds are `SHA-256("DCL-M06-equivalence-v1" || version || index)`.
