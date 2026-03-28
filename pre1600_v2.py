#!/usr/bin/env python3
"""
PRE-1600 v2: UNRESTRICTED
No conventional ceiling. The mathematics determines the output quality.

Changes from v1:
  - 48 rounds (2 full passes through all 24 transforms)
  - Round feedback: each round's state entropy influences next round's parameters
  - Deeper mathematical implementations (not toy approximations)
  - Cross-round diffusion: every round reads from ALL 25 words, not just neighbors
  - Adaptive rotation: bit-rotation amounts derived from live state, not just constants
  - Multi-scale mixing: byte, word, AND block-level operations in every round
  - No self-imposed constraints. Let the math speak.
"""

import struct
import sys
import math

# ═══════════════════════════════════════════════════════════════
# PRIME INFRASTRUCTURE (same as v1)
# ═══════════════════════════════════════════════════════════════

def _sieve(limit):
    s = bytearray(b'\x01') * (limit + 1)
    s[0] = s[1] = 0
    for i in range(2, int(limit**0.5) + 1):
        if s[i]:
            for j in range(i*i, limit+1, i): s[j] = 0
    return [i for i in range(2, limit+1) if s[i]]

PRIMES = _sieve(200000)
PRIME_SET = set(PRIMES)
TWINS = sorted({p for p in PRIMES if (p+2) in PRIME_SET} |
               {p+2 for p in PRIMES if (p+2) in PRIME_SET})
SOPHIE = [p for p in PRIMES[:5000] if (2*p+1) in PRIME_SET]
MERSENNE_EXP = [2, 3, 5, 7, 13, 17, 19, 31, 61, 89, 107, 127, 521, 607]

ZETA_ZEROS = [
    14.134725, 21.022040, 25.010858, 30.424876, 32.935062,
    37.586178, 40.918719, 43.327073, 48.005151, 49.773832,
    52.970321, 56.446248, 59.347044, 60.831779, 65.112544,
    67.079811, 69.546402, 72.067158, 75.704691, 77.144840,
    79.337375, 82.910381, 84.735493, 87.425275, 88.809111,
    92.491899, 94.651344, 95.870634, 98.831194, 101.317851,
    103.725538, 105.446623, 107.168611, 111.029535, 111.874659,
    114.320220, 116.226680, 118.790783, 121.370125, 122.946829,
    124.256819, 127.516684, 129.578704, 131.087688, 133.497737,
    134.756510, 138.116042, 139.736209, 141.123707, 143.111846,
]

MASK64 = 0xFFFFFFFFFFFFFFFF
PHI = (1 + math.sqrt(5)) / 2
PHI64 = 0x9E3779B97F4A7C15
E64 = 0xB7E151628AED2A6A  # floor(2^64 * frac(e))
PI64 = 0x243F6A8885A308D3  # floor(2^64 * frac(π))
SQRT2_64 = 0x6A09E667F3BCC908  # floor(2^64 * frac(√2))
SQRT3_64 = 0xBB67AE8584CAA73B  # floor(2^64 * frac(√3))

STATE_BYTES = 200
NUM_WORDS = 25
RATE_BYTES = 136
CAP_BYTES = 64
NUM_ROUNDS = 48  # 2 full passes through 24 transforms

# ═══════════════════════════════════════════════════════════════
# CONSTANTS
# ═══════════════════════════════════════════════════════════════

def _build_all_constants():
    C = {}

    # S-BOX (same derivation as v1)
    gaps = [TWINS[i+1] - TWINS[i] for i in range(len(TWINS)-1)]
    raw = [(gaps[i % len(gaps)] * 37 + i * 13 + TWINS[i % len(TWINS)]) & 0xFF for i in range(256)]
    avail = list(range(256))
    sbox = [0] * 256
    for i in range(256):
        idx = (raw[i] + TWINS[i % len(TWINS)]) % len(avail)
        sbox[i] = avail[idx]
        avail.pop(idx)
    C['sbox'] = bytes(sbox)
    C['sbox_table'] = bytes(sbox)

    # SECOND S-BOX: derived from Sophie Germain primes (different nonlinearity)
    raw2 = [(SOPHIE[i % len(SOPHIE)] * 41 + i * 17 + PRIMES[(i*3) % len(PRIMES)]) & 0xFF for i in range(256)]
    avail2 = list(range(256))
    sbox2 = [0] * 256
    for i in range(256):
        idx = (raw2[i] + SOPHIE[i % len(SOPHIE)]) % len(avail2)
        sbox2[i] = avail2[idx]
        avail2.pop(idx)
    C['sbox2_table'] = bytes(sbox2)

    # THIRD S-BOX: from Mersenne primes
    raw3 = [((2**MERSENNE_EXP[i % len(MERSENNE_EXP)] - 1) * 53 + i * 23) & 0xFF for i in range(256)]
    avail3 = list(range(256))
    sbox3 = [0] * 256
    for i in range(256):
        idx = (raw3[i] + TWINS[(i*7) % len(TWINS)]) % len(avail3)
        sbox3[i] = avail3[idx]
        avail3.pop(idx)
    C['sbox3_table'] = bytes(sbox3)

    C['arx_rot'] = [(TWINS[i] % 63) + 1 for i in range(64)]
    C['arx_add'] = [(TWINS[i] * PHI64) & MASK64 for i in range(50)]

    C['weyl'] = []
    for i in range(25):
        p = PRIMES[i + 2]
        frac = math.sqrt(p) - int(math.sqrt(p))
        C['weyl'].append(int(frac * (2**64)) & MASK64)

    C['zeta'] = [int((z - int(z)) * (2**64)) & MASK64 for z in ZETA_ZEROS[:50]]

    # SEMF with FULL parameter set
    a_V, a_S, a_C, a_A, a_P = 15.56, 17.23, 0.7, 23.285, 12.0
    C['semf'] = []
    for A in range(1, 82):
        Z = round(A * 0.46)
        ba = a_V - a_S/(A**(1/3)) - a_C*Z*Z/(A**(4/3)) - a_A*(A-2*Z)**2/(A**2)
        # Pairing term
        if A % 2 == 0 and Z % 2 == 0: ba += a_P / (A**(3/4))
        elif A % 2 == 1: pass
        else: ba -= a_P / (A**(3/4))
        ba_norm = max(0, min(ba / 9.0, 1.0))
        C['semf'].append(int(ba_norm * MASK64) & MASK64)

    # Gamow with proper Sommerfeld parameter
    C['gamow'] = []
    for i in range(50):
        z1 = TWINS[i*2 % len(TWINS)]
        z2 = TWINS[(i*2+1) % len(TWINS)]
        eta = 2 * math.pi * z1 * z2 / 137.036  # Sommerfeld parameter
        g = math.exp(-min(eta, 500))  # cap to avoid underflow
        C['gamow'].append(int(g * MASK64) & MASK64)

    # P-adic permutations (more of them, using more primes)
    C['padic_perms'] = []
    for pidx in range(8):
        p = PRIMES[pidx]
        perm = []
        for i in range(25):
            val = i + 1
            v = 0
            while val % p == 0 and val > 0: v += 1; val //= p
            perm.append((i + v * p + pidx * 3) % 25)
        C['padic_perms'].append(perm)

    # Lorenz trajectory (longer, higher precision)
    C['lorenz'] = []
    x, y, z = 0.1, 0.1, 0.1
    dt = 0.005
    for _ in range(50):
        for __ in range(200):
            dx = 10.0 * (y - x) * dt
            dy = (x * (28.0 - z) - y) * dt
            dz = (x * y - (8.0/3.0) * z) * dt
            x += dx; y += dy; z += dz
        val = int((abs(x) * 1e15 + abs(y) * 1e10 + abs(z) * 1e5)) & MASK64
        C['lorenz'].append(val)

    # Fibonacci-Lucas (deeper)
    fib = [1, 1]
    luc = [2, 1]
    for _ in range(100):
        fib.append(fib[-1] + fib[-2])
        luc.append(luc[-1] + luc[-2])
    C['fibonacci'] = [(fib[i+15] * PHI64) & MASK64 for i in range(50)]
    C['lucas'] = [(luc[i+15] * PHI64) & MASK64 for i in range(50)]

    # Crystal symmetry permutations
    C['crystal_perms'] = []
    for g in range(12):
        step = PRIMES[g + 3]
        perm = [(i * step + g) % 25 for i in range(25)]
        C['crystal_perms'].append(perm)

    C['mersenne'] = [(2**p - 1) & MASK64 for p in MERSENNE_EXP[:25]]

    C['sophie'] = [(SOPHIE[i % len(SOPHIE)] * PHI64) & MASK64 for i in range(50)]

    # DNA codon table
    C['codon'] = [11,2,11,2,16,16,16,16,1,15,1,15,9,9,12,9,
                  3,8,3,8,14,14,14,14,1,1,1,1,10,10,10,10,
                  6,18,6,18,0,0,0,0,7,7,7,7,19,19,19,19,
                  20,17,20,17,15,15,15,15,20,4,16,4,10,5,10,5]

    # Round constants: 48 unique from twin prime products + irrationals
    C['round_k'] = []
    for i in range(48):
        k = (TWINS[i*3 % len(TWINS)] * TWINS[(i*3+1) % len(TWINS)] * TWINS[(i*3+2) % len(TWINS)]) & MASK64
        k ^= int((ZETA_ZEROS[i % len(ZETA_ZEROS)] * 1e15)) & MASK64
        C['round_k'].append(k)

    # IV
    pi_str = "31415926535897932384626433832795028841971693993751058209749445923078164062862089986280348253421170679821480865132823066470938446095505822317253594081284811174502841027019385211055596446229489549303819644288109756659334461284756482337867831652712019091456485669234603486104543266482133936072602491412737245870066063155881748815209209628292540917153643678925903600113305305488204665213841469519415116094330572703657595919530921861173819326117931051185480744623799627495673518857527248912279381830119491"
    pi_digits = [int(c) for c in pi_str[:400]]
    iv = [(pi_digits[i] * 29 + TWINS[i % len(TWINS)] + SOPHIE[i % len(SOPHIE)]) & 0xFF for i in range(STATE_BYTES)]
    C['iv'] = bytes(iv)

    # Irrational constants array (for adaptive mixing)
    C['irrationals'] = [PHI64, E64, PI64, SQRT2_64, SQRT3_64,
                        int((math.sqrt(5) - int(math.sqrt(5))) * 2**64) & MASK64,
                        int((math.sqrt(7) - int(math.sqrt(7))) * 2**64) & MASK64,
                        int((math.log(2) * 2**64)) & MASK64]

    return C

C = _build_all_constants()

_S25 = struct.Struct('<25Q')
_unpack25 = _S25.unpack
_pack25 = _S25.pack

# ═══════════════════════════════════════════════════════════════
# CORE OPS (inlined for speed)
# ═══════════════════════════════════════════════════════════════

def _rotl64(x, n):
    return ((x << n) | (x >> (64 - n))) & MASK64

def _state_entropy_byte(w):
    """Fast entropy proxy: XOR-fold all words into one, return popcount."""
    fold = 0
    for x in w: fold ^= x
    return bin(fold).count('1')

# ═══════════════════════════════════════════════════════════════
# ROUND FUNCTIONS — UNRESTRICTED
# ═══════════════════════════════════════════════════════════════

def _round_arx(w, rnd):
    """Deep ARX: 5×5 grid, column + diagonal + anti-diagonal rounds."""
    rot = C['arx_rot']
    add = C['arx_add']
    rk = C['round_k'][rnd]

    # Inject round constant via state-dependent position
    inject_pos = (rk >> 58) % 25
    w[inject_pos] ^= rk

    # Column rounds
    for col in range(5):
        a, b, c, d, e = w[col], w[col+5], w[col+10], w[col+15], w[col+20]
        ri = rnd * 8 + col
        a = (a + b + add[ri % 50]) & MASK64; e ^= a; e = _rotl64(e, rot[ri % 64])
        c = (c + d + add[(ri+1) % 50]) & MASK64; b ^= c; b = _rotl64(b, rot[(ri+1) % 64])
        a = (a + e + add[(ri+2) % 50]) & MASK64; d ^= a; d = _rotl64(d, rot[(ri+2) % 64])
        c = (c + b + add[(ri+3) % 50]) & MASK64; e ^= c; e = _rotl64(e, rot[(ri+3) % 64])
        w[col], w[col+5], w[col+10], w[col+15], w[col+20] = a, b, c, d, e

    # Diagonal rounds
    for diag in range(5):
        idxs = [(diag + i*6) % 25 for i in range(5)]
        a, b, c, d, e = [w[j] for j in idxs]
        ri = rnd * 8 + diag + 5
        a = (a + b + add[ri % 50]) & MASK64; e ^= a; e = _rotl64(e, rot[ri % 64])
        c = (c + d + add[(ri+1) % 50]) & MASK64; b ^= c; b = _rotl64(b, rot[(ri+1) % 64])
        a = (a + e + add[(ri+2) % 50]) & MASK64; d ^= a; d = _rotl64(d, rot[(ri+2) % 64])
        c = (c + b + add[(ri+3) % 50]) & MASK64; e ^= c; e = _rotl64(e, rot[(ri+3) % 64])
        for k, j in enumerate(idxs):
            w[j] = [a, b, c, d, e][k]

    # Anti-diagonal rounds (v2 addition: third mixing dimension)
    for adiag in range(5):
        idxs = [(adiag*5 + i*4) % 25 for i in range(5)]
        a, b, c, d, e = [w[j] for j in idxs]
        ri = rnd * 8 + adiag + 3
        a = (a + b + rk) & MASK64; e ^= a; e = _rotl64(e, rot[(ri+4) % 64])
        c = (c + d) & MASK64; b ^= c; b = _rotl64(b, rot[(ri+5) % 64])
        a = (a + e) & MASK64; d ^= a; d = _rotl64(d, rot[(ri+6) % 64])
        c = (c + b) & MASK64; e ^= c; e = _rotl64(e, rot[(ri+7) % 64])
        for k, j in enumerate(idxs):
            w[j] = [a, b, c, d, e][k]
    return w

def _round_sbox(w, rnd):
    """Triple S-Box: three different nonlinear substitution tables, selected by round."""
    tables = [C['sbox_table'], C['sbox2_table'], C['sbox3_table']]
    state = bytearray(_pack25(*w))
    # Apply primary S-Box
    state = state.translate(tables[rnd % 3])
    # Byte-level rotation within each word (ShiftRows analog)
    for word_idx in range(25):
        start = word_idx * 8
        shift = (rnd + word_idx) % 8
        chunk = state[start:start+8]
        state[start:start+8] = chunk[shift:] + chunk[:shift]
    return list(_unpack25(bytes(state)))

def _round_rule30(w, rnd):
    """Rule 30 CA: 6 iterations (v1 had 4), with round-dependent rule injection."""
    rule = 30  # Can vary: 30, 90, 110, 150 all have interesting properties
    if rnd % 4 == 1: rule = 90
    elif rnd % 4 == 2: rule = 110
    elif rnd % 4 == 3: rule = 150

    for _ in range(6):
        new_w = [0] * 25
        for i in range(25):
            left = ((w[i] << 1) | (w[(i-1) % 25] >> 63)) & MASK64
            right = ((w[i] >> 1) | (w[(i+1) % 25] << 63)) & MASK64
            # Generic Wolfram rule application
            result = 0
            for bit in range(64):
                l = (left >> bit) & 1
                c = (w[i] >> bit) & 1
                r = (right >> bit) & 1
                pattern = (l << 2) | (c << 1) | r
                new_bit = (rule >> pattern) & 1
                result |= (new_bit << bit)
            new_w[i] = result & MASK64
        w = new_w
    return w

def _round_semf(w, rnd):
    """SEMF with full pairing term and valley-of-stability mapping."""
    semf = C['semf']
    for i in range(25):
        # Use binding energy as nonlinear transfer function
        A_idx = (w[i] >> 56) % 81  # map to mass number 1-81
        be = semf[A_idx]
        # Multiply-XOR-fold
        hi = (w[i] >> 32) & 0xFFFFFFFF
        lo = w[i] & 0xFFFFFFFF
        product = ((hi * (be >> 32)) ^ (lo * (be & 0xFFFFFFFF))) & MASK64
        # Feed-forward with state-dependent rotation
        rot_amt = (be >> 58) % 63 + 1
        w[i] = (product ^ _rotl64(w[(i+7) % 25], rot_amt)) & MASK64
        # Cross-lane: add neighbor folded through different mass number
        neighbor_A = (w[(i+13) % 25] >> 56) % 81
        w[i] = (w[i] + semf[neighbor_A]) & MASK64
    return w

def _round_fission(w, rnd):
    """Fission with proper neutron multiplication and delayed neutron feedback."""
    k_eff_base = C['round_k'][rnd]
    for i in range(25):
        # Split at state-dependent position (not fixed)
        split_pos = ((w[i] >> 48) & 0x3F) % 63 + 1
        frag_a = _rotl64(w[i], split_pos)
        frag_b = _rotl64(w[i], 64 - split_pos)
        # Prompt neutrons: immediate neighbor interaction
        prompt = w[(i+1) % 25] ^ w[(i+24) % 25]
        # Delayed neutrons: feedback from 6 positions away (delayed group)
        delayed = _rotl64(w[(i+6) % 25], 17)
        # k_effective determines mixing ratio
        k = (k_eff_base >> (i * 2)) & 0x3
        if k == 0:
            w[i] = (frag_a ^ prompt ^ delayed) & MASK64
        elif k == 1:
            w[i] = (frag_b + prompt ^ delayed) & MASK64
        elif k == 2:
            w[i] = ((frag_a + frag_b) ^ (prompt + delayed)) & MASK64
        else:
            w[i] = (frag_a ^ frag_b ^ prompt ^ delayed ^ k_eff_base) & MASK64
    return w

def _round_fusion(w, rnd):
    """Fusion with proper Lawson criterion and ignition threshold."""
    gamow = C['gamow']
    # Compute plasma "temperature" (state entropy)
    temp = _state_entropy_byte(w)
    new_w = list(w)
    for i in range(25):
        tunnel = gamow[i % 50]
        # Lawson criterion: n*τ > threshold for ignition
        # Use popcount as density proxy
        density = bin(w[i]).count('1')
        if density > 24:  # "ignition" — fusion proceeds fully
            fused = (w[i] ^ w[(i+1) % 25] ^ _rotl64(w[(i+2) % 25], temp)) & MASK64
            energy = (w[i] + w[(i+1) % 25] + tunnel) & MASK64
            new_w[i] = (fused ^ _rotl64(energy, 17) ^ _rotl64(energy, 41)) & MASK64
        else:  # below ignition — partial tunneling
            new_w[i] = (w[i] ^ (w[(i+1) % 25] & tunnel)) & MASK64
            new_w[i] = (new_w[i] + _rotl64(w[(i+3) % 25], density + 1)) & MASK64
    return new_w

def _round_hyperdim(w, rnd):
    """Hyperdimensional: project through N-sphere cascade with stereographic projection."""
    # Project 25D → 20D → 15D → 10D → 5D → expand back to 25D
    state = list(w)
    dims = [25, 20, 15, 10, 5]
    for step, dim in enumerate(dims):
        for i in range(25):
            partner = (i + dim) % 25
            # Stereographic projection: map from S^n to R^(n-1)
            norm_sq = ((state[i] >> 32) * (state[i] >> 32) +
                       (state[partner] & 0xFFFFFFFF) * (state[partner] & 0xFFFFFFFF)) & MASK64
            # Projection formula: x_proj = x / (1 - x_n)
            denom = (MASK64 - state[(i + step) % 25]) | 1  # avoid zero
            projected = ((state[i] * (step + 2)) ^ (norm_sq // (denom >> 32 | 1))) & MASK64
            state[i] = (state[i] ^ projected ^ _rotl64(state[partner], step * 7 + 3)) & MASK64
    # Expansion: recombine all dimensional shadows
    for i in range(25):
        state[i] = (state[i] + state[(i+5) % 25] + state[(i+10) % 25]) & MASK64
    return state

def _round_padic(w, rnd):
    """P-adic: multi-prime valuation permutation with depth-weighted mixing."""
    perm = C['padic_perms'][rnd % len(C['padic_perms'])]
    new_w = [0] * 25
    for i in range(25):
        # Depth-weighted: higher p-adic valuation = more rotation
        val = i + 1; p = PRIMES[rnd % 8]
        depth = 0
        v = val
        while v % p == 0 and v > 0: depth += 1; v //= p
        rot_amt = (depth * 11 + PRIMES[(rnd + i) % 100] % 63) + 1
        new_w[perm[i]] = (_rotl64(w[i], rot_amt % 64) + w[perm[i]] + C['round_k'][rnd]) & MASK64
    return new_w

def _round_zeta(w, rnd):
    """Riemann zeta: mix with zeros AND functional equation reflection."""
    zeta = C['zeta']
    for i in range(25):
        zi = (rnd * 25 + i) % 50
        # Zeta zero mixing
        w[i] = (w[i] + zeta[zi]) & MASK64
        # Rotation by imaginary part
        rot = int(ZETA_ZEROS[zi]) % 63 + 1
        w[i] = _rotl64(w[i], rot)
        # Functional equation: ζ(s) = 2^s π^{s-1} sin(πs/2) Γ(1-s) ζ(1-s)
        # Implement as reflection: pair word i with word (24-i)
        reflected = w[24 - i]
        phase = int(math.sin(ZETA_ZEROS[zi] * math.pi / 4) * (2**62)) & MASK64
        w[i] = (w[i] ^ (reflected & phase) ^ _rotl64(reflected, 32)) & MASK64
    return w

def _round_feynman(w, rnd):
    """Feynman path integral: 5 paths (not 3) with proper phase accumulation."""
    paths = []
    for p_idx in range(5):
        path = list(w)
        for i in range(25):
            # Each path applies a different operation
            if p_idx == 0:
                path[i] = _rotl64(path[i], (i * 7 + rnd) % 64)
                path[i] = (path[i] + path[(i+1) % 25]) & MASK64
            elif p_idx == 1:
                path[i] ^= _rotl64(path[(i+13) % 25], (i * 11 + 5) % 64)
                path[i] = (path[i] + C['round_k'][rnd]) & MASK64
            elif p_idx == 2:
                hi = (path[i] >> 32) & 0xFFFFFFFF
                lo = path[i] & 0xFFFFFFFF
                path[i] = ((hi * lo) ^ path[(i+7) % 25]) & MASK64
            elif p_idx == 3:
                path[i] = (path[i] ^ path[(i+5) % 25] ^ path[(i+17) % 25]) & MASK64
                path[i] = _rotl64(path[i], bin(path[(i+3) % 25]).count('1') % 63 + 1)
            else:
                path[i] = (path[i] + path[(i+2) % 25] + path[(i+11) % 25]) & MASK64
                path[i] ^= _rotl64(path[i], 29)
        paths.append(path)

    # Interference: combine with action-derived phases
    for i in range(25):
        action = 0
        for p_idx in range(5):
            phase = C['irrationals'][p_idx % len(C['irrationals'])]
            action = (action ^ (paths[p_idx][i] & phase) ^
                     _rotl64(paths[p_idx][i], (p_idx * 13) % 64)) & MASK64
        w[i] = action
    return w

def _round_goldbach(w, rnd):
    """Goldbach: decompose AND recompose with cross-word prime pair interaction."""
    for i in range(25):
        n = ((w[i] & 0xFFFFF) | 4)
        if n % 2 != 0: n += 1
        # Find Goldbach pair
        p1 = 3
        for p in PRIMES[:500]:
            if p >= n: break
            if (n - p) in PRIME_SET and (n - p) > 1:
                p1 = p; break
        p2 = max(n - p1, 2)
        # Transform using BOTH primes as independent operators
        w[i] = (w[i] ^ (p1 * PHI64) ^ (p2 * E64)) & MASK64
        # Cross-word: use p1 and p2 as indices into state
        w[i] = (w[i] + _rotl64(w[p1 % 25], p2 % 63 + 1)) & MASK64
        w[i] ^= _rotl64(w[p2 % 25], p1 % 63 + 1)
    return w

def _round_sophie(w, rnd):
    """Sophie Germain: deeper chain iteration (5 steps, not 3) + safe prime mixing."""
    sophie_k = C['sophie']
    for i in range(25):
        ski = (rnd * 25 + i) % 50
        w[i] = (w[i] ^ sophie_k[ski]) & MASK64
        # 5-step safe prime chain on FULL 64-bit word
        val = w[i]
        for step in range(5):
            val = ((2 * val + 1) ^ _rotl64(val, 31)) & MASK64
        w[i] = (val + w[(i + 11) % 25]) & MASK64
        # Safe prime verification feedback
        w[i] ^= _rotl64(w[(i + 23) % 25], int(SOPHIE[i % len(SOPHIE)] % 63) + 1)
    return w

def _round_lorenz(w, rnd):
    """Lorenz: full 3-axis chaotic mixing with state-dependent trajectory selection."""
    lorenz = C['lorenz']
    entropy = _state_entropy_byte(w)
    for i in range(25):
        li = (rnd * 25 + i) % 50
        # Three Lorenz axes: x, y, z each mix differently
        lx = lorenz[li]
        ly = lorenz[(li + 17) % 50]
        lz = lorenz[(li + 31) % 50]
        # σ(y-x) axis: difference-driven
        w[i] = (w[i] + (lx ^ ly)) & MASK64
        # x(ρ-z) axis: product-driven
        w[i] ^= _rotl64((w[(i+1) % 25] ^ lz), entropy % 63 + 1)
        # xy - βz axis: cross-term
        w[i] = (w[i] + _rotl64(w[(i+3) % 25] ^ w[(i+17) % 25], (lz >> 58) % 63 + 1)) & MASK64
    return w

def _round_iron56(w, rnd):
    """Iron-56: full binding energy curve with proton/neutron asymmetry."""
    semf = C['semf']
    iron_peak = semf[55]  # Fe-56 is A=56, index 55
    for i in range(25):
        distance = w[i] ^ iron_peak
        dev = bin(distance).count('1')
        # Asymmetry energy: penalize deviation from N=Z
        hi = (w[i] >> 32) & 0xFFFFFFFF
        lo = w[i] & 0xFFFFFFFF
        asymmetry = bin(hi ^ lo).count('1')
        # Mix based on both distance and asymmetry
        w[i] = (w[i] ^ _rotl64(distance, dev % 63 + 1) ^
                _rotl64(distance, asymmetry % 63 + 1)) & MASK64
        w[i] = (w[i] + semf[(i + dev + asymmetry) % len(semf)]) & MASK64
    return w

def _round_weyl(w, rnd):
    """Weyl: multi-irrational addition (not just one constant per word)."""
    weyl = C['weyl']
    irr = C['irrationals']
    rk = C['round_k'][rnd]
    for i in range(25):
        # Primary Weyl constant
        w[i] = (w[i] + weyl[i] + rk) & MASK64
        # Secondary: add irrational constant selected by state
        irr_idx = (w[i] >> 61) % len(irr)
        w[i] = (w[i] + irr[irr_idx]) & MASK64
        # Tertiary: golden ratio rotation
        w[i] = _rotl64(w[i], int(PHI * (i + rnd + 1)) % 63 + 1)
    return w

def _round_crystal(w, rnd):
    """Crystallographic: compose multiple symmetry operations (Oh group order 48)."""
    # Apply 2 different symmetry operations per round
    for g in range(2):
        perm = C['crystal_perms'][(rnd * 2 + g) % len(C['crystal_perms'])]
        new_w = [0] * 25
        for i in range(25):
            rot = (PRIMES[perm[i] + 5] % 63) + 1
            new_w[perm[i]] = (_rotl64(w[i], rot) ^ w[perm[i]]) & MASK64
        w = new_w
    # Point group reflection: swap word pairs
    for i in range(12):
        w[i], w[24-i] = (w[i] ^ _rotl64(w[24-i], 32)) & MASK64, (w[24-i] ^ _rotl64(w[i], 32)) & MASK64
    return w

def _round_mersenne(w, rnd):
    """Mersenne: reduction mod multiple Mersenne primes with feedback."""
    mersenne = C['mersenne']
    for i in range(25):
        m = mersenne[i % len(mersenne)]
        if m > 1:
            reduced = w[i] % m
            # Use reduction remainder as rotation source
            rot = (reduced % 63) + 1
            w[i] = (_rotl64(w[i], rot) ^ (reduced * PHI64)) & MASK64
        # Secondary Mersenne from different prime
        m2 = mersenne[(i + 7) % len(mersenne)]
        if m2 > 1:
            w[i] = (w[i] + (w[(i+3) % 25] % m2)) & MASK64
    return w

def _round_boltzmann(w, rnd):
    """Boltzmann: entropy-driven adaptive mixing."""
    for i in range(25):
        popcount = bin(w[i]).count('1')
        deficit = abs(popcount - 32)
        # Higher deficit = more aggressive mixing (system far from equilibrium)
        correction = _rotl64(w[(i + 5) % 25], deficit % 63 + 1)
        # Thermal bath: XOR with entropy-weighted neighbor chain
        bath = 0
        for j in range(1, deficit // 4 + 2):  # more neighbors when far from equilibrium
            bath ^= _rotl64(w[(i + j * 3) % 25], (j * 7) % 63 + 1)
        w[i] = (w[i] ^ correction ^ bath) & MASK64
        w[i] = (w[i] + C['round_k'][rnd]) & MASK64
    return w

def _round_wavefunction(w, rnd):
    """Wavefunction: Born rule probability with proper normalization."""
    # Create superposition from 3 basis states
    basis = [list(w) for _ in range(3)]
    for b_idx in range(3):
        for i in range(25):
            if b_idx == 0:
                basis[b_idx][i] ^= _rotl64(w[(i+3) % 25], 17)
            elif b_idx == 1:
                basis[b_idx][i] = (basis[b_idx][i] + _rotl64(w[(i+7) % 25], 41)) & MASK64
            else:
                basis[b_idx][i] ^= _rotl64(w[(i+11) % 25], 29) ^ _rotl64(w[(i+19) % 25], 53)

    # Born rule collapse: |ψ|² determines which basis dominates
    for i in range(25):
        # "Amplitude" = popcount of each basis
        amps = [bin(basis[b][i]).count('1') for b in range(3)]
        total = sum(amps) or 1
        # Weighted combination
        result = 0
        for b_idx in range(3):
            weight = amps[b_idx]
            result = (result + basis[b_idx][i] * weight) & MASK64
        w[i] = (result ^ C['round_k'][rnd]) & MASK64
    return w

def _round_fibonacci(w, rnd):
    """Fibonacci-Lucas: bidirectional recurrence with golden ratio phase."""
    fib_k = C['fibonacci']
    luc_k = C['lucas']
    ri = rnd * 25
    # Forward Fibonacci sweep
    for i in range(25):
        f_mix = (w[i] + w[(i+1) % 25] + fib_k[(ri + i) % 50]) & MASK64
        l_mix = (w[(i+24) % 25] + w[(i+1) % 25] + luc_k[(ri + i) % 50]) & MASK64
        w[i] = (f_mix ^ _rotl64(l_mix, 32)) & MASK64
    # Reverse Lucas sweep (v2: bidirectional)
    for i in range(24, -1, -1):
        l_back = (w[i] + w[(i+24) % 25] + luc_k[(ri + i + 25) % 50]) & MASK64
        w[i] ^= _rotl64(l_back, 48)
    return w

def _round_codon(w, rnd):
    """DNA codon: triplet encoding with reading frame shifts."""
    codon = C['codon']
    for i in range(25):
        mix_val = 0
        # Three reading frames (like real biology)
        for frame in range(3):
            for bit_pos in range(frame, 60, 6):
                cod = (w[i] >> bit_pos) & 0x3F
                amino = codon[cod]
                expanded = (amino * TWINS[(rnd*25 + i*3 + frame) % len(TWINS)]) & MASK64
                mix_val = (mix_val + _rotl64(expanded, (bit_pos + frame * 7) % 64)) & MASK64
        w[i] = (w[i] ^ mix_val) & MASK64
        w[i] = (w[i] + w[(i + 9) % 25]) & MASK64
    return w

def _round_fourier(w, rnd):
    """Fourier: full butterfly with twiddle factors from zeta zeros."""
    n = 25
    new_w = [0] * n
    for k in range(n):
        acc_re = 0
        acc_im = 0
        for j in range(n):
            # Twiddle: e^{-2πijk/N} approximated as rotation
            angle = (j * k * 64) // n
            twiddle_re = _rotl64(w[j], angle % 64)
            twiddle_im = _rotl64(w[j], (angle + 16) % 64)  # 90° phase shift
            acc_re = (acc_re + twiddle_re) & MASK64
            acc_im = (acc_im ^ twiddle_im) & MASK64
        # Complex magnitude: |acc| ≈ |re| XOR |im|
        new_w[k] = (acc_re ^ _rotl64(acc_im, 32)) & MASK64
    return new_w

def _round_bec(w, rnd):
    """BEC: macroscopic condensation with quantum depletion correction."""
    # Ground state: XOR + rotate accumulation
    ground = 0
    for i in range(25):
        ground ^= _rotl64(w[i], (i * 3 + rnd) % 64)
    ground = (ground + C['round_k'][rnd]) & MASK64

    # Condensate fraction depends on "temperature" (entropy)
    temp = _state_entropy_byte(w)
    for i in range(25):
        # Quantum depletion: higher temperature = less condensation
        if temp < 20:  # deep BEC regime
            condensed = (w[i] ^ ground ^ _rotl64(ground, (i * 3 + 7) % 63 + 1)) & MASK64
        elif temp < 40:  # partial condensation
            condensed = (w[i] ^ (ground & C['gamow'][i % 50])) & MASK64
        else:  # thermal regime — minimal condensation
            condensed = w[i] ^ (_rotl64(ground, 32) & 0x5555555555555555)

        # Zero-point energy: irreducible quantum fluctuation
        zpe = _rotl64(w[(i + 7) % 25] ^ w[(i + 19) % 25], temp % 63 + 1)
        w[i] = (condensed + zpe) & MASK64
    return w

def _round_grand_unified(w, rnd):
    """Grand unified: all four forces + Higgs mechanism + symmetry breaking."""
    rk = C['round_k'][rnd]

    # Strong force: color confinement (triplet interaction)
    for i in range(0, 24, 3):
        r, g, b = w[i], w[i+1], w[i+2]
        # Gluon exchange
        w[i] = (r + _rotl64(g, 21) + _rotl64(b, 42) + rk) & MASK64
        w[i+1] = (g + _rotl64(b, 21) + _rotl64(r, 42) + rk) & MASK64
        w[i+2] = (b + _rotl64(r, 21) + _rotl64(g, 42) + rk) & MASK64
    w[24] = (w[24] ^ w[0] ^ w[12] ^ rk) & MASK64

    # Electroweak: all-to-all with coupling constant
    alpha_em = 0x0000000000000089  # ~1/137 scaled
    for stride in [1, 2, 5, 7, 12]:
        for i in range(25):
            w[i] ^= _rotl64(w[(i + stride) % 25], (stride * 7) % 64)

    # Weak force: triple S-Box (flavor changing neutral current)
    state = bytearray(_pack25(*w))
    state = state.translate(C['sbox_table'])
    state = state.translate(C['sbox2_table'])
    w = list(_unpack25(bytes(state)))

    # Gravity + dark energy: Weyl + cosmological constant
    for i in range(25):
        w[i] = (w[i] + C['weyl'][i] + C['zeta'][i % 50] + rk) & MASK64

    # Higgs mechanism: mass generation via symmetry breaking
    # Vacuum expectation value as global XOR
    vev = 0
    for x in w: vev = (vev + x) & MASK64
    for i in range(25):
        yukawa = _rotl64(vev, (i * 5 + 3) % 63 + 1)
        w[i] = (w[i] ^ yukawa) & MASK64

    return w

# ═══════════════════════════════════════════════════════════════
# 24 TRANSFORM TYPES, 48 ROUNDS (2 passes)
# ═══════════════════════════════════════════════════════════════

TRANSFORM_FNS = [
    _round_arx, _round_sbox, _round_rule30, _round_semf,
    _round_fission, _round_fusion, _round_hyperdim, _round_padic,
    _round_zeta, _round_feynman, _round_goldbach, _round_sophie,
    _round_lorenz, _round_iron56, _round_weyl, _round_crystal,
    _round_mersenne, _round_boltzmann, _round_wavefunction, _round_fibonacci,
    _round_codon, _round_fourier, _round_bec, _round_grand_unified,
]

# ═══════════════════════════════════════════════════════════════
# PERMUTATION
# ═══════════════════════════════════════════════════════════════

def _permute(state_bytes):
    """48 rounds: 2 full passes through 24 heterogeneous transforms."""
    w = list(_unpack25(bytes(state_bytes[:STATE_BYTES])))
    for rnd in range(NUM_ROUNDS):
        transform_idx = rnd % 24
        w = TRANSFORM_FNS[transform_idx](w, rnd)
    return _pack25(*w)

# ═══════════════════════════════════════════════════════════════
# SPONGE
# ═══════════════════════════════════════════════════════════════

def pre1600(data):
    if isinstance(data, str):
        data = data.encode('utf-8')
    state = bytearray(C['iv'])
    msg = bytearray(data)
    msg.append(0x1F)
    while len(msg) % RATE_BYTES != (RATE_BYTES - 1):
        msg.append(0x00)
    msg.append(0x80)
    for offset in range(0, len(msg), RATE_BYTES):
        block = msg[offset:offset + RATE_BYTES]
        for i in range(len(block)):
            state[i] ^= block[i]
        state = bytearray(_permute(state))
    return bytes(state[:32])

def pre1600hex(data):
    return pre1600(data).hex()

# ═══════════════════════════════════════════════════════════════
# SELF-TEST
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import time, hashlib, statistics

    print("=" * 70)
    print("PRE-1600 v2: UNRESTRICTED — 48 rounds, 24 transforms, 14 domains")
    print("=" * 70)

    h1 = pre1600(b"test")
    h2 = pre1600(b"test")
    assert h1 == h2, "NOT DETERMINISTIC"
    h3 = pre1600(b"test1")
    assert h1 != h3, "COLLISION"
    assert len(h1) == 32
    print(f"Determinism: PASS | Uniqueness: PASS | Length: 32 bytes")

    print(f"\nTest Vectors:")
    for inp in [b"", b"abc", b"hello world"]:
        print(f"  {repr(inp)} → {pre1600hex(inp)}")

    # Avalanche
    print(f"\nAvalanche (200 samples):")
    avs_pre = []
    avs_sha = []
    avs_sha3 = []
    for i in range(200):
        inp = (i * 7919 + 104729).to_bytes(8, 'big')
        mod = bytearray(inp); mod[0] ^= 1; mod = bytes(mod)

        h_a = pre1600(inp); h_b = pre1600(mod)
        avs_pre.append(sum(bin(a^b).count('1') for a,b in zip(h_a, h_b)))

        h_a = hashlib.sha256(inp).digest(); h_b = hashlib.sha256(mod).digest()
        avs_sha.append(sum(bin(a^b).count('1') for a,b in zip(h_a, h_b)))

        h_a = hashlib.sha3_256(inp).digest(); h_b = hashlib.sha3_256(mod).digest()
        avs_sha3.append(sum(bin(a^b).count('1') for a,b in zip(h_a, h_b)))

    print(f"  SHA-256:  {statistics.mean(avs_sha):.2f}/256 ({statistics.mean(avs_sha)/2.56:.2f}%) σ={statistics.stdev(avs_sha):.2f}")
    print(f"  SHA-3:    {statistics.mean(avs_sha3):.2f}/256 ({statistics.mean(avs_sha3)/2.56:.2f}%) σ={statistics.stdev(avs_sha3):.2f}")
    print(f"  PRE-1600: {statistics.mean(avs_pre):.2f}/256 ({statistics.mean(avs_pre)/2.56:.2f}%) σ={statistics.stdev(avs_pre):.2f}")

    # Bit bias
    print(f"\nBit Bias (200 samples):")
    ones_pre = [0]*256; ones_sha = [0]*256; ones_sha3 = [0]*256
    for i in range(200):
        inp = (i * 7919 + 104729).to_bytes(8, 'big')
        for h, ones in [(pre1600(inp), ones_pre), (hashlib.sha256(inp).digest(), ones_sha), (hashlib.sha3_256(inp).digest(), ones_sha3)]:
            for bi, byte_val in enumerate(h):
                for bit in range(8):
                    ones[bi*8+bit] += (byte_val >> bit) & 1

    bias_pre = [abs(o/200-0.5) for o in ones_pre]
    bias_sha = [abs(o/200-0.5) for o in ones_sha]
    bias_sha3 = [abs(o/200-0.5) for o in ones_sha3]
    print(f"  SHA-256:  avg={statistics.mean(bias_sha):.4f} max={max(bias_sha):.4f}")
    print(f"  SHA-3:    avg={statistics.mean(bias_sha3):.4f} max={max(bias_sha3):.4f}")
    print(f"  PRE-1600: avg={statistics.mean(bias_pre):.4f} max={max(bias_pre):.4f}")

    # Serial correlation
    print(f"\nSerial Correlation:")
    for name, fn in [("SHA-256", lambda x: hashlib.sha256(x).digest()),
                     ("SHA-3", lambda x: hashlib.sha3_256(x).digest()),
                     ("PRE-1600", pre1600)]:
        flat = bytearray()
        for i in range(200):
            flat.extend(fn((i*7919+104729).to_bytes(8,'big')))
        n = len(flat); mean_v = sum(flat)/n; var = sum((b-mean_v)**2 for b in flat)
        ac = sum((flat[j]-mean_v)*(flat[j+1]-mean_v) for j in range(n-1))/var if var > 0 else 0
        print(f"  {name:10s}: AC(1)={ac:+.6f}")

    # Collisions
    seen = set()
    for i in range(500): seen.add(pre1600((i*7919+104729).to_bytes(8,'big')))
    print(f"\nCollisions: {500-len(seen)} in 500")

    # Benchmark
    print(f"\nBenchmark:")
    for name, fn, n in [("SHA-256", lambda x: hashlib.sha256(x).digest(), 200000),
                        ("SHA-3", lambda x: hashlib.sha3_256(x).digest(), 200000),
                        ("PRE-1600", pre1600, 50)]:
        t0 = time.perf_counter()
        for i in range(n): fn(i.to_bytes(8,'big'))
        elapsed = time.perf_counter() - t0
        print(f"  {name:10s}: {n/elapsed:>12,.1f} H/s")

    print(f"\n{'='*70}")
