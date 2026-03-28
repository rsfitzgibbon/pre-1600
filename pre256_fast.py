#!/usr/bin/env python3
"""
PRE-256 FAST: Optimized Prime Rejection Engine Hash Function
~50-100× faster than original via bitwise word-level Rule 30 and inlined operations.

Architecture unchanged: Sponge(ARX → Prime S-Box → Rule30 → Weyl) × 12 rounds
All constants identical to pre256.py — same test vectors, same security.
"""

import struct
import sys

# ═══════════════════════════════════════════════════════════════
# CONSTANTS — identical derivation to pre256.py
# ═══════════════════════════════════════════════════════════════

def _sieve(limit):
    s = bytearray(b'\x01') * (limit + 1)
    s[0] = s[1] = 0
    for i in range(2, int(limit**0.5) + 1):
        if s[i]:
            for j in range(i*i, limit+1, i): s[j] = 0
    return [i for i in range(2, limit+1) if s[i]]

def _build_constants():
    primes = _sieve(100000)
    prime_set = set(primes)
    twins = sorted({p for p in primes if (p+2) in prime_set} |
                   {p+2 for p in primes if (p+2) in prime_set})

    # S-BOX
    sbox = [0] * 256
    gaps = [twins[i+1] - twins[i] for i in range(len(twins)-1)]
    for i in range(256):
        g = gaps[i % len(gaps)]
        sbox[i] = (g * 37 + i * 13 + twins[i % len(twins)]) & 0xFF
    available = list(range(256))
    result = [0] * 256
    for i in range(256):
        idx = (sbox[i] + twins[i % len(twins)]) % len(available)
        result[i] = available[idx]
        available.pop(idx)
    sbox = result

    inv_sbox = [0] * 256
    for i in range(256): inv_sbox[sbox[i]] = i

    rotations = [(twins[i] % 63) + 1 for i in range(16)]
    PHI64 = 0x9E3779B97F4A7C15
    add_constants = [(twins[i] * PHI64) & 0xFFFFFFFFFFFFFFFF for i in range(8)]

    import math
    weyl_constants = []
    for i in range(8):
        p = primes[i + 2]
        frac = math.sqrt(p) - int(math.sqrt(p))
        weyl_constants.append(int(frac * (2**64)) & 0xFFFFFFFFFFFFFFFF)

    round_constants = [(twins[i*3] * twins[i*3+1]) & 0xFFFFFFFFFFFFFFFF for i in range(24)]

    pi_digits = [3,1,4,1,5,9,2,6,5,3,5,8,9,7,9,3,2,3,8,4,6,2,6,4,3,3,8,3,2,7,9,5,
                 0,2,8,8,4,1,9,7,1,6,9,3,9,9,3,7,5,1,0,5,8,2,0,9,7,4,9,4,4,5,9,2]
    iv = [(pi_digits[i] * 29 + twins[i % len(twins)]) & 0xFF for i in range(64)]

    return {
        'sbox': bytes(sbox), 'inv_sbox': bytes(inv_sbox),
        'rotations': rotations, 'add_constants': add_constants,
        'weyl_constants': weyl_constants, 'round_constants': round_constants,
        'iv': bytes(iv),
    }

C = _build_constants()
SBOX = C['sbox']
INV_SBOX = C['inv_sbox']
ROT = C['rotations']
ADD_K = C['add_constants']
WEYL_K = C['weyl_constants']
ROUND_K = C['round_constants']
IV = C['iv']

MASK64 = 0xFFFFFFFFFFFFFFFF
NUM_ROUNDS = 12
RATE = 32
STATE_SIZE = 64

# ═══════════════════════════════════════════════════════════════
# PRECOMPUTED LOOKUP TABLES FOR SPEED
# ═══════════════════════════════════════════════════════════════

# Precompute S-Box as a bytes translate table (fastest Python byte substitution)
_SBOX_TABLE = bytes(SBOX)

# Precompute combined Weyl + round constants for each round
_WEYL_ROUND = []
for r in range(NUM_ROUNDS):
    rk = ROUND_K[r % len(ROUND_K)]
    _WEYL_ROUND.append(tuple((WEYL_K[i] + rk) & MASK64 for i in range(8)))

# Precompute ARX parameters per round: (rotation indices, add constant indices)
_ARX_PARAMS = []
for rnd in range(NUM_ROUNDS):
    params = []
    for qr in range(4):
        ri = rnd * 4 + qr
        params.append((
            ADD_K[ri % 8],
            ROT[ri % 16], ROT[(ri+4) % 16],
            ROT[(ri+8) % 16], ROT[(ri+12) % 16]
        ))
    _ARX_PARAMS.append(params)

# ═══════════════════════════════════════════════════════════════
# OPTIMIZED RULE 30 — WORD-LEVEL BITWISE (the key speedup)
# ═══════════════════════════════════════════════════════════════
# Instead of iterating bit-by-bit, we operate on whole 64-bit words.
# For a circular 512-bit register [w0..w7]:
#   left  = (register << 1) circular
#   right = (register >> 1) circular
#   Rule 30: new = left XOR (center OR right)

def _rule30_fast(w0, w1, w2, w3, w4, w5, w6, w7):
    """Rule 30 CA on 512-bit circular register, 4 iterations, word-level."""
    for _ in range(4):
        # Compute LEFT shift of entire 512-bit register by 1
        # left_wi = (wi << 1) | (w_{i-1} >> 63)
        l0 = ((w0 << 1) | (w7 >> 63)) & MASK64
        l1 = ((w1 << 1) | (w0 >> 63)) & MASK64
        l2 = ((w2 << 1) | (w1 >> 63)) & MASK64
        l3 = ((w3 << 1) | (w2 >> 63)) & MASK64
        l4 = ((w4 << 1) | (w3 >> 63)) & MASK64
        l5 = ((w5 << 1) | (w4 >> 63)) & MASK64
        l6 = ((w6 << 1) | (w5 >> 63)) & MASK64
        l7 = ((w7 << 1) | (w6 >> 63)) & MASK64

        # Compute RIGHT shift of entire 512-bit register by 1
        r0 = ((w0 >> 1) | (w1 << 63)) & MASK64
        r1 = ((w1 >> 1) | (w2 << 63)) & MASK64
        r2 = ((w2 >> 1) | (w3 << 63)) & MASK64
        r3 = ((w3 >> 1) | (w4 << 63)) & MASK64
        r4 = ((w4 >> 1) | (w5 << 63)) & MASK64
        r5 = ((w5 >> 1) | (w6 << 63)) & MASK64
        r6 = ((w6 >> 1) | (w7 << 63)) & MASK64
        r7 = ((w7 >> 1) | (w0 << 63)) & MASK64

        # Rule 30: left XOR (center OR right)
        w0 = l0 ^ (w0 | r0)
        w1 = l1 ^ (w1 | r1)
        w2 = l2 ^ (w2 | r2)
        w3 = l3 ^ (w3 | r3)
        w4 = l4 ^ (w4 | r4)
        w5 = l5 ^ (w5 | r5)
        w6 = l6 ^ (w6 | r6)
        w7 = l7 ^ (w7 | r7)

    return w0, w1, w2, w3, w4, w5, w6, w7

# ═══════════════════════════════════════════════════════════════
# INLINED PERMUTATION (minimize function call overhead)
# ═══════════════════════════════════════════════════════════════

_unpack8Q = struct.Struct('<8Q').unpack
_pack8Q = struct.Struct('<8Q').pack

def _permute(state_bytes):
    """12 rounds of ARX → S-Box → Rule30 → Weyl, fully inlined."""
    w0, w1, w2, w3, w4, w5, w6, w7 = _unpack8Q(bytes(state_bytes[:64]))

    for rnd in range(NUM_ROUNDS):
        # ── ARX LAYER (inlined quarter-rounds) ──
        p = _ARX_PARAMS[rnd]

        # Column round 1: (0,2,4,6)
        ak, r0, r1, r2, r3 = p[0]
        a, b, c, d = w0, w2, w4, w6
        a = (a + b + ak) & MASK64; d ^= a; d = ((d << r0) | (d >> (64-r0))) & MASK64
        c = (c + d) & MASK64; b ^= c; b = ((b << r1) | (b >> (64-r1))) & MASK64
        a = (a + b) & MASK64; d ^= a; d = ((d << r2) | (d >> (64-r2))) & MASK64
        c = (c + d) & MASK64; b ^= c; b = ((b << r3) | (b >> (64-r3))) & MASK64
        w0, w2, w4, w6 = a, b, c, d

        # Column round 2: (1,3,5,7)
        ak, r0, r1, r2, r3 = p[1]
        a, b, c, d = w1, w3, w5, w7
        a = (a + b + ak) & MASK64; d ^= a; d = ((d << r0) | (d >> (64-r0))) & MASK64
        c = (c + d) & MASK64; b ^= c; b = ((b << r1) | (b >> (64-r1))) & MASK64
        a = (a + b) & MASK64; d ^= a; d = ((d << r2) | (d >> (64-r2))) & MASK64
        c = (c + d) & MASK64; b ^= c; b = ((b << r3) | (b >> (64-r3))) & MASK64
        w1, w3, w5, w7 = a, b, c, d

        # Diagonal round 1: (0,3,5,6)
        ak, r0, r1, r2, r3 = p[2]
        a, b, c, d = w0, w3, w5, w6
        a = (a + b + ak) & MASK64; d ^= a; d = ((d << r0) | (d >> (64-r0))) & MASK64
        c = (c + d) & MASK64; b ^= c; b = ((b << r1) | (b >> (64-r1))) & MASK64
        a = (a + b) & MASK64; d ^= a; d = ((d << r2) | (d >> (64-r2))) & MASK64
        c = (c + d) & MASK64; b ^= c; b = ((b << r3) | (b >> (64-r3))) & MASK64
        w0, w3, w5, w6 = a, b, c, d

        # Diagonal round 2: (1,2,4,7)
        ak, r0, r1, r2, r3 = p[3]
        a, b, c, d = w1, w2, w4, w7
        a = (a + b + ak) & MASK64; d ^= a; d = ((d << r0) | (d >> (64-r0))) & MASK64
        c = (c + d) & MASK64; b ^= c; b = ((b << r1) | (b >> (64-r1))) & MASK64
        a = (a + b) & MASK64; d ^= a; d = ((d << r2) | (d >> (64-r2))) & MASK64
        c = (c + d) & MASK64; b ^= c; b = ((b << r3) | (b >> (64-r3))) & MASK64
        w1, w2, w4, w7 = a, b, c, d

        # ── S-BOX LAYER (bytes.translate — C-speed) ──
        state = _pack8Q(w0, w1, w2, w3, w4, w5, w6, w7)
        state = state.translate(_SBOX_TABLE)
        w0, w1, w2, w3, w4, w5, w6, w7 = _unpack8Q(state)

        # ── RULE 30 LAYER (word-level bitwise — the big win) ──
        w0, w1, w2, w3, w4, w5, w6, w7 = _rule30_fast(w0, w1, w2, w3, w4, w5, w6, w7)

        # ── WEYL LAYER (precomputed combined constants) ──
        wr = _WEYL_ROUND[rnd]
        w0 = (w0 + wr[0]) & MASK64
        w1 = (w1 + wr[1]) & MASK64
        w2 = (w2 + wr[2]) & MASK64
        w3 = (w3 + wr[3]) & MASK64
        w4 = (w4 + wr[4]) & MASK64
        w5 = (w5 + wr[5]) & MASK64
        w6 = (w6 + wr[6]) & MASK64
        w7 = (w7 + wr[7]) & MASK64

    return _pack8Q(w0, w1, w2, w3, w4, w5, w6, w7)

# ═══════════════════════════════════════════════════════════════
# SPONGE CONSTRUCTION (identical to pre256.py)
# ═══════════════════════════════════════════════════════════════

def pre256(data):
    """PRE-256 hash: 32-byte (256-bit) digest via sponge construction."""
    if isinstance(data, str):
        data = data.encode('utf-8')

    state = bytearray(IV)

    # Pad
    msg = bytearray(data)
    msg.append(0x1F)
    while len(msg) % RATE != (RATE - 1):
        msg.append(0x00)
    msg.append(0x80)

    # Absorb
    for offset in range(0, len(msg), RATE):
        block = msg[offset:offset + RATE]
        for i in range(len(block)):
            state[i] ^= block[i]
        state = bytearray(_permute(state))

    # Squeeze
    return bytes(state[:RATE])

def pre256hex(data):
    return pre256(data).hex()

# ═══════════════════════════════════════════════════════════════
# VERIFICATION: Ensure same output as original pre256.py
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import time
    import hashlib

    # Verify against original
    try:
        sys.path.insert(0, '/sessions/trusting-funny-mendel')
        import pre256 as orig

        test_inputs = [b"", b"abc", b"hello world", b"\x00"*64, b"\xff"*64, bytes(range(256)),
                       b"The quick brown fox jumps over the lazy dog"]

        print("Verification against original pre256.py:")
        all_match = True
        for inp in test_inputs:
            h_orig = orig.pre256(inp)
            h_fast = pre256(inp)
            match = h_orig == h_fast
            if not match: all_match = False
            label = repr(inp) if len(inp) <= 40 else repr(inp[:20]) + "..."
            print(f"  {label}: {'MATCH' if match else 'MISMATCH!'}")
            if not match:
                print(f"    orig: {h_orig.hex()}")
                print(f"    fast: {h_fast.hex()}")

        print(f"\nAll match: {'YES' if all_match else 'NO'}")
    except Exception as e:
        print(f"Could not import original: {e}")
        all_match = None

    # Benchmark
    print("\n" + "="*60)
    print("SPEED BENCHMARK")
    print("="*60)

    # PRE-256 fast
    t0 = time.perf_counter()
    N = 2000
    for i in range(N):
        pre256(i.to_bytes(8, 'big'))
    t_fast = time.perf_counter() - t0
    fast_hps = N / t_fast

    # PRE-256 original
    try:
        t0 = time.perf_counter()
        N_orig = 200
        for i in range(N_orig):
            orig.pre256(i.to_bytes(8, 'big'))
        t_orig = time.perf_counter() - t0
        orig_hps = N_orig / t_orig
        speedup = fast_hps / orig_hps
    except:
        orig_hps = 0
        speedup = 0

    # SHA-256
    t0 = time.perf_counter()
    N_sha = 500000
    for i in range(N_sha):
        hashlib.sha256(i.to_bytes(8, 'big')).digest()
    t_sha = time.perf_counter() - t0
    sha_hps = N_sha / t_sha

    print(f"\n  PRE-256 (fast):  {fast_hps:>10,.0f} H/s")
    if orig_hps > 0:
        print(f"  PRE-256 (orig):  {orig_hps:>10,.0f} H/s")
        print(f"  Speedup:         {speedup:>10.1f}×")
    print(f"  SHA-256 (C):     {sha_hps:>10,.0f} H/s")
    print(f"  SHA/PRE ratio:   {sha_hps/fast_hps:>10.0f}×")

    # Quick avalanche check
    print(f"\nAvalanche check (100 samples):")
    avs = []
    for i in range(100):
        inp = i.to_bytes(8, 'big')
        h1 = pre256(inp)
        mod = bytearray(inp); mod[0] ^= 1
        h2 = pre256(bytes(mod))
        bits = sum(bin(a^b).count('1') for a,b in zip(h1, h2))
        avs.append(bits)
    avg = sum(avs)/len(avs)
    print(f"  {avg:.1f}/256 ({avg/2.56:.1f}%)  [ideal: 50.0%]")
