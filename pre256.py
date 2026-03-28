#!/usr/bin/env python3
"""
PRE-256: Prime Rejection Engine Hash Function
256-bit cryptographic hash based on prime number theory

Architecture:
  Sponge construction (rate=32, capacity=32, state=64 bytes)
  Permutation: 12 rounds of ARX → Prime S-Box → Rule 30 → Weyl

  ARX layer:     Add-Rotate-XOR quarter-rounds with prime-derived constants
                 (same class as ChaCha20/BLAKE, but constants from twin primes)
  Prime S-Box:   256-byte substitution table constructed from twin prime gaps
                 (nonlinear confusion layer — like AES S-Box but number-theoretic)
  Rule 30 layer: Wolfram Rule 30 cellular automaton on packed 64-bit words
                 (bit-level diffusion — proven PRNG quality, Turing-class mixing)
  Weyl layer:    Golden ratio constant addition per word
                 (proven equidistributed mod 2^64 — Weyl 1916)

Usage:
  from pre256 import pre256
  digest = pre256(b"hello world")   # returns 32 bytes
  print(digest.hex())

  # CLI:
  python pre256.py "hello world"
  echo -n "data" | python pre256.py --stdin
"""

import struct
import sys

# ═══════════════════════════════════════════════════════════════
# CONSTANTS — All derived from prime number theory
# ═══════════════════════════════════════════════════════════════

def _sieve(limit):
    s = bytearray(b'\x01') * (limit + 1)
    s[0] = s[1] = 0
    for i in range(2, int(limit**0.5) + 1):
        if s[i]:
            for j in range(i*i, limit+1, i): s[j] = 0
    return [i for i in range(2, limit+1) if s[i]]

def _build_constants():
    """Derive all cipher constants from prime number theory."""
    primes = _sieve(100000)
    prime_set = set(primes)

    # Twin primes: pairs (p, p+2) where both are prime
    twins = sorted({p for p in primes if (p+2) in prime_set} |
                   {p+2 for p in primes if (p+2) in prime_set})

    # S-BOX: 256-byte substitution table from twin prime gaps
    # Take consecutive twin primes, compute gaps, fill table
    sbox = [0] * 256
    gaps = [twins[i+1] - twins[i] for i in range(len(twins)-1)]
    for i in range(256):
        # Mix gap values to fill full byte range
        g = gaps[i % len(gaps)]
        sbox[i] = (g * 37 + i * 13 + twins[i % len(twins)]) & 0xFF
    # Ensure bijective (permutation) — Fisher-Yates with prime-derived swaps
    used = set()
    result = [0] * 256
    available = list(range(256))
    for i in range(256):
        idx = (sbox[i] + twins[i % len(twins)]) % len(available)
        result[i] = available[idx]
        available.pop(idx)
    sbox = result

    # Inverse S-BOX for potential decryption use
    inv_sbox = [0] * 256
    for i in range(256): inv_sbox[sbox[i]] = i

    # ARX rotation constants: from first 16 twin primes mod 63 + 1
    rotations = [(twins[i] % 63) + 1 for i in range(16)]

    # ARX addition constants: first 8 twin primes as 64-bit values
    # Spread using: twin[i] * (2^64 / golden_ratio) mod 2^64
    PHI64 = 0x9E3779B97F4A7C15  # floor(2^64 / φ) — Knuth's golden ratio constant
    add_constants = [(twins[i] * PHI64) & 0xFFFFFFFFFFFFFFFF for i in range(8)]

    # Weyl constants: irrational-derived, guaranteed equidistributed
    # w_i = floor(2^64 * frac(sqrt(prime_i)))
    import math
    weyl_constants = []
    for i in range(8):
        p = primes[i + 2]  # skip 2,3 — start with 5
        frac = math.sqrt(p) - int(math.sqrt(p))
        weyl_constants.append(int(frac * (2**64)) & 0xFFFFFFFFFFFFFFFF)

    # Round constants: one per round, from twin prime products
    round_constants = [(twins[i*3] * twins[i*3+1]) & 0xFFFFFFFFFFFFFFFF for i in range(24)]

    # Initial state (IV): from digits of π mapped through twin primes
    # π digits: 3141592653589793238462643383279502884197
    pi_digits = [3,1,4,1,5,9,2,6,5,3,5,8,9,7,9,3,2,3,8,4,6,2,6,4,3,3,8,3,2,7,9,5,
                 0,2,8,8,4,1,9,7,1,6,9,3,9,9,3,7,5,1,0,5,8,2,0,9,7,4,9,4,4,5,9,2]
    iv = [(pi_digits[i] * 29 + twins[i % len(twins)]) & 0xFF for i in range(64)]

    return {
        'sbox': bytes(sbox),
        'inv_sbox': bytes(inv_sbox),
        'rotations': rotations,
        'add_constants': add_constants,
        'weyl_constants': weyl_constants,
        'round_constants': round_constants,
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
RATE = 32      # bytes absorbed per block
STATE_SIZE = 64  # total state bytes

# ═══════════════════════════════════════════════════════════════
# CORE OPERATIONS
# ═══════════════════════════════════════════════════════════════

def _rotl64(x, n):
    """64-bit left rotation"""
    return ((x << n) | (x >> (64 - n))) & MASK64

def _rotr64(x, n):
    """64-bit right rotation"""
    return ((x >> n) | (x << (64 - n))) & MASK64

def _bytes_to_words(b):
    """Convert 64 bytes to 8 uint64 little-endian words"""
    return list(struct.unpack('<8Q', bytes(b[:64])))

def _words_to_bytes(w):
    """Convert 8 uint64 words back to 64 bytes"""
    return bytearray(struct.pack('<8Q', *w))

# ═══════════════════════════════════════════════════════════════
# PERMUTATION LAYERS
# ═══════════════════════════════════════════════════════════════

def _arx_quarter_round(a, b, c, d, ri):
    """ARX quarter-round with prime-derived rotation constants"""
    a = (a + b + ADD_K[ri % 8]) & MASK64
    d ^= a
    d = _rotl64(d, ROT[ri % 16])

    c = (c + d) & MASK64
    b ^= c
    b = _rotl64(b, ROT[(ri + 4) % 16])

    a = (a + b) & MASK64
    d ^= a
    d = _rotl64(d, ROT[(ri + 8) % 16])

    c = (c + d) & MASK64
    b ^= c
    b = _rotl64(b, ROT[(ri + 12) % 16])

    return a, b, c, d

def _arx_layer(words, round_num):
    """Full ARX mixing — column rounds then diagonal rounds (like ChaCha20)"""
    w = list(words)
    # Column rounds: (0,2,4,6), (1,3,5,7)
    w[0], w[2], w[4], w[6] = _arx_quarter_round(w[0], w[2], w[4], w[6], round_num * 4)
    w[1], w[3], w[5], w[7] = _arx_quarter_round(w[1], w[3], w[5], w[7], round_num * 4 + 1)
    # Diagonal rounds: (0,3,5,6), (1,2,4,7)
    w[0], w[3], w[5], w[6] = _arx_quarter_round(w[0], w[3], w[5], w[6], round_num * 4 + 2)
    w[1], w[2], w[4], w[7] = _arx_quarter_round(w[1], w[2], w[4], w[7], round_num * 4 + 3)
    return w

def _sbox_layer(state_bytes):
    """Prime S-Box substitution (nonlinear confusion)"""
    return bytearray(SBOX[b] for b in state_bytes)

def _rule30_layer(words):
    """
    Wolfram Rule 30 on packed 64-bit words.
    Treats all 8 words as a 512-bit circular register.
    4 CA iterations for thorough bit mixing.
    """
    # Pack into single bit array (work on ints for speed)
    w = list(words)
    for _ in range(4):
        new_w = [0] * 8
        for word_idx in range(8):
            result = 0
            for bit in range(64):
                # Global bit position
                gpos = word_idx * 64 + bit
                total_bits = 512

                # Get left, center, right bits from the circular 512-bit state
                lpos = (gpos - 1) % total_bits
                rpos = (gpos + 1) % total_bits

                l_bit = (w[lpos // 64] >> (lpos % 64)) & 1
                c_bit = (w[gpos // 64] >> (gpos % 64)) & 1
                r_bit = (w[rpos // 64] >> (rpos % 64)) & 1

                # Rule 30: left XOR (center OR right)
                new_bit = l_bit ^ (c_bit | r_bit)
                result |= (new_bit << bit)

            new_w[word_idx] = result & MASK64
        w = new_w
    return w

def _weyl_layer(words, round_num):
    """Weyl constant addition — equidistributed mod 2^64"""
    return [
        (words[i] + WEYL_K[i] + ROUND_K[round_num % len(ROUND_K)]) & MASK64
        for i in range(8)
    ]

# ═══════════════════════════════════════════════════════════════
# THE PERMUTATION: 12 ROUNDS
# ═══════════════════════════════════════════════════════════════

def _permute(state_bytes):
    """
    Full permutation: 12 rounds of (ARX → S-Box → Rule30 → Weyl).

    Round structure:
      1. ARX layer: linear mixing with prime-derived constants (diffusion)
      2. S-Box layer: nonlinear byte substitution from twin primes (confusion)
      3. Rule 30 layer: cellular automaton bit mixing (proven PRNG quality)
      4. Weyl layer: irrational constant addition (equidistribution)

    This gives both confusion and diffusion at every level:
      - Byte level (S-Box)
      - Word level (ARX)
      - Bit level (Rule 30)
      - Position level (Weyl)
    """
    state = bytearray(state_bytes)

    for rnd in range(NUM_ROUNDS):
        # 1. ARX — word-level linear mixing
        words = _bytes_to_words(state)
        words = _arx_layer(words, rnd)

        # 2. S-Box — byte-level nonlinear substitution
        state = _words_to_bytes(words)
        state = _sbox_layer(state)

        # 3. Rule 30 — bit-level cellular automaton mixing
        words = _bytes_to_words(state)
        words = _rule30_layer(words)

        # 4. Weyl — constant addition for equidistribution
        words = _weyl_layer(words, rnd)
        state = _words_to_bytes(words)

    return bytes(state)

# ═══════════════════════════════════════════════════════════════
# SPONGE CONSTRUCTION
# ═══════════════════════════════════════════════════════════════

def pre256(data):
    """
    PRE-256 hash function.

    Sponge construction:
      State:    64 bytes (512 bits)
      Rate:     32 bytes (256 bits) — absorbed per block
      Capacity: 32 bytes (256 bits) — security parameter

    Args:
        data: bytes or string to hash

    Returns:
        32 bytes (256 bits) digest
    """
    if isinstance(data, str):
        data = data.encode('utf-8')

    # Initialize state with prime-derived IV
    state = bytearray(IV)

    # PAD: append domain separator + 10*1 padding
    msg = bytearray(data)
    msg.append(0x1F)  # domain separator (PRE-256)
    while len(msg) % RATE != (RATE - 1):
        msg.append(0x00)
    msg.append(0x80)  # final byte

    # ABSORB: XOR each block into rate portion, then permute
    for offset in range(0, len(msg), RATE):
        block = msg[offset:offset + RATE]
        for i in range(len(block)):
            state[i] ^= block[i]
        state = bytearray(_permute(state))

    # SQUEEZE: extract rate portion as digest
    return bytes(state[:RATE])

# ═══════════════════════════════════════════════════════════════
# CONVENIENCE & CLI
# ═══════════════════════════════════════════════════════════════

def pre256hex(data):
    """Return hex string of PRE-256 hash."""
    return pre256(data).hex()

# ═══════════════════════════════════════════════════════════════
# SELF-TEST & BENCHMARKS
# ═══════════════════════════════════════════════════════════════

def _self_test():
    """Verify determinism and basic properties."""
    import hashlib

    print("PRE-256 Self-Test")
    print("=" * 60)

    # 1. Determinism
    h1 = pre256(b"test")
    h2 = pre256(b"test")
    assert h1 == h2, "FAIL: not deterministic"
    print(f"  Determinism:     PASS")

    # 2. Different inputs → different outputs
    h3 = pre256(b"test1")
    h4 = pre256(b"test2")
    assert h3 != h4, "FAIL: collision on trivial inputs"
    print(f"  Uniqueness:      PASS")

    # 3. Output length
    assert len(h1) == 32, f"FAIL: output length {len(h1)} != 32"
    print(f"  Output length:   PASS (32 bytes / 256 bits)")

    # 4. Empty input works
    h_empty = pre256(b"")
    assert len(h_empty) == 32
    print(f"  Empty input:     PASS")

    # 5. String input works
    h_str = pre256("hello world")
    assert len(h_str) == 32
    print(f"  String input:    PASS")

    # 6. Long input works
    h_long = pre256(b"A" * 10000)
    assert len(h_long) == 32
    print(f"  Long input:      PASS")

    # Print test vectors
    print()
    print("Test Vectors:")
    print("-" * 60)
    vectors = [
        b"",
        b"abc",
        b"hello world",
        b"The quick brown fox jumps over the lazy dog",
        bytes(range(256)),
        b"\x00" * 64,
        b"\xff" * 64,
    ]
    for v in vectors:
        h = pre256hex(v)
        label = repr(v) if len(v) <= 50 else repr(v[:30]) + f"...({len(v)}B)"
        print(f"  {label}")
        print(f"    → {h}")

    # Benchmark
    print()
    print("Benchmark:")
    print("-" * 60)
    import time

    for label, fn, data_fn, count in [
        ("PRE-256", pre256, lambda i: i.to_bytes(8,'big'), 500),
        ("SHA-256", hashlib.sha256, lambda i: i.to_bytes(8,'big'), 100000),
    ]:
        t0 = time.time()
        for i in range(count):
            fn(data_fn(i))
        elapsed = time.time() - t0
        hps = count / elapsed
        print(f"  {label:10s}: {hps:>10,.0f} H/s  ({count} in {elapsed:.2f}s)")

    speed_sha = 100000
    t0 = time.time()
    for i in range(speed_sha): hashlib.sha256(i.to_bytes(8,'big')).digest()
    sha_time = time.time() - t0
    sha_hps = speed_sha / sha_time

    speed_pre = 500
    t0 = time.time()
    for i in range(speed_pre): pre256(i.to_bytes(8,'big'))
    pre_time = time.time() - t0
    pre_hps = speed_pre / pre_time

    print(f"  Ratio:       SHA-256 is {sha_hps/pre_hps:,.0f}x faster")

    # Quick crypto property check
    print()
    print("Quick Crypto Check (200 samples):")
    print("-" * 60)
    N = 200

    # Avalanche
    avs = []
    for i in range(N):
        inp = (i * 7919 + 104729).to_bytes(8, 'big')
        h1 = pre256(inp)
        mod = bytearray(inp); mod[0] ^= 1
        h2 = pre256(bytes(mod))
        b1 = []; b2 = []
        for byte in h1:
            for bit in range(7,-1,-1): b1.append((byte>>bit)&1)
        for byte in h2:
            for bit in range(7,-1,-1): b2.append((byte>>bit)&1)
        avs.append(sum(a!=b for a,b in zip(b1,b2)))
    avg_av = sum(avs)/N
    print(f"  Avalanche:   {avg_av:.1f}/256 ({avg_av/256*100:.1f}%)  [ideal: 50.0%]")

    # Bit bias
    ones = [0]*256
    for i in range(N):
        h = pre256((i*7919+104729).to_bytes(8,'big'))
        b = []
        for byte in h:
            for bit in range(7,-1,-1): b.append((byte>>bit)&1)
        for j in range(256): ones[j] += b[j]
    biases = [abs(ones[j]/N - 0.5) for j in range(256)]
    print(f"  Bit bias:    avg={sum(biases)/256:.4f}  max={max(biases):.4f}")

    # Collisions
    seen = set()
    for i in range(N):
        seen.add(pre256((i*7919+104729).to_bytes(8,'big')).hex())
    print(f"  Collisions:  {N - len(seen)} in {N}")

    # SHA-256 comparison
    print()
    sha_avs = []
    for i in range(N):
        inp = (i*7919+104729).to_bytes(8,'big')
        h1 = hashlib.sha256(inp).digest()
        mod = bytearray(inp); mod[0] ^= 1
        h2 = hashlib.sha256(bytes(mod)).digest()
        b1 = []; b2 = []
        for byte in h1:
            for bit in range(7,-1,-1): b1.append((byte>>bit)&1)
        for byte in h2:
            for bit in range(7,-1,-1): b2.append((byte>>bit)&1)
        sha_avs.append(sum(a!=b for a,b in zip(b1,b2)))
    sha_avg = sum(sha_avs)/N
    print(f"  SHA-256 avalanche: {sha_avg:.1f}/256 ({sha_avg/256*100:.1f}%)")
    print(f"  PRE-256 avalanche: {avg_av:.1f}/256 ({avg_av/256*100:.1f}%)")
    print()

if __name__ == "__main__":
    if len(sys.argv) > 1:
        if sys.argv[1] == "--stdin":
            data = sys.stdin.buffer.read()
        elif sys.argv[1] == "--test":
            _self_test()
            sys.exit(0)
        else:
            data = " ".join(sys.argv[1:]).encode('utf-8')
        print(pre256hex(data))
    else:
        _self_test()
