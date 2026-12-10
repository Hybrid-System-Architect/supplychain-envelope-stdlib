# SPDX-License-Identifier: Apache-2.0
"""ML-DSA signature verification (FIPS 204 Algorithms 3 and 8) in pure Python, verification only. Used for C2SP
ML-DSA-44 checkpoint cosignatures. HintBitUnpack (Algorithm 21) is strictly canonical: per-polynomial indices strictly
increasing, cumulative counts <= omega, unused slots zero, so repeated-hint encodings (CVE-2026-24850) are rejected.
Not constant time; it never handles secret keys.
"""
import hashlib

Q, D = 8380417, 13
# k, l, eta, tau, lambda, gamma1, gamma2, omega (FIPS 204 Table 1)
PARAMS = {"ML-DSA-44": (4, 4, 2, 39, 128, 1 << 17, (Q - 1) // 88, 80),
          "ML-DSA-65": (6, 5, 4, 49, 192, 1 << 19, (Q - 1) // 32, 55),
          "ML-DSA-87": (8, 7, 2, 60, 256, 1 << 19, (Q - 1) // 32, 75)}
ZETAS = [pow(1753, int("{:08b}".format(i)[::-1], 2), Q) for i in range(256)]


def _ntt(w):
    a, m, length = list(w), 0, 128
    while length >= 1:
        for start in range(0, 256, 2 * length):
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * a[j + length] % Q
                a[j + length], a[j] = (a[j] - t) % Q, (a[j] + t) % Q
        length //= 2
    return a


def _intt(a):
    w, m, length = list(a), 256, 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            m -= 1
            z = Q - ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j], w[j + length] = (t + w[j + length]) % Q, z * (t - w[j + length]) % Q
        length *= 2
    return [x * 8347681 % Q for x in w]


def _unpack(data, width, count):
    v, mask = int.from_bytes(data, "little"), (1 << width) - 1
    return [(v >> (width * i)) & mask for i in range(count)]


def _pack(values, width):
    v = 0
    for i, x in enumerate(values):
        v |= x << (width * i)
    return v.to_bytes(width * len(values) // 8, "little")


def _rej_ntt_poly(seed):
    stream, out, pos = hashlib.shake_128(seed).digest(1344), [], 0
    while len(out) < 256:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(2 * len(stream))
        v = stream[pos] | stream[pos + 1] << 8 | (stream[pos + 2] & 0x7F) << 16
        pos += 3
        if v < Q:
            out.append(v)
    return out


def decompose(r, gamma2):
    r %= Q
    r0 = r % (2 * gamma2)
    if r0 > gamma2:
        r0 -= 2 * gamma2
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * gamma2), r0


def use_hint(h, r, gamma2):
    m = (Q - 1) // (2 * gamma2)
    r1, r0 = decompose(r, gamma2)
    if h:
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


def hint_bit_unpack(y, k, omega):
    if len(y) != omega + k:
        return None
    h, index = [], 0
    for i in range(k):
        end = y[omega + i]
        if end < index or end > omega:
            return None
        poly, first = [0] * 256, index
        while index < end:
            if index > first and y[index - 1] >= y[index]:
                return None
            poly[y[index]] = 1
            index += 1
        h.append(poly)
    return None if any(y[index:omega]) else h


def _sample_in_ball(seed, tau):
    stream, pos = hashlib.shake_256(seed).digest(8 + 2 * tau + 64), 8
    signs, c = int.from_bytes(stream[:8], "little"), [0] * 256
    for i in range(256 - tau, 256):
        while True:
            if pos >= len(stream):
                stream = hashlib.shake_256(seed).digest(2 * len(stream))
            j, pos = stream[pos], pos + 1
            if j <= i:
                break
        c[i], c[j] = c[j], 1 - 2 * (signs & 1)
        signs >>= 1
    return c


def verify(pk, msg, sig, alg="ML-DSA-44", ctx=b""):
    """ML-DSA.Verify: True only for a valid, canonically encoded signature."""
    k, l, eta, tau, lam, gamma1, gamma2, omega = PARAMS[alg]
    zbits = gamma1.bit_length()
    c_len = lam // 4
    if len(ctx) > 255 or len(pk) != 32 + 320 * k or len(sig) != c_len + 32 * zbits * l + omega + k:
        return False
    z, pos = [], c_len
    for _ in range(l):
        z.append([gamma1 - v for v in _unpack(sig[pos:pos + 32 * zbits], zbits, 256)])
        pos += 32 * zbits
    h = hint_bit_unpack(sig[pos:], k, omega)
    if h is None or any(abs(x) >= gamma1 - tau * eta for p in z for x in p):
        return False
    rho = pk[:32]
    mu = hashlib.shake_256(hashlib.shake_256(pk).digest(64) + bytes([0, len(ctx)]) + ctx + msg).digest(64)
    c_hat = _ntt([x % Q for x in _sample_in_ball(sig[:c_len], tau)])
    z_hat = [_ntt([x % Q for x in p]) for p in z]
    w1_bits, w1 = ((Q - 1) // (2 * gamma2) - 1).bit_length(), b""
    for r in range(k):
        acc = [0] * 256
        for s in range(l):
            acc = [x + y * v for x, y, v in zip(acc, _rej_ntt_poly(rho + bytes([s, r])), z_hat[s])]
        t1_hat = _ntt([x << D for x in _unpack(pk[32 + 320 * r:32 + 320 * (r + 1)], 10, 256)])
        w = _intt([(x - y * v) % Q for x, y, v in zip(acc, c_hat, t1_hat)])
        w1 += _pack([use_hint(b, x, gamma2) for b, x in zip(h[r], w)], w1_bits)
    return hashlib.shake_256(mu + w1).digest(c_len) == sig[:c_len]
