# SPDX-License-Identifier: Apache-2.0
"""ECDSA P-256 / SHA-256 signature verification (FIPS 186-5 Section 6.4.2, curve from SP 800-186) in pure Python.
Accepts raw r||s (COSE, RFC 9053) or DER Ecdsa-Sig-Value (RFC 3279). Verification only."""
import hashlib

P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = P - 3
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def on_curve(pt):
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0]:
        if (p[1] + q[1]) % P == 0:
            return None
        lam = (3 * p[0] * p[0] + A) * pow(2 * p[1], P - 2, P) % P
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], P - 2, P) % P
    x = (lam * lam - p[0] - q[0]) % P
    return (x, (lam * (p[0] - x) - p[1]) % P)


def _mul(k, pt):
    out = None
    while k:
        if k & 1:
            out = _add(out, pt)
        pt = _add(pt, pt)
        k >>= 1
    return out


def decode_point(b):
    if len(b) != 65 or b[0] != 4:
        return None
    pt = (int.from_bytes(b[1:33], "big"), int.from_bytes(b[33:], "big"))
    return pt if on_curve(pt) else None


def _der_sig(sig):
    if len(sig) < 8 or sig[0] != 0x30 or sig[1] != len(sig) - 2:
        return None
    pos, out = 2, []
    for _ in range(2):
        if sig[pos] != 0x02:
            return None
        n = sig[pos + 1]
        v = sig[pos + 2:pos + 2 + n]
        if len(v) != n or n == 0 or (n > 1 and v[0] == 0 and not v[1] & 0x80) or v[0] & 0x80:
            return None
        out.append(int.from_bytes(v, "big"))
        pos += 2 + n
    return out if pos == len(sig) else None


def verify(public_point, message, signature):
    q = decode_point(public_point)
    if q is None:
        return False
    if len(signature) == 64:
        r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    else:
        rs = _der_sig(signature)
        if rs is None:
            return False
        r, s = rs
    if not (1 <= r < N and 1 <= s < N):
        return False
    e = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, N - 2, N)
    pt = _add(_mul(e * w % N, G), _mul(r * w % N, q))
    return pt is not None and pt[0] % N == r
