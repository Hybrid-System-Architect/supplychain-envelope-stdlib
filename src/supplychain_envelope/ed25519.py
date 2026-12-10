# SPDX-License-Identifier: Apache-2.0
"""Ed25519 signature verification (RFC 8032 Section 5.1.7) in pure Python. Verification only.

Decoding rejects non-canonical encodings (y >= p, x = 0 with the sign bit set) and S >= L. The group equation is
the cofactored form [8][S]B = [8]R + [8][k]A' that RFC 8032 Section 5.1.7 states. Points use extended twisted
Edwards coordinates (X : Y : Z : T) with x = X/Z, y = Y/Z, xy = T/Z.
"""
import hashlib

FIELD = (1 << 255) - 19
ORDER = (1 << 252) + 27742317777372353535851937790883648493
CURVE_D = FIELD - 121665 * pow(121666, FIELD - 2, FIELD) % FIELD
ROOT_MINUS_ONE = pow(2, (FIELD - 1) >> 2, FIELD)
IDENTITY = (0, 1, 1, 0)


def point_add(u, v):
    ux, uy, uz, ut = u
    vx, vy, vz, vt = v
    k1 = (uy - ux) * (vy - vx) % FIELD
    k2 = (uy + ux) * (vy + vx) % FIELD
    k3 = 2 * CURVE_D * ut * vt % FIELD
    k4 = 2 * uz * vz % FIELD
    e, f, g, h = k2 - k1, k4 - k3, k4 + k3, k2 + k1
    return (e * f % FIELD, g * h % FIELD, f * g % FIELD, e * h % FIELD)


def scalar_mult(scalar, point):
    acc = IDENTITY
    for bit in bin(scalar)[2:]:
        acc = point_add(acc, acc)
        if bit == "1":
            acc = point_add(acc, point)
    return acc


def same_point(u, v):
    cross_x = u[0] * v[2] - v[0] * u[2]
    cross_y = u[1] * v[2] - v[1] * u[2]
    return cross_x % FIELD == 0 and cross_y % FIELD == 0


def decode_point(encoded):
    if len(encoded) != 32:
        return None
    word = int.from_bytes(encoded, "little")
    x_sign, y = word >> 255, word & ((1 << 255) - 1)
    if y >= FIELD:
        return None
    xx = (y * y - 1) * pow(CURVE_D * y * y + 1, FIELD - 2, FIELD) % FIELD
    if xx == 0:
        return None if x_sign else (0, y, 1, 0)
    x = pow(xx, (FIELD + 3) >> 3, FIELD)
    if (x * x - xx) % FIELD != 0:
        x = x * ROOT_MINUS_ONE % FIELD
    if (x * x - xx) % FIELD != 0:
        return None
    if x & 1 != x_sign:
        x = FIELD - x
    return (x, y, 1, x * y % FIELD)


BASE = decode_point((4 * pow(5, FIELD - 2, FIELD) % FIELD).to_bytes(32, "little"))


def verify(public_key, message, sig):
    if len(public_key) != 32 or len(sig) != 64:
        return False
    big_a, big_r = decode_point(public_key), decode_point(sig[:32])
    if big_a is None or big_r is None:
        return False
    s_value = int.from_bytes(sig[32:], "little")
    if s_value >= ORDER:
        return False
    digest = hashlib.sha512(sig[:32] + public_key + message).digest()
    h_value = int.from_bytes(digest, "little") % ORDER
    lhs = scalar_mult(8, scalar_mult(s_value, BASE))
    rhs = scalar_mult(8, point_add(big_r, scalar_mult(h_value, big_a)))
    return same_point(lhs, rhs)
