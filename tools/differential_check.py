# SPDX-License-Identifier: Apache-2.0
"""Maintainer tool: differential test of the pure-Python Ed25519, ECDSA P-256 and ML-DSA-44 verifiers against
pyca/cryptography (OpenSSL >= 3.5 for ML-DSA). Random keys and messages; half of the signatures get one flipped bit.
Usage: python tools/differential_check.py [N]"""
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from cryptography.exceptions import InvalidSignature                      # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization          # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa  # noqa: E402
from supplychain_envelope import ed25519 as E, mldsa as M, p256 as P      # noqa: E402

n = int(sys.argv[1]) if len(sys.argv) > 1 else 150
score = {}


def tally(group, ours, ref_call):
    try:
        ref_call()
        ref = True
    except InvalidSignature:
        ref = False
    s = score.setdefault(group, [0, 0])
    s[0] += ours == ref
    s[1] += 1


def flip(sig, lo=0):
    sig = bytearray(sig)
    sig[random.randrange(lo, len(sig))] ^= 1 << random.randrange(8)
    return bytes(sig)


for i in range(n):
    k = ed25519.Ed25519PrivateKey.generate()
    m = os.urandom(random.randint(0, 200))
    s = k.sign(m)
    s = flip(s) if i % 2 else s
    tally("Ed25519", E.verify(k.public_key().public_bytes_raw(), m, s), lambda: k.public_key().verify(s, m))
for i in range(n):
    k = ec.generate_private_key(ec.SECP256R1())
    pk = k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    m = os.urandom(random.randint(0, 200))
    s = k.sign(m, ec.ECDSA(hashes.SHA256()))
    s = flip(s, 8) if i % 2 else s
    tally("ECDSA P-256", P.verify(pk, m, s), lambda: k.public_key().verify(s, m, ec.ECDSA(hashes.SHA256())))
for i in range(max(1, n // 3)):
    k = mldsa.MLDSA44PrivateKey.generate()
    m, ctx = os.urandom(random.randint(0, 200)), os.urandom(i % 3 * 10)
    s = k.sign(m, ctx) if ctx else k.sign(m)
    s = flip(s) if i % 2 else s
    tally("ML-DSA-44", M.verify(k.public_key().public_bytes_raw(), m, s, "ML-DSA-44", ctx),
          lambda: k.public_key().verify(s, m, ctx) if ctx else k.public_key().verify(s, m))
for g, (ok, total) in score.items():
    print("%-12s %4d / %d" % (g, ok, total))
agree, total = (sum(v[i] for v in score.values()) for i in (0, 1))
print("agreement with pyca/OpenSSL: %d / %d" % (agree, total))
sys.exit(0 if agree == total else 1)
