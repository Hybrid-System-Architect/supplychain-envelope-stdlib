# SPDX-License-Identifier: Apache-2.0
"""Public-key input: raw hex (32-byte Ed25519, 65-byte uncompressed P-256 point, 1312-byte ML-DSA-44 key) or
SubjectPublicKeyInfo (PEM / DER) for Ed25519 (RFC 8410), ECDSA P-256 (RFC 5480) and ML-DSA-44 (RFC 9881).
Returns (kind, raw) with kind "ed25519", "p256" or "mldsa44"; malformed input raises ValueError with a reason.

The DER reader is strict and bounds-checked: single-octet tags, definite minimal lengths (no 0x80 indefinite form,
no long form below 128, no leading zero length octets), no trailing bytes."""
import base64
import binascii
import re

OID_ED25519 = bytes.fromhex("2b6570")                         # 1.3.101.112
OID_EC = bytes.fromhex("2a8648ce3d0201")                      # 1.2.840.10045.2.1
OID_P256 = bytes.fromhex("2a8648ce3d030107")                  # 1.2.840.10045.3.1.7
OID_MLDSA44 = bytes.fromhex("608648016503040311")            # 2.16.840.1.101.3.4.3.17
SIZES = {"ed25519": 32, "p256": 65, "mldsa44": 1312}


def _tlv(b, pos):
    if pos + 2 > len(b):
        raise ValueError("truncated DER: no tag / length at offset %d" % pos)
    tag, n = b[pos], b[pos + 1]
    pos += 2
    if tag & 0x1F == 0x1F:
        raise ValueError("multi-octet DER tags are not supported")
    if n == 0x80:
        raise ValueError("indefinite length is not DER")
    if n & 0x80:
        k = n & 0x7F
        if k > 4 or pos + k > len(b):
            raise ValueError("truncated or oversized DER length field")
        if b[pos] == 0:
            raise ValueError("non-minimal DER length (leading zero octet)")
        n = int.from_bytes(b[pos:pos + k], "big")
        if n < 0x80:
            raise ValueError("non-minimal DER length (long form below 128)")
        pos += k
    if pos + n > len(b):
        raise ValueError("truncated DER: content shorter than its length")
    return tag, b[pos:pos + n], pos + n


def _check(kind, raw):
    if len(raw) != SIZES[kind] or (kind == "p256" and raw[0] != 4):
        raise ValueError("%s public key must be %d bytes%s" % (kind, SIZES[kind], " (uncompressed point)" if kind == "p256" else ""))
    return kind, raw


def from_spki(der):
    tag, body, end = _tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("not a SubjectPublicKeyInfo (or trailing bytes)")
    t1, alg, p = _tlv(body, 0)
    t2, bits, p2 = _tlv(body, p)
    if t1 != 0x30 or t2 != 0x03 or p2 != len(body) or not bits or bits[0] != 0:
        raise ValueError("malformed SubjectPublicKeyInfo")
    ta, oid, q = _tlv(alg, 0)
    if ta != 0x06:
        raise ValueError("malformed AlgorithmIdentifier")
    if oid == OID_ED25519 and q == len(alg):
        return _check("ed25519", bits[1:])
    if oid == OID_MLDSA44 and q == len(alg):
        return _check("mldsa44", bits[1:])
    if oid == OID_EC and q < len(alg):
        tc, curve, q2 = _tlv(alg, q)
        if tc == 0x06 and curve == OID_P256 and q2 == len(alg):
            return _check("p256", bits[1:])
    raise ValueError("unsupported key algorithm (Ed25519, ECDSA P-256 or ML-DSA-44 with absent parameters expected)")


def load(text_or_bytes):
    data = text_or_bytes if isinstance(text_or_bytes, bytes) else text_or_bytes.encode()
    s = data.decode("ascii", "replace").strip()
    m = re.search(r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", s, re.S)
    if m:
        try:
            return from_spki(base64.b64decode("".join(m.group(1).split()), validate=True))
        except binascii.Error as e:
            raise ValueError("PEM body is not valid base64: %s" % e)
    if s and re.fullmatch(r"[0-9a-fA-F]+", s):
        if len(s) % 2:
            raise ValueError("hex key has an odd number of digits")
        raw = bytes.fromhex(s)
        for kind, size in SIZES.items():
            if len(raw) == size and (kind != "p256" or raw[0] == 4):
                return kind, raw
        return from_spki(raw)
    return from_spki(data)
