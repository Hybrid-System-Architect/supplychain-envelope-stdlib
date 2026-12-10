# SPDX-License-Identifier: Apache-2.0
"""COSE_Sign1 verification (RFC 9052 Section 4.2 / 4.4) with EdDSA-Ed25519 (alg -8, RFC 9053; -19, RFC 9864) and
ECDSA P-256 / SHA-256 (alg -7, RFC 9053; -9, RFC 9864).

Header maps are typed strictly: labels are int or tstr (RFC 9052 Section 3), never bool / float / bstr, so true or -8.0
cannot stand in for 1 or -8; alg is an int; kid (label 4) is a bstr (RFC 9052 Section 3.1); crit is a non-empty array
of labels. Any violation is a report with valid = False, never a Python exception."""
from . import cbor, ed25519, p256

ALGS = {-8: "ed25519", -19: "ed25519", -7: "p256", -9: "p256"}
KNOWN_HEADER_LABELS = {1, 2, 3, 4, 5, 6}


def _label(x):
    return type(x) in (int, str)


def _header_error(prot, unprot):
    for name, bucket in (("protected", prot), ("unprotected", unprot)):
        if not all(_label(k) for k in bucket):
            return "%s header has a label that is not an int or tstr (RFC 9052 Section 3)" % name
        if 4 in bucket and not isinstance(bucket[4], bytes):
            return "kid (label 4) in the %s header must be a bstr (RFC 9052 Section 3.1)" % name
    if set(prot) & set(unprot):
        return "a header label appears in both buckets (RFC 9052 Section 3)"
    return None


def verify(message, key, external_aad=b"", detached_payload=None):
    """Returns a report dict: {valid, alg, reason, payload_len, kid}."""
    rep = {"valid": False, "alg": None, "reason": None, "payload_len": None, "kid": None}
    try:
        item = cbor.loads(message)
    except cbor.CBORError as e:
        rep["reason"] = "CBOR: " + str(e)
        return rep
    if isinstance(item, cbor.Tag):
        if item.tag != 18:
            rep["reason"] = "tag %d is not COSE_Sign1 (18)" % item.tag
            return rep
        item = item.value
    if not (isinstance(item, list) and len(item) == 4 and isinstance(item[0], bytes) and isinstance(item[1], dict)
            and (item[2] is None or isinstance(item[2], bytes)) and isinstance(item[3], bytes)):
        rep["reason"] = "not a COSE_Sign1 array [protected bstr, unprotected map, payload, signature]"
        return rep
    prot_raw, unprot, payload, sig = item
    try:
        prot = cbor.loads(prot_raw) if prot_raw else {}
    except cbor.CBORError as e:
        rep["reason"] = "protected header: " + str(e)
        return rep
    if not isinstance(prot, dict):
        rep["reason"] = "protected header is not a map"
        return rep
    rep["reason"] = _header_error(prot, unprot)
    if rep["reason"]:
        return rep
    alg = prot.get(1)
    rep["alg"] = alg
    kid = prot.get(4, unprot.get(4))
    rep["kid"] = kid.hex() if kid else None
    if type(alg) is not int or alg not in ALGS:
        rep["reason"] = "unsupported or missing protected alg %r" % (alg,)
        return rep
    crit = prot.get(2)
    if crit is not None:
        if (not isinstance(crit, list) or not crit or not all(_label(c) for c in crit) or any(c not in prot for c in crit)
                or any(c not in KNOWN_HEADER_LABELS for c in crit)):
            rep["reason"] = "crit lists a header that is absent or not understood (RFC 9052 Section 3.1)"
            return rep
    if payload is None:
        if detached_payload is None:
            rep["reason"] = "detached payload not supplied"
            return rep
        payload = detached_payload
    rep["payload_len"] = len(payload)
    kind, raw = key
    if ALGS[alg] != kind:
        rep["reason"] = "key type %s does not match alg %d" % (kind, alg)
        return rep
    to_be_signed = cbor.dumps(["Signature1", prot_raw, external_aad, payload])
    if kind == "ed25519":
        ok = ed25519.verify(raw, to_be_signed, sig)
    else:
        ok = len(sig) == 64 and p256.verify(raw, to_be_signed, sig)
    rep["valid"] = bool(ok)
    rep["reason"] = None if ok else "signature does not verify"
    return rep
