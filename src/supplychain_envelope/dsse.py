# SPDX-License-Identifier: Apache-2.0
"""DSSE v1 envelopes (secure-systems-lab/dsse, protocol.md / envelope.md) and in-toto Statement v1 subject checks.

PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body, LEN as ASCII decimal without leading zeros.
Signatures: Ed25519 (64 bytes) or ECDSA P-256 / SHA-256 (DER or raw r||s).
Base64 is strict: verifiers must accept standard and URL-safe encodings (protocol.md), so either alphabet is accepted,
padded or unpadded, but never a mix, never whitespace or foreign characters, and never non-zero padding bits.
The threshold must be at least 1."""
import base64, binascii, hashlib, json, os, re

from . import ed25519, p256

INTOTO_TYPE = "application/vnd.in-toto+json"
STATEMENT_V1 = "https://in-toto.io/Statement/v1"
HEX_LEN = {"sha256": 64, "sha384": 96, "sha512": 128, "sha1": 40, "sha224": 56, "sha512_224": 56, "sha512_256": 64}
_STD, _URL = re.compile(r"[A-Za-z0-9+/]*={0,2}"), re.compile(r"[A-Za-z0-9_-]*={0,2}")


def pae(payload_type, body):
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def b64decode_strict(s):
    """Standard or URL-safe base64 (RFC 4648 Sections 4 / 5), padded or not; canonical. Raises ValueError."""
    if not isinstance(s, str):
        raise ValueError("base64 value is not a string")
    url = bool(re.search(r"[-_]", s))
    if not (_URL if url else _STD).fullmatch(s) or (url and re.search(r"[+/]", s)):
        raise ValueError("not strict base64 (foreign character, whitespace or mixed alphabets)")
    bare = s.rstrip("=")
    if len(bare) % 4 == 1 or (len(bare) != len(s) and len(s) % 4):
        raise ValueError("base64 length or padding is invalid")
    try:
        out = base64.b64decode(bare + "=" * (-len(bare) % 4), altchars=b"-_" if url else None, validate=True)
    except binascii.Error as e:
        raise ValueError("base64: %s" % e)
    again = (base64.urlsafe_b64encode(out) if url else base64.b64encode(out)).decode()
    if (again if len(bare) != len(s) else again.rstrip("=")) != s:
        raise ValueError("non-canonical base64 (padding bits are not zero)")
    return out


def verify(envelope_json, keys, threshold=1):
    """keys: list of (kind, raw). Returns {valid, payload_type, valid_signatures, signatures, payload}."""
    rep = {"valid": False, "payload_type": None, "valid_signatures": 0, "signatures": 0, "reason": None, "payload": None}
    if type(threshold) is not int or threshold < 1:
        rep["reason"] = "threshold must be an integer >= 1"
        return rep
    try:
        env = json.loads(envelope_json)
        if not isinstance(env, dict) or not isinstance(env.get("payloadType"), str) or not isinstance(env.get("signatures"), list):
            raise ValueError("payloadType must be a string and signatures a list")
        ptype, body, sigs = env["payloadType"], b64decode_strict(env.get("payload")), env["signatures"]
    except (ValueError, RecursionError) as e:
        rep["reason"] = "not a DSSE envelope: %s" % e
        return rep
    rep["payload_type"], rep["signatures"], rep["payload"] = ptype, len(sigs), body
    msg = pae(ptype, body)
    used = set()
    for s in sigs:
        try:
            sig = b64decode_strict(s.get("sig") if isinstance(s, dict) else None)
        except ValueError:
            continue
        for i, (kind, raw) in enumerate(keys):
            if i in used or kind not in ("ed25519", "p256"):
                continue
            ok = ed25519.verify(raw, msg, sig) if kind == "ed25519" else p256.verify(raw, msg, sig)
            if ok:
                used.add(i)
                rep["valid_signatures"] += 1
                break
    rep["valid"] = rep["valid_signatures"] >= threshold
    if not rep["valid"]:
        rep["reason"] = "%d valid signature(s), threshold %d" % (rep["valid_signatures"], threshold)
    return rep


def check_statement(payload, artifact_dir=None, require_names=False):
    """in-toto Statement v1: structure and DigestSet encoding; a subject name, when present, is a non-empty string
    (the spec makes name optional, so it is required only with require_names or artifact_dir); with artifact_dir,
    every subject's sha256 must match the named file."""
    rep = {"valid": False, "reason": None, "subjects": 0, "matched": 0, "predicate_type": None}
    try:
        st = json.loads(payload)
    except (ValueError, RecursionError):
        rep["reason"] = "payload is not JSON"
        return rep
    if not isinstance(st, dict) or st.get("_type") != STATEMENT_V1:
        rep["reason"] = "_type is not %s" % STATEMENT_V1
        return rep
    subs = st.get("subject")
    if not isinstance(subs, list) or not subs or not isinstance(st.get("predicateType"), str) or not st["predicateType"]:
        rep["reason"] = "subject list and predicateType are required"
        return rep
    if "predicate" in st and not isinstance(st["predicate"], dict):
        rep["reason"] = "predicate must be an object"
        return rep
    rep["predicate_type"], rep["subjects"] = st["predicateType"], len(subs)
    for n, s in enumerate(subs):
        d = s.get("digest") if isinstance(s, dict) else None
        if not isinstance(d, dict) or not d or not all(isinstance(k, str) and isinstance(v, str) and v for k, v in d.items()):
            rep["reason"] = "subject %d: digest must be a non-empty map of algorithm -> string" % n
            return rep
        bad = [k for k in d if k in HEX_LEN and not re.fullmatch("[0-9a-f]{%d}" % HEX_LEN[k], d[k])]
        if bad:
            rep["reason"] = "subject %d: %s digest is not %d lowercase hex digits" % (n, bad[0], HEX_LEN[bad[0]])
            return rep
        name = s.get("name")
        if name is not None and (not isinstance(name, str) or not name):
            rep["reason"] = "subject %d: name must be a non-empty string when present" % n
            return rep
        if name is None and (require_names or artifact_dir is not None):
            rep["reason"] = "subject %d: name is required%s" % (n, " to match an artifact" if artifact_dir is not None else "")
            return rep
        if artifact_dir is not None:
            base = os.path.realpath(artifact_dir)
            path = None if "\x00" in name or os.path.isabs(name) else os.path.realpath(os.path.join(base, name))
            if path is None or os.path.commonpath([base, path]) != base:
                rep["reason"] = "subject %r: name escapes the artifact directory" % name
                return rep
            if "sha256" not in d or not os.path.isfile(path):
                rep["reason"] = "subject %r: no sha256 or file missing" % name
                return rep
            if hashlib.sha256(open(path, "rb").read()).hexdigest() != d["sha256"]:
                rep["reason"] = "subject %r: sha256 mismatch" % name
                return rep
            rep["matched"] += 1
    rep["valid"] = True
    return rep
