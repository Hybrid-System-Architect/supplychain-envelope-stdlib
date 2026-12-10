# SPDX-License-Identifier: Apache-2.0
"""Offline verification of C2SP signed notes carrying transparency-log checkpoints:
  c2sp.org/signed-note       note format, key IDs, verifier keys (vkeys), strict canonical base64
  c2sp.org/tlog-checkpoint   origin, tree size, root hash, extension lines
  c2sp.org/tlog-cosignature  checkpoint cosignatures
Signature types (signed-note "Signature types"):
  0x01  Ed25519 over the note text (the log signature, as on sum.golang.org)
  0x04  timestamped Ed25519 cosignature: "cosignature/v1\\ntime <t>\\n" || note text; signature = u64 t || sig[64]
  0x06  timestamped ML-DSA-44 cosignature over the CosignedSubtree structure (label "subtree/v1\\n\\0", cosigner name,
        u64 t, origin, start = 0, end = tree size, root); signature = u64 t || sig[2420]; empty ML-DSA context.
        Extension lines are not covered by this signature, so a checkpoint with extension lines is rejected for 0x06.
Rules applied: valid UTF-8, no control characters but newline, text separated by the last blank line, key names
non-empty without spaces or '+', key ID = SHA-256(name || 0x0A || type || key)[:4], at most 100 signature lines, no
duplicate (name, key ID) lines, unknown keys ignored, any known key that fails rejects the whole note, at least one
(or the requested threshold of distinct) known keys must verify. A size-0 checkpoint must carry the empty-tree root.
"""
import base64
import binascii
import hashlib
import re

from . import ed25519, merkle, mldsa

TYPES = {0x01: ("ed25519", 32), 0x04: ("cosignature/v1 Ed25519", 32), 0x06: ("cosignature ML-DSA-44", 1312)}
MAX_SIGS, MAX_NOTE = 100, 1 << 20
EM_DASH = "— "


class NoteError(ValueError):
    pass


def b64(s):
    """Standard base64 with padding, canonical (RFC 4648 Sections 4 and 3.5)."""
    try:
        out = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise NoteError("invalid base64")
    if base64.b64encode(out).decode("ascii") != s:
        raise NoteError("non-canonical base64")
    return out


def valid_name(name):
    return bool(name) and "+" not in name and not any(c.isspace() or ord(c) < 0x20 for c in name)


def key_id(name, sig_type, key):
    return int.from_bytes(hashlib.sha256(name.encode() + b"\n" + bytes([sig_type]) + key).digest()[:4], "big")


class Verifier:
    def __init__(self, name, sig_type, key):
        if not valid_name(name):
            raise NoteError("invalid key name %r" % name)
        if sig_type not in TYPES:
            raise NoteError("unsupported signature type 0x%02x (0x01, 0x04, 0x06 are supported)" % sig_type)
        if len(key) != TYPES[sig_type][1]:
            raise NoteError("%s key must be %d bytes" % (TYPES[sig_type][0], TYPES[sig_type][1]))
        if sig_type in (0x04, 0x06) and len(name.encode()) > 255:
            raise NoteError("cosigner name longer than 255 bytes")
        self.name, self.type, self.key, self.id = name, sig_type, key, key_id(name, sig_type, key)

    def describe(self):
        return "%s+%08x+%s" % (self.name, self.id, base64.b64encode(bytes([self.type]) + self.key).decode())


def parse_vkey(vkey):
    """<name>+<8 lowercase hex key ID>+<base64(type || key)>; the key ID must match the key."""
    parts = vkey.strip().split("+", 2)                  # the base64 part may itself contain '+'
    if len(parts) != 3 or not re.fullmatch("[0-9a-f]{8}", parts[1]):
        raise NoteError("malformed vkey (expected name+hex8+base64)")
    raw = b64(parts[2])
    if not raw:
        raise NoteError("empty vkey key material")
    v = Verifier(parts[0], raw[0], raw[1:])
    if v.id != int(parts[1], 16):
        raise NoteError("vkey key ID %s does not match SHA-256(name || 0x0A || type || key)[:4] = %08x" % (parts[1], v.id))
    return v


def from_key(name, kind, raw):
    """A cosigner from a plain public key: Ed25519 -> type 0x04, ML-DSA-44 -> type 0x06."""
    types = {"ed25519": 0x04, "mldsa44": 0x06}
    if kind not in types:
        raise NoteError("cosigner keys must be Ed25519 or ML-DSA-44, not %s" % kind)
    return Verifier(name, types[kind], raw)


def parse_note(data):
    """-> (text, [(name, key ID, signature bytes)]); raises NoteError."""
    if len(data) > MAX_NOTE:
        raise NoteError("note larger than %d bytes" % MAX_NOTE)
    try:
        msg = data.decode("utf-8")
    except UnicodeDecodeError:
        raise NoteError("note is not valid UTF-8")
    if any(ord(c) < 0x20 and c != "\n" for c in msg):
        raise NoteError("note contains control characters")
    split = msg.rfind("\n\n")
    if split < 0:
        raise NoteError("no blank line between text and signatures")
    text, block = msg[:split + 1], msg[split + 2:]
    if not block.endswith("\n"):
        raise NoteError("signature block must end with a newline")
    sigs, seen = [], set()
    for line in block[:-1].split("\n"):
        if not line.startswith(EM_DASH):
            raise NoteError("signature line does not start with U+2014 and a space")
        name, _, enc = line[len(EM_DASH):].partition(" ")
        if not valid_name(name) or not enc:
            raise NoteError("malformed signature line")
        raw = b64(enc)
        if len(raw) < 5:
            raise NoteError("signature shorter than key ID plus one byte")
        kid = int.from_bytes(raw[:4], "big")
        if (name, kid) in seen:
            raise NoteError("duplicate signature line for %s %08x (c2sp.org/tlog-checkpoint)" % (name, kid))
        seen.add((name, kid))
        sigs.append((name, kid, raw[4:]))
        if len(sigs) > MAX_SIGS:
            raise NoteError("more than %d signatures" % MAX_SIGS)
    return text, sigs


def parse_checkpoint(text):
    """-> (origin, tree size, root hash, extension lines); raises NoteError."""
    lines = text[:-1].split("\n") if text.endswith("\n") else []
    if len(lines) < 3:
        raise NoteError("checkpoint needs origin, tree size and root hash lines")
    origin, size, root, ext = lines[0], lines[1], lines[2], lines[3:]
    if not origin or len(origin.encode()) > 255:
        raise NoteError("origin must be 1..255 bytes")
    if not re.fullmatch(r"0|[1-9][0-9]*", size) or int(size) >= 1 << 63:
        raise NoteError("tree size is not a canonical decimal below 2^63")
    h = b64(root)
    if len(h) != 32:
        raise NoteError("root hash is %d bytes, expected 32" % len(h))
    if any(not e for e in ext):
        raise NoteError("empty extension line")
    if int(size) == 0 and h != merkle.EMPTY_ROOT:
        raise NoteError("a size-0 checkpoint must carry SHA-256('') as root (RFC 9162 Section 2.1.1)")
    return origin, int(size), h, ext


def cosigned_subtree(name, timestamp, origin, start, end, root):
    """c2sp.org/tlog-cosignature CosignedSubtree for ML-DSA-44."""
    n, o = name.encode(), origin.encode()
    return (b"subtree/v1\n\x00" + bytes([len(n)]) + n + timestamp.to_bytes(8, "big") + bytes([len(o)]) + o +
            start.to_bytes(8, "big") + end.to_bytes(8, "big") + root)


def _check_one(v, text, sig, cp):
    """-> (ok, timestamp)."""
    if v.type == 0x01:
        return len(sig) == 64 and ed25519.verify(v.key, text.encode(), sig), None
    want = 72 if v.type == 0x04 else 8 + 2420
    if len(sig) != want:
        return False, None
    t = int.from_bytes(sig[:8], "big")
    if t >= 1 << 63:
        return False, t
    if v.type == 0x04:
        return ed25519.verify(v.key, b"cosignature/v1\ntime %d\n" % t + text.encode(), sig[8:]), t
    origin, size, root, ext = cp
    if ext:
        return False, t                       # extension lines would look signed but are not covered by ML-DSA-44
    return mldsa.verify(v.key, cosigned_subtree(v.name, t, origin, 0, size, root), sig[8:], "ML-DSA-44"), t


def verify(data, verifiers, threshold=1):
    """data: the signed checkpoint note (bytes). Returns a report dict."""
    rep = {"valid": False, "reason": None, "origin": None, "tree_size": None, "root": None, "verified": 0,
           "unknown_signatures": 0, "signatures": []}
    if type(threshold) is not int or threshold < 1:
        rep["reason"] = "threshold must be an integer >= 1"
        return rep
    try:
        text, sigs = parse_note(data)
        cp = parse_checkpoint(text)
    except NoteError as e:
        rep["reason"] = str(e)
        return rep
    rep["origin"], rep["tree_size"], rep["root"] = cp[0], cp[1], cp[2].hex()
    known = {(v.name, v.id): v for v in verifiers}
    good = set()
    for name, kid, sig in sigs:
        v = known.get((name, kid))
        if v is None:
            rep["unknown_signatures"] += 1
            continue
        ok, t = _check_one(v, text, sig, cp)
        rep["signatures"].append({"name": name, "key_id": "%08x" % kid, "type": TYPES[v.type][0], "timestamp": t, "valid": ok})
        if not ok:
            rep["reason"] = "signature by %s (%08x, %s) does not verify%s" % (
                name, kid, TYPES[v.type][0], "; ML-DSA-44 cosignatures do not cover extension lines" if v.type == 0x06 and cp[3] else "")
            return rep
        good.add((name, kid))
    rep["verified"] = len(good)
    if len(good) < threshold:
        rep["reason"] = "%d known signature(s) verified, threshold %d" % (len(good), threshold)
        return rep
    rep["valid"] = True
    return rep
