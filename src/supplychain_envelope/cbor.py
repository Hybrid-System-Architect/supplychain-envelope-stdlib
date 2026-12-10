# SPDX-License-Identifier: Apache-2.0
"""Minimal CBOR (RFC 8949) for COSE: a strict decoder (definite lengths only, shortest-form arguments, no trailing
bytes) and the deterministic encoder of RFC 8949 Section 4.2.1 used to build Sig_structure."""
import struct


class CBORError(ValueError):
    pass


class Tag:
    __slots__ = ("tag", "value")

    def __init__(self, tag, value):
        self.tag, self.value = tag, value


def _arg(data, pos, ai):
    if ai < 24:
        return ai, pos
    size = {24: 1, 25: 2, 26: 4, 27: 8}.get(ai)
    if size is None:
        raise CBORError("indefinite length or reserved additional information %d" % ai)
    if pos + size > len(data):
        raise CBORError("truncated argument")
    v = int.from_bytes(data[pos:pos + size], "big")
    if (size == 1 and v < 24) or (size > 1 and v < 1 << (4 * size)):
        raise CBORError("argument not in shortest form")
    return v, pos + size


def _decode(data, pos, depth):
    if depth > 64:
        raise CBORError("nesting too deep")
    if pos >= len(data):
        raise CBORError("truncated item")
    ib = data[pos]
    mt, ai = ib >> 5, ib & 0x1F
    pos += 1
    if mt == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai == 22:
            return None, pos
        if ai in (25, 26, 27):
            size = {25: 2, 26: 4, 27: 8}[ai]
            raw = data[pos:pos + size]
            if len(raw) != size:
                raise CBORError("truncated float")
            return struct.unpack(">" + {2: "e", 4: "f", 8: "d"}[size], raw)[0], pos + size
        raise CBORError("unsupported simple value %d" % ai)
    val, pos = _arg(data, pos, ai)
    if mt == 0:
        return val, pos
    if mt == 1:
        return -1 - val, pos
    if mt in (2, 3):
        raw = data[pos:pos + val]
        if len(raw) != val:
            raise CBORError("truncated string")
        if mt == 3:
            try:
                return raw.decode("utf-8"), pos + val
            except UnicodeDecodeError:
                raise CBORError("invalid UTF-8 in text string")
        return bytes(raw), pos + val
    if mt == 4:
        out = []
        for _ in range(val):
            item, pos = _decode(data, pos, depth + 1)
            out.append(item)
        return out, pos
    if mt == 5:
        out = {}
        for _ in range(val):
            k, pos = _decode(data, pos, depth + 1)
            if isinstance(k, (list, dict, Tag)):
                raise CBORError("unsupported map key type")
            if k in out:
                raise CBORError("duplicate map key")
            v, pos = _decode(data, pos, depth + 1)
            out[k] = v
        return out, pos
    item, pos = _decode(data, pos, depth + 1)
    return Tag(val, item), pos


def loads(data):
    item, pos = _decode(bytes(data), 0, 0)
    if pos != len(data):
        raise CBORError("%d trailing byte(s)" % (len(data) - pos))
    return item


def _head(mt, v):
    if v < 24:
        return bytes([mt << 5 | v])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if v < 1 << (8 * size):
            return bytes([mt << 5 | ai]) + v.to_bytes(size, "big")
    raise CBORError("integer too large")


def dumps(value):
    """Deterministic encoding (RFC 8949 Section 4.2.1): shortest arguments, map keys sorted by encoded bytes."""
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if value is None:
        return b"\xf6"
    kind = type(value)
    if kind is int:
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if kind in (bytes, bytearray):
        return _head(2, len(value)) + bytes(value)
    if kind is str:
        b = value.encode("utf-8")
        return _head(3, len(b)) + b
    if kind in (list, tuple):
        return _head(4, len(value)) + b"".join(dumps(x) for x in value)
    if kind is dict:
        items = sorted((dumps(k), dumps(v)) for k, v in value.items())
        return _head(5, len(items)) + b"".join(k + v for k, v in items)
    if kind is Tag:
        return _head(6, value.tag) + dumps(value.value)
    raise CBORError("cannot encode %s" % type(value).__name__)
