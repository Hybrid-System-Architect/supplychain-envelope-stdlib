# SPDX-License-Identifier: Apache-2.0
"""RFC 8785 JSON Canonicalization Scheme.

Parsing (RFC 8259 + I-JSON, RFC 7493): duplicate member names, lone surrogates (in member names too, checked before
the UTF-16 sort), NaN / Infinity and excessive nesting are rejected with JCSError, never a raw Python exception.
Serialisation (RFC 8785 Section 3.2): no whitespace; members sorted by the UTF-16 code units of their names;
strings escaped like ECMAScript JSON.stringify; numbers serialised like ECMAScript Number.prototype.toString
(shortest round-trip digits, exponent form outside 1e-6 <= |x| < 1e21). Integers outside +-(2**53 - 1) that are
written without fraction or exponent are rejected, because I-JSON cannot represent them exactly.
"""
import json
import math


class JCSError(ValueError):
    pass


def _lone_surrogate(s):
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in s)


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if _lone_surrogate(k):
            raise JCSError("lone surrogate in member name %r" % k)
        if k in out:
            raise JCSError("duplicate member name %r" % k)
        out[k] = v
    return out


def _int(text):
    v = int(text)
    if abs(v) > 2 ** 53 - 1:
        raise JCSError("integer %s outside the I-JSON range" % text)
    return float(v)


def _const(name):
    raise JCSError("%s is not JSON" % name)


def parse(text):
    try:
        return json.loads(text, object_pairs_hook=_pairs, parse_int=_int, parse_constant=_const)
    except json.JSONDecodeError as e:
        raise JCSError(str(e))
    except RecursionError:
        raise JCSError("nesting too deep")


def _number(x):
    if math.isnan(x) or math.isinf(x):
        raise JCSError("NaN / Infinity cannot be serialised")
    if x == 0:
        return "0"
    r = repr(x)                                   # shortest round-trip digits (David Gay / Grisu-equivalent)
    sign = "-" if r.startswith("-") else ""
    r = r.lstrip("-")
    if "e" in r:
        mant, exp = r.split("e")
        exp = int(exp)
    else:
        mant, exp = r, 0
    if "." in mant:
        ip, fp = mant.split(".")
    else:
        ip, fp = mant, ""
    digits = (ip + fp).lstrip("0")
    lead = len(ip.lstrip("0")) if ip.strip("0") else -(len(fp) - len(fp.lstrip("0")))
    point = lead + exp                            # value = 0.d1d2... x 10^point
    digits = digits.rstrip("0") or "0"
    k = len(digits)
    if k <= point <= 21:
        out = digits + "0" * (point - k)
    elif 0 < point <= 21:
        out = digits[:point] + "." + digits[point:]
    elif -6 < point <= 0:
        out = "0." + "0" * (-point) + digits
    else:
        e = point - 1
        out = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e > 0 else "-") + str(abs(e))
    return sign + out


def _string(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if 0xD800 <= o <= 0xDFFF:
            raise JCSError("lone surrogate in string")
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16(s):
    try:
        return s.encode("utf-16-be")
    except UnicodeEncodeError:
        raise JCSError("lone surrogate in member name")


def serialize(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, float):
        return _number(v)
    if isinstance(v, int):
        return _number(float(_int(str(v))))
    if isinstance(v, str):
        return _string(v)
    if isinstance(v, list):
        return "[" + ",".join(serialize(x) for x in v) + "]"
    if isinstance(v, dict):
        if not all(isinstance(k, str) for k in v):
            raise JCSError("member names must be strings")
        return "{" + ",".join(_string(k) + ":" + serialize(v[k]) for k in sorted(v, key=_utf16)) + "}"
    raise JCSError("unsupported type %s" % type(v).__name__)


def canonicalize(text):
    """JSON text -> canonical UTF-8 bytes."""
    try:
        return serialize(parse(text)).encode("utf-8")
    except RecursionError:
        raise JCSError("nesting too deep")
