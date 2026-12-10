# SPDX-License-Identifier: Apache-2.0
"""python -m supplychain_envelope <command> ... ; every command accepts --json.

  merkle-root      FILE...                      RFC 9162 root over the files as leaves (in the given order)
  merkle-inclusion --leaf FILE --index I --size N --root HEX --path HEX[,HEX...]
  merkle-consistency --first M --second N --first-root HEX --second-root HEX --path HEX[,HEX...]
  jcs              FILE                         RFC 8785 canonical form to stdout
  cose-verify      FILE --key KEY [--payload FILE] [--aad HEX]
  dsse-verify      FILE --key KEY [--key KEY...] [--threshold T] [--artifacts DIR] [--require-subject-names]
  note-verify      FILE (--key VKEY | --cosigner NAME=KEY)... [--threshold T]
                   [--leaf FILE --index I --inclusion-path HEX,...] [--old-size M --old-root HEX --consistency-path HEX,...]
  selftest         [--fixtures DIR]
KEY: hex (Ed25519 32 bytes / P-256 65-byte point / ML-DSA-44 1312 bytes) or a PEM / DER SubjectPublicKeyInfo file.
VKEY: a C2SP signed-note verifier key <name>+<hex8>+<base64> (types 0x01, 0x04, 0x06), or a file containing one.
Hashes are 32-byte SHA-256 values in hex; anything else is reported as invalid input, not as a traceback.
"""
import argparse
import json
import os
import sys
import time

from . import __version__, cose, dsse, jcs, keys, merkle, note


class InputError(ValueError):
    pass


def _key(arg):
    try:
        return keys.load(open(arg, "rb").read() if os.path.isfile(arg) else arg)
    except ValueError as e:
        raise InputError("key %r: %s" % (arg, e))


def _hex32(s, what):
    try:
        h = bytes.fromhex(s.strip())
    except ValueError:
        raise InputError("%s is not valid hex" % what)
    if len(h) != merkle.HASH_SIZE:
        raise InputError("%s is %d bytes, expected a %d-byte SHA-256 hash" % (what, len(h), merkle.HASH_SIZE))
    return h


def _hexlist(s, what="path"):
    return [_hex32(x, "%s node %d" % (what, i)) for i, x in enumerate(s.split(","))] if s and s.strip() else []


def _note_verifiers(a):
    out = []
    try:
        for k in getattr(a, "key", None) or []:
            out.append(note.parse_vkey(open(k).read() if os.path.isfile(k) else k))
        for c in getattr(a, "cosigner", None) or []:
            name, sep, spec = c.partition("=")
            if not sep:
                raise InputError("--cosigner expects NAME=KEY")
            out.append(note.from_key(name, *_key(spec)))
    except note.NoteError as e:
        raise InputError(str(e))
    return out


def _note(a):
    rep = note.verify(open(a.file, "rb").read(), _note_verifiers(a), getattr(a, "threshold", 1))
    if rep["valid"] and getattr(a, "leaf", None) is not None:
        path = _hexlist(getattr(a, "inclusion_path", "") or "", "inclusion path")
        lh = merkle.leaf_hash(open(a.leaf, "rb").read())
        ok = merkle.verify_inclusion(a.index, rep["tree_size"], lh, path, bytes.fromhex(rep["root"]))
        rep["inclusion"] = {"leaf_hash": lh.hex(), "index": a.index, "valid": ok}
        if not ok:
            rep["valid"], rep["reason"] = False, "inclusion proof does not verify against the checkpoint root"
    if rep["valid"] and getattr(a, "old_size", None) is not None:
        old_root = _hex32(a.old_root or "", "old root")
        path = _hexlist(getattr(a, "consistency_path", "") or "", "consistency path")
        ok = merkle.verify_consistency(a.old_size, rep["tree_size"], path, old_root, bytes.fromhex(rep["root"]))
        rep["consistency"] = {"old_size": a.old_size, "valid": ok}
        if not ok:
            rep["valid"], rep["reason"] = False, "consistency proof does not verify against the checkpoint root"
    return rep


def _run(cmd, a):
    if cmd == "merkle-root":
        leaves = [open(f, "rb").read() for f in a.files]
        return {"valid": True, "tree_size": len(leaves), "root": merkle.root(leaves).hex()}
    if cmd == "merkle-inclusion":
        lh = merkle.leaf_hash(open(a.leaf, "rb").read())
        ok = merkle.verify_inclusion(a.index, a.size, lh, _hexlist(a.path), _hex32(a.root, "root"))
        return {"valid": ok, "leaf_hash": lh.hex(), "reason": None if ok else "inclusion proof does not verify"}
    if cmd == "merkle-consistency":
        ok = merkle.verify_consistency(a.first, a.second, _hexlist(a.path), _hex32(a.first_root, "first root"),
                                       _hex32(a.second_root, "second root"))
        return {"valid": ok, "reason": None if ok else "consistency proof does not verify"}
    if cmd == "jcs":
        try:
            out = jcs.canonicalize(open(a.file, "rb").read().decode("utf-8"))
            return {"valid": True, "canonical": out.decode("utf-8")}
        except (jcs.JCSError, UnicodeDecodeError) as e:
            return {"valid": False, "reason": str(e)}
    if cmd == "cose-verify":
        payload = open(a.payload, "rb").read() if getattr(a, "payload", None) else None
        try:
            aad = bytes.fromhex(getattr(a, "aad", None) or "")
        except ValueError:
            raise InputError("--aad is not valid hex")
        return cose.verify(open(a.file, "rb").read(), _key(a.key), aad, payload)
    if cmd == "dsse-verify":
        rep = dsse.verify(open(a.file, "rb").read(), [_key(k) for k in a.key], getattr(a, "threshold", 1))
        if rep["valid"] and rep["payload_type"] == dsse.INTOTO_TYPE:
            st = dsse.check_statement(rep["payload"], getattr(a, "artifacts", None), getattr(a, "require_subject_names", False))
            rep["statement"] = st
            if not st["valid"]:
                rep["valid"], rep["reason"] = False, "statement: " + st["reason"]
        rep.pop("payload", None)
        return rep
    if cmd == "note-verify":
        return _note(a)
    raise SystemExit("unknown command")


def run(cmd, a):
    """Run one command; malformed input (bad hex, wrong hash length, unreadable key) becomes valid = False."""
    try:
        return _run(cmd, a)
    except (InputError, ValueError) as e:
        return {"valid": False, "reason": "invalid input: %s" % e}


def selftest(a):
    root = a.fixtures
    if not root:
        here = os.path.dirname(os.path.abspath(__file__))
        root = os.path.normpath(os.path.join(here, "..", "..", "fixtures"))
    man = json.load(open(os.path.join(root, "manifest.json")))
    t0 = time.perf_counter()
    res = []

    def one(x):
        return os.path.join(root, x) if os.path.isfile(os.path.join(root, x)) else x

    def fix(k, v):
        if v is None:
            return None
        if k in ("file", "leaf", "payload", "artifacts"):
            return os.path.join(root, v)
        if k == "files":
            return [os.path.join(root, x) for x in v]
        if k == "key":
            return [one(x) for x in v] if isinstance(v, list) else one(v)
        if k == "cosigner":
            return [c.partition("=")[0] + "=" + one(c.partition("=")[2]) for c in v]
        return v
    for c in man["cases"]:
        args = argparse.Namespace(**{k: fix(k, v) for k, v in c["args"].items()})
        out = run(c["command"], args)
        ok = out["valid"] == c["expect_valid"] and all(out.get(k) == v for k, v in c.get("expect", {}).items())
        res.append({"id": c["id"], "ok": ok, "valid": out["valid"]})
    passed = sum(r["ok"] for r in res)
    summary = {"tool": "supplychain-envelope-stdlib", "version": __version__, "python": sys.version.split()[0],
               "cases": len(res), "passed": passed, "seconds": round(time.perf_counter() - t0, 2)}
    if a.json:
        print(json.dumps({"summary": summary, "results": res}, indent=1))
    else:
        for r in res:
            print("%s  %s" % ("ok  " if r["ok"] else "FAIL", r["id"]))
        print("%d/%d fixture cases as expected (%.2f s, Python %s)" % (passed, len(res), summary["seconds"], summary["python"]))
    return 0 if passed == len(res) else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m supplychain_envelope", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=__version__)
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("merkle-root"); p.add_argument("files", nargs="*")
    p = sp.add_parser("merkle-inclusion")
    p.add_argument("--leaf", required=True); p.add_argument("--index", type=int, required=True)
    p.add_argument("--size", type=int, required=True); p.add_argument("--root", required=True); p.add_argument("--path", default="")
    p = sp.add_parser("merkle-consistency")
    for f in ("--first", "--second"):
        p.add_argument(f, type=int, required=True)
    p.add_argument("--first-root", required=True); p.add_argument("--second-root", required=True); p.add_argument("--path", default="")
    p = sp.add_parser("jcs"); p.add_argument("file")
    p = sp.add_parser("cose-verify"); p.add_argument("file"); p.add_argument("--key", required=True)
    p.add_argument("--payload"); p.add_argument("--aad")
    p = sp.add_parser("dsse-verify"); p.add_argument("file"); p.add_argument("--key", action="append", required=True)
    p.add_argument("--threshold", type=int, default=1); p.add_argument("--artifacts")
    p.add_argument("--require-subject-names", action="store_true", help="reject subjects without a name (in-toto makes name optional)")
    p = sp.add_parser("note-verify"); p.add_argument("file")
    p.add_argument("--key", action="append", help="vkey string or file (repeatable)")
    p.add_argument("--cosigner", action="append", help="NAME=KEY for an Ed25519 (0x04) or ML-DSA-44 (0x06) cosigner (repeatable)")
    p.add_argument("--threshold", type=int, default=1, help="distinct known keys that must verify (default 1)")
    p.add_argument("--leaf"); p.add_argument("--index", type=int); p.add_argument("--inclusion-path", default="")
    p.add_argument("--old-size", type=int); p.add_argument("--old-root"); p.add_argument("--consistency-path", default="")
    p = sp.add_parser("selftest"); p.add_argument("--fixtures")
    for name, sub in sp.choices.items():
        sub.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "selftest":
        return selftest(a)
    if a.cmd == "note-verify":
        if not (a.key or a.cosigner):
            ap.error("note-verify needs at least one --key or --cosigner")
        if (a.leaf is None) != (a.index is None) or (a.old_size is None) != (a.old_root is None):
            ap.error("--leaf needs --index, and --old-size needs --old-root")
    out = run(a.cmd, a)
    if a.json:
        print(json.dumps(out, indent=1, sort_keys=True))
    elif a.cmd == "jcs" and out["valid"]:
        sys.stdout.write(out["canonical"])
    else:
        print(("VALID" if out["valid"] else "INVALID") + ("" if out["valid"] else "  " + str(out.get("reason") or "")))
        for k, v in sorted(out.items()):
            if k not in ("valid", "reason", "canonical") and v is not None:
                print("  %s: %s" % (k, v))
    return 0 if out["valid"] else 1
