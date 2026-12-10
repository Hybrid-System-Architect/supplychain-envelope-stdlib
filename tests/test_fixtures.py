# SPDX-License-Identifier: Apache-2.0
"""python -m unittest discover -s tests   (from the repository root)."""
import argparse
import base64
import hashlib
import os
import random
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
from supplychain_envelope import cbor, cose, dsse, jcs, keys, merkle, mldsa, note  # noqa: E402
from supplychain_envelope.cli import run, selftest  # noqa: E402

FIX = os.path.join(ROOT, "fixtures")


class Fixtures(unittest.TestCase):
    def test_selftest(self):
        self.assertEqual(selftest(argparse.Namespace(fixtures=FIX, json=True)), 0)


class Units(unittest.TestCase):
    def test_merkle_proofs_all_sizes(self):
        leaves = [bytes([i]) * i for i in range(20)]
        for n in range(1, 20):
            r = merkle.root(leaves[:n])
            for m in range(n):
                self.assertTrue(merkle.verify_inclusion(m, n, merkle.leaf_hash(leaves[m]), merkle.inclusion_proof(m, leaves[:n]), r))
            for m in range(1, n):
                self.assertTrue(merkle.verify_consistency(m, n, merkle.consistency_proof(m, leaves[:n]), merkle.root(leaves[:m]), r))

    def test_merkle_negative_index_and_hash_sizes(self):
        leaves = [b"a", b"b", b"c", b"d"]
        r, p = merkle.root(leaves), merkle.inclusion_proof(3, leaves)
        self.assertFalse(merkle.verify_inclusion(-1, 4, merkle.leaf_hash(b"d"), p, r))
        self.assertFalse(merkle.verify_consistency(-1, 4, p, r, r))
        with self.assertRaises(ValueError):
            merkle.verify_inclusion(3, 4, merkle.leaf_hash(b"d"), [p[0][:31]] + p[1:], r)
        with self.assertRaises(ValueError):
            merkle.verify_consistency(1, 4, p, r + b"\x00", r)

    def test_empty_tree(self):
        self.assertEqual(merkle.root([]), hashlib.sha256(b"").digest())

    def test_cbor_rejects_non_shortest(self):
        with self.assertRaises(cbor.CBORError):
            cbor.loads(bytes([0x18, 0x05]))

    def test_cbor_roundtrip(self):
        obj = ["Signature1", b"\xa1\x01\x27", b"", b"payload", {1: -8, "k": [1, 2]}]
        self.assertEqual(cbor.loads(cbor.dumps(obj)), obj)

    def test_cose_header_types(self):
        key = ("ed25519", bytes(32))
        for prot, unprot in (({1: -8}, {4: 7}), ({1: [1]}, {}), ({1: -8, 2: [[1]]}, {}), ({True: -8}, {}), ({1: -8}, {4: "kid"})):
            msg = cbor.dumps(cbor.Tag(18, [cbor.dumps(prot), unprot, b"x", bytes(64)]))
            rep = cose.verify(msg, key)
            self.assertFalse(rep["valid"])
            self.assertTrue(rep["reason"])
        float_alg = cbor.dumps(cbor.Tag(18, [bytes.fromhex("a101f9c800"), {}, b"x", bytes(64)]))     # {1: -8.0}
        self.assertIn("unsupported", cose.verify(float_alg, key)["reason"])

    def test_jcs_numbers(self):
        self.assertEqual(jcs.canonicalize('[1e21, 1e-7, 0.000001, -0, 100.0]'), b'[1e+21,1e-7,0.000001,0,100]')

    def test_jcs_lone_surrogate_key_and_depth(self):
        for text in ('{"\\ud800":1,"a":2}', '{"a":{"\\udfff":1,"b":2}}', "[" * 50000 + "]" * 50000):
            with self.assertRaises(jcs.JCSError):
                jcs.canonicalize(text)
        self.assertEqual(jcs.canonicalize('{"\\ud83d\\ude00":1,"a":2}'), '{"a":2,"\U0001f600":1}'.encode())

    def test_pae(self):
        self.assertEqual(dsse.pae("t", b"ab"), b"DSSEv1 1 t 2 ab")

    def test_dsse_base64_strict(self):
        for good, want in (("YWJj", b"abc"), ("YWI=", b"ab"), ("YWI", b"ab"), ("-_8=", b"\xfb\xff"), ("-_8", b"\xfb\xff"), ("", b"")):
            self.assertEqual(dsse.b64decode_strict(good), want)
        for bad in ("YW*Jj!", "YW Jj", "YWJ=", "YQ=", "YR==", "-+8=", "YWJjZ", 5, None):
            with self.assertRaises(ValueError):
                dsse.b64decode_strict(bad)

    def test_dsse_threshold_below_one(self):
        rep = dsse.verify('{"payloadType":"t","payload":"","signatures":[]}', [], 0)
        self.assertFalse(rep["valid"])

    def test_keys_strict_der(self):
        for blob in (b"", b"\x30", b"\x30\x80", bytes.fromhex("3081050000"), bytes.fromhex("30820005" + "00" * 5), b"\x30\x05\x00"):
            with self.assertRaises(ValueError):
                keys.from_spki(blob)
        with self.assertRaises(ValueError):
            keys.load("abc")                                               # odd-length hex
        self.assertEqual(keys.load(open(os.path.join(FIX, "keys/witness_mldsa44.pub.pem"), "rb").read())[0], "mldsa44")

    def test_mldsa_use_hint_zero(self):
        self.assertEqual(mldsa.use_hint(1, 0, (mldsa.Q - 1) // 88), 43)
        self.assertEqual(mldsa.use_hint(1, 0, (mldsa.Q - 1) // 32), 15)
        self.assertIsNone(mldsa.hint_bit_unpack(bytes([3, 3] + [0] * 78 + [2, 2, 2, 2]), 4, 80))

    def test_note_vkey_with_plus_in_base64(self):
        v = note.parse_vkey("sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8")
        self.assertEqual((v.name, v.type, v.id), ("sum.golang.org", 1, 0x033de0ae))
        with self.assertRaises(note.NoteError):
            note.parse_vkey("sum.golang.org+033de0af+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8")

    def test_note_checkpoint_rules(self):
        empty = base64.b64encode(hashlib.sha256(b"").digest()).decode()
        self.assertEqual(note.parse_checkpoint("o\n0\n%s\n" % empty)[1], 0)
        for text in ("o\n0\n%s\n" % base64.b64encode(bytes(32)).decode(), "o\n01\n%s\n" % empty, "o\n1\n%s\n\n" % empty, "\n1\n%s\n" % empty):
            with self.assertRaises(note.NoteError):
                note.parse_checkpoint(text)
        self.assertFalse(note.valid_name("a b"))
        self.assertFalse(note.valid_name("a+b"))
        self.assertFalse(note.valid_name("a b"))


class Robustness(unittest.TestCase):
    def test_mutations_never_raise(self):
        """Byte flips and truncations of fixtures end in valid = False / True, never in a Python exception."""
        rnd = random.Random(2027)
        cases = [("cose-verify", "cose/ed25519_tagged.cbor", {"key": os.path.join(FIX, "keys/ed25519.pub.pem")}),
                 ("dsse-verify", "dsse/intoto_ed25519.json", {"key": [os.path.join(FIX, "keys/ed25519.pub.pem")], "threshold": 1,
                                                              "artifacts": os.path.join(FIX, "dsse/artifacts")}),
                 ("jcs", "jcs/strings.json", {}),
                 ("note-verify", "note/checkpoint_witnessed.txt", {"key": [], "cosigner": [
                     "witness.example/ml-dsa-44=" + os.path.join(FIX, "keys/witness_mldsa44.pub.pem")], "threshold": 1})]
        tmp = os.path.join(FIX, "..", ".mutation.tmp")
        try:
            for cmd, rel, extra in cases:
                blob = open(os.path.join(FIX, rel), "rb").read()
                for i in range(60):
                    b = bytearray(blob)
                    if i % 4 == 0:
                        b = b[:rnd.randrange(len(b))]
                    else:
                        for _ in range(1 + i % 5):
                            b[rnd.randrange(len(b))] = rnd.randrange(256)
                    open(tmp, "wb").write(bytes(b))
                    with self.subTest(cmd=cmd, mutation=i):
                        out = run(cmd, argparse.Namespace(file=tmp, **extra))
                        self.assertIn(out["valid"], (True, False))
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
