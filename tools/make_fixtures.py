# SPDX-License-Identifier: Apache-2.0
"""Generate the public self-test fixtures (maintainer tool). Needs pyca/cryptography >= 46 with OpenSSL >= 3.5
(Ed25519 / ECDSA / ML-DSA-44 signing) and Node.js (independent JSON reference for RFC 8785 number and string
serialisation). The verifier itself needs only
the standard library.

Everything is created fresh: random keys, random artifacts, random leaves. Cross-checks during generation:
  * Merkle roots are recomputed with an independent iterative implementation; proofs are re-verified by an
    independent recursive recomputation of the root.
  * JCS expectations come from Node.js JSON.parse / JSON.stringify with keys sorted by UTF-16 code units.
  * Signatures are produced by pyca/cryptography (OpenSSL) and verified by pyca before they are written.
  * C2SP checkpoints and cosignatures follow c2sp.org/signed-note, tlog-checkpoint and tlog-cosignature; the signed
    messages are built here and signed by pyca (Ed25519, ML-DSA-44 with empty context).
Usage: python tools/make_fixtures.py fixtures/
"""
import base64
import datetime
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
from cryptography.hazmat.primitives import hashes, serialization                          # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa                  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature          # noqa: E402
from supplychain_envelope import cbor, merkle                                              # noqa: E402
from supplychain_envelope.cli import selftest                                              # noqa: E402

OUT = sys.argv[1]
CASES = []
for d in ("merkle", "jcs", "cose", "dsse/artifacts", "dsse/artifacts_tampered", "keys"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)


def w(rel, data):
    open(os.path.join(OUT, rel), "wb").write(data if isinstance(data, bytes) else data.encode())
    return rel


def case(cid, command, args, valid, expect=None, note=""):
    CASES.append({"id": cid, "command": command, "args": args, "expect_valid": valid, "expect": expect or {}, "note": note})


# ------------------------------------------------------------------ Merkle (RFC 9162)
def mth_iterative(leaves):                       # independent: bottom-up stack algorithm
    if not leaves:
        return hashlib.new("sha256").digest()
    stack = []
    for i, d in enumerate(leaves):
        stack.append((1, hashlib.sha256(b"\x00" + d).digest()))
        while len(stack) >= 2 and stack[-1][0] == stack[-2][0]:
            (s2, h2), (s1, h1) = stack.pop(), stack.pop()
            stack.append((s1 + s2, hashlib.sha256(b"\x01" + h1 + h2).digest()))
    h = stack.pop()[1]
    while stack:
        h = hashlib.sha256(b"\x01" + stack.pop()[1] + h).digest()
    return h


def recompute(index, size, lh, path):            # independent: recursive walk of the PATH definition
    if size == 1:
        return lh if not path else None
    k = 1
    while k << 1 < size:
        k <<= 1
    if not path:
        return None
    if index < k:
        sub = recompute(index, k, lh, path[:-1])
        return None if sub is None else hashlib.sha256(b"\x01" + sub + path[-1]).digest()
    sub = recompute(index - k, size - k, lh, path[:-1])
    return None if sub is None else hashlib.sha256(b"\x01" + path[-1] + sub).digest()


leaves = [os.urandom(n) for n in (0, 1, 31, 32, 33, 64, 100, 7, 255, 256, 1000, 13, 4096)]
names = [w("merkle/leaf_%02d.bin" % i, d) for i, d in enumerate(leaves)]
for n in (1, 7, 13):
    r = merkle.root(leaves[:n])
    assert r == mth_iterative(leaves[:n])
    case("merkle-root-%d" % n, "merkle-root", {"files": names[:n]}, True, {"root": r.hex()}, "independent iterative MTH agrees")
case("merkle-root-empty", "merkle-root", {"files": []}, True, {"root": hashlib.sha256(b"").hexdigest()}, "empty tree = SHA-256('')")
root13 = merkle.root(leaves)
for i in (0, 5, 12):
    p = merkle.inclusion_proof(i, leaves)
    assert recompute(i, 13, merkle.leaf_hash(leaves[i]), p) == root13
    case("merkle-inclusion-13-%d" % i, "merkle-inclusion", {"leaf": names[i], "index": i, "size": 13, "root": root13.hex(),
                                                            "path": ",".join(x.hex() for x in p)}, True)
p5 = merkle.inclusion_proof(5, leaves)
case("merkle-inclusion-wrong-index", "merkle-inclusion", {"leaf": names[5], "index": 6, "size": 13, "root": root13.hex(),
                                                          "path": ",".join(x.hex() for x in p5)}, False, note="proof of leaf 5 claimed for index 6")
bad = list(p5); bad[1] = bytes([bad[1][0] ^ 1]) + bad[1][1:]
case("merkle-inclusion-tampered-path", "merkle-inclusion", {"leaf": names[5], "index": 5, "size": 13, "root": root13.hex(),
                                                            "path": ",".join(x.hex() for x in bad)}, False)
case("merkle-inclusion-extra-node", "merkle-inclusion", {"leaf": names[5], "index": 5, "size": 13, "root": root13.hex(),
                                                         "path": ",".join(x.hex() for x in p5 + [root13])}, False)
case("merkle-inclusion-index-ge-size", "merkle-inclusion", {"leaf": names[12], "index": 13, "size": 13, "root": root13.hex(),
                                                            "path": ""}, False)
for m in (1, 4, 7, 12):
    cp = merkle.consistency_proof(m, leaves)
    case("merkle-consistency-%d-13" % m, "merkle-consistency", {"first": m, "second": 13, "first_root": merkle.root(leaves[:m]).hex(),
                                                               "second_root": root13.hex(), "path": ",".join(x.hex() for x in cp)}, True)
cp = merkle.consistency_proof(7, leaves)
bad = list(cp); bad[0] = bytes(32)
case("merkle-consistency-tampered", "merkle-consistency", {"first": 7, "second": 13, "first_root": merkle.root(leaves[:7]).hex(),
                                                           "second_root": root13.hex(), "path": ",".join(x.hex() for x in bad)}, False)
case("merkle-consistency-empty-path", "merkle-consistency", {"first": 4, "second": 13, "first_root": merkle.root(leaves[:4]).hex(),
                                                             "second_root": root13.hex(), "path": ""}, False, note="RFC 9162 2.1.4.2 step 1")
case("merkle-consistency-first-zero", "merkle-consistency", {"first": 0, "second": 13, "first_root": hashlib.sha256(b"").hexdigest(),
                                                             "second_root": root13.hex(), "path": ""}, False, note="defined for 0 < m")
case("merkle-consistency-equal-sizes", "merkle-consistency", {"first": 13, "second": 13, "first_root": root13.hex(),
                                                              "second_root": root13.hex(), "path": ""}, True)

# ------------------------------------------------------------------ JCS (RFC 8785), Node.js as independent reference
JS = r"""
const fs=require('fs');
function canon(v){ if(v===null||typeof v!=='object') return JSON.stringify(v);
 if(Array.isArray(v)) return '['+v.map(canon).join(',')+']';
 return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canon(v[k])).join(',')+'}'; }
process.stdout.write(canon(JSON.parse(fs.readFileSync(process.argv[2],'utf8'))));
"""
js = os.path.join(OUT, "..", ".jcs_ref.js")
open(js, "w").write(JS)
inputs = {
    "numbers": '{"a":1e21,"b":1e20,"c":1e-7,"d":0.000001,"e":-0,"f":0.30000000000000004,"g":123456789012345,"h":5e-324,'
               '"i":1.7976931348623157e308,"j":-12.5,"k":100.0,"l":9007199254740991}',
    "strings": '{"tab":"a\\tb","nl":"x\\ny","ctl":"\\u0001\\u001f","quote":"say \\"hi\\"","bs":"\\\\","ls":"\\u2028\\u2029",'
               '"emoji":"\\ud83d\\ude00","euro":"\\u20ac","solidus":"a/b"}',
    "key_order": '{"\\ufb33":1,"\\ud83d\\ude00":2,"\\u00e9":3,"z":4,"A":5,"aa":6,"a":7,"\\u0080":8}',
    "nested": '{"z":[3,{"b":true,"a":null}],"a":{"y":[],"x":{}},"m":"text"}',
}
for name, text in inputs.items():
    rel = w("jcs/%s.json" % name, text)
    ref = subprocess.run(["node", js, os.path.join(OUT, rel)], capture_output=True, text=True, check=True).stdout
    case("jcs-" + name, "jcs", {"file": rel}, True, {"canonical": ref}, "expected output from Node.js " +
         subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip())
case("jcs-duplicate-key", "jcs", {"file": w("jcs/duplicate_key.json", '{"a":1,"a":2}')}, False, note="I-JSON: unique member names")
case("jcs-big-integer", "jcs", {"file": w("jcs/big_integer.json", '{"n":9007199254740993}')}, False, note="outside +-(2**53-1)")
case("jcs-lone-surrogate", "jcs", {"file": w("jcs/lone_surrogate.json", '{"s":"\\ud800"}')}, False, note="I-JSON: no lone surrogates")
case("jcs-nan", "jcs", {"file": w("jcs/nan.json", '{"n":NaN}')}, False)
os.remove(js)

# ------------------------------------------------------------------ keys
edk = ed25519.Ed25519PrivateKey.generate()
ed_pub = edk.public_key().public_bytes_raw()
eck = ec.generate_private_key(ec.SECP256R1())
ec_pub = eck.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
other = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
w("keys/ed25519.pub.pem", edk.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
w("keys/p256.pub.pem", eck.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
w("keys/ed25519.pub.hex", ed_pub.hex())
w("keys/other_ed25519.pub.hex", other.hex())


# ------------------------------------------------------------------ COSE_Sign1 (RFC 9052)
def sign1(alg, payload, key, detached=False, aad=b"", tagged=True, extra_prot=None, unprot=None, prot_override=None):
    prot = prot_override or {1: alg}
    prot.update(extra_prot or {})
    prot_raw = cbor.dumps(prot)
    tbs = cbor.dumps(["Signature1", prot_raw, aad, payload])
    if alg in (-8, -19):
        sig = key.sign(tbs)
        key.public_key().verify(sig, tbs)
    else:
        der = key.sign(tbs, ec.ECDSA(hashes.SHA256()))
        key.public_key().verify(der, tbs, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    msg = [prot_raw, {4: b"fixture-kid"} if unprot is None else unprot, None if detached else payload, sig]
    return cbor.dumps(cbor.Tag(18, msg) if tagged else msg)


payload = json.dumps({"artifact": "example-1.0.tar.gz", "sha256": hashlib.sha256(os.urandom(64)).hexdigest()}).encode()
w("cose/payload.json", payload)
case("cose-ed25519-tagged", "cose-verify", {"file": w("cose/ed25519_tagged.cbor", sign1(-8, payload, edk)), "key": "keys/ed25519.pub.pem"}, True,
     {"alg": -8})
case("cose-ed25519-untagged-alg-19", "cose-verify", {"file": w("cose/ed25519_untagged_alg19.cbor", sign1(-19, payload, edk, tagged=False)),
                                                    "key": "keys/ed25519.pub.hex"}, True, {"alg": -19})
case("cose-es256", "cose-verify", {"file": w("cose/es256.cbor", sign1(-7, payload, eck)), "key": "keys/p256.pub.pem"}, True, {"alg": -7})
case("cose-ed25519-detached", "cose-verify", {"file": w("cose/ed25519_detached.cbor", sign1(-8, payload, edk, detached=True)),
                                             "key": "keys/ed25519.pub.pem", "payload": "cose/payload.json"}, True)
case("cose-ed25519-external-aad", "cose-verify", {"file": w("cose/ed25519_aad.cbor", sign1(-8, payload, edk, aad=b"\x01\x02")),
                                                 "key": "keys/ed25519.pub.pem", "aad": "0102"}, True)
case("cose-ed25519-missing-aad", "cose-verify", {"file": "cose/ed25519_aad.cbor", "key": "keys/ed25519.pub.pem"}, False,
     note="signed with external_aad 0102, verified without")
good = bytearray(open(os.path.join(OUT, "cose/ed25519_tagged.cbor"), "rb").read())
pos = good.find(b"example-1.0")
good[pos] ^= 1
case("cose-tampered-payload", "cose-verify", {"file": w("cose/ed25519_tampered.cbor", bytes(good)), "key": "keys/ed25519.pub.pem"}, False)
case("cose-wrong-key", "cose-verify", {"file": "cose/ed25519_tagged.cbor", "key": "keys/other_ed25519.pub.hex"}, False)
case("cose-alg-key-mismatch", "cose-verify", {"file": "cose/es256.cbor", "key": "keys/ed25519.pub.pem"}, False)
case("cose-crit-unknown", "cose-verify", {"file": w("cose/ed25519_crit.cbor", sign1(-8, payload, edk, extra_prot={2: [99], 99: 1})),
                                         "key": "keys/ed25519.pub.pem"}, False, note="crit names a label the verifier does not understand")
case("cose-kid-int", "cose-verify", {"file": w("cose/ed25519_kid_int.cbor", sign1(-8, payload, edk, unprot={4: 7})),
                                     "key": "keys/ed25519.pub.pem"}, False, note="kid (label 4) is an int, not a bstr: a report, not an AttributeError")
case("cose-label-true", "cose-verify", {"file": w("cose/ed25519_label_true.cbor", sign1(-8, payload, edk, prot_override={True: -8})),
                                       "key": "keys/ed25519.pub.pem"}, False,
     note="validly signed, but the protected alg sits under label true instead of 1; a Python dict lookup would confuse them")
case("cose-trailing-byte", "cose-verify", {"file": w("cose/ed25519_trailing.cbor", sign1(-8, payload, edk) + b"\x00"),
                                          "key": "keys/ed25519.pub.pem"}, False)

# ------------------------------------------------------------------ DSSE + in-toto Statement v1
arts = {"example-1.0.tar.gz": os.urandom(2048), "example-1.0.sbom.json": json.dumps({"bomFormat": "example", "n": 1}).encode()}
for n, d in arts.items():
    w("dsse/artifacts/" + n, d)
    w("dsse/artifacts_tampered/" + n, d if n.endswith(".json") else d[:-1] + bytes([d[-1] ^ 1]))
statement = {"_type": "https://in-toto.io/Statement/v1",
             "subject": [{"name": n, "digest": {"sha256": hashlib.sha256(d).hexdigest()}} for n, d in sorted(arts.items())],
             "predicateType": "https://example.org/build-provenance/v0", "predicate": {"builder": "fixture"}}
body = json.dumps(statement, sort_keys=True).encode()


def envelope(ptype, body, signers):
    msg = b"DSSEv1 %d %s %d %s" % (len(ptype), ptype.encode(), len(body), body)
    sigs = []
    for kind, k in signers:
        if kind == "ed":
            s = k.sign(msg)
            k.public_key().verify(s, msg)
        else:
            s = k.sign(msg, ec.ECDSA(hashes.SHA256()))
            k.public_key().verify(s, msg, ec.ECDSA(hashes.SHA256()))
        sigs.append({"keyid": "", "sig": base64.b64encode(s).decode()})
    return json.dumps({"payloadType": ptype, "payload": base64.b64encode(body).decode(), "signatures": sigs}, indent=1)


IT = "application/vnd.in-toto+json"
case("dsse-intoto-ed25519", "dsse-verify", {"file": w("dsse/intoto_ed25519.json", envelope(IT, body, [("ed", edk)])),
                                           "key": ["keys/ed25519.pub.pem"], "threshold": 1, "artifacts": "dsse/artifacts"}, True)
case("dsse-intoto-p256-der", "dsse-verify", {"file": w("dsse/intoto_p256.json", envelope(IT, body, [("ec", eck)])),
                                            "key": ["keys/p256.pub.pem"], "threshold": 1, "artifacts": "dsse/artifacts"}, True)
case("dsse-threshold-2-of-2", "dsse-verify", {"file": w("dsse/intoto_two_signers.json", envelope(IT, body, [("ed", edk), ("ec", eck)])),
                                             "key": ["keys/ed25519.pub.pem", "keys/p256.pub.pem"], "threshold": 2,
                                             "artifacts": "dsse/artifacts"}, True, {"valid_signatures": 2})
case("dsse-threshold-2-one-signer", "dsse-verify", {"file": "dsse/intoto_ed25519.json", "key": ["keys/ed25519.pub.pem", "keys/p256.pub.pem"],
                                                   "threshold": 2, "artifacts": None}, False)
case("dsse-artifact-modified", "dsse-verify", {"file": "dsse/intoto_ed25519.json", "key": ["keys/ed25519.pub.pem"], "threshold": 1,
                                              "artifacts": "dsse/artifacts_tampered"}, False, note="one artifact byte flipped")
env = json.loads(open(os.path.join(OUT, "dsse/intoto_ed25519.json")).read())
env["payloadType"] = "application/json"
case("dsse-payloadtype-changed", "dsse-verify", {"file": w("dsse/intoto_type_changed.json", json.dumps(env)), "key": ["keys/ed25519.pub.pem"],
                                                "threshold": 1, "artifacts": None}, False, note="PAE binds the payload type")
case("dsse-wrong-key", "dsse-verify", {"file": "dsse/intoto_ed25519.json", "key": ["keys/other_ed25519.pub.hex"], "threshold": 1,
                                      "artifacts": None}, False)
evil = dict(statement, subject=[{"name": "../../outside.txt", "digest": {"sha256": "00" * 32}}])
case("dsse-subject-path-escape", "dsse-verify", {"file": w("dsse/intoto_path_escape.json", envelope(IT, json.dumps(evil).encode(), [("ed", edk)])),
                                                "key": ["keys/ed25519.pub.pem"], "threshold": 1, "artifacts": "dsse/artifacts"}, False,
     note="signed statement whose subject name leaves the artifact directory")

case("dsse-threshold-0", "dsse-verify", {"file": "dsse/intoto_ed25519.json", "key": ["keys/other_ed25519.pub.hex"], "threshold": 0,
                                         "artifacts": None}, False, note="threshold 0 would accept an envelope without any valid signature")
env = json.loads(open(os.path.join(OUT, "dsse/intoto_ed25519.json")).read())
env["payload"] = env["payload"][:10] + "!" + env["payload"][10:]
case("dsse-base64-foreign-char", "dsse-verify", {"file": w("dsse/intoto_base64_junk.json", json.dumps(env)), "key": ["keys/ed25519.pub.pem"],
                                                "threshold": 1, "artifacts": None}, False, note="'!' inside the payload base64; a lenient decoder skips it")
env = json.loads(open(os.path.join(OUT, "dsse/intoto_ed25519.json")).read())
url = lambda b: base64.urlsafe_b64encode(base64.b64decode(b)).decode().rstrip("=")      # noqa: E731
env["payload"], env["signatures"][0]["sig"] = url(env["payload"]), url(env["signatures"][0]["sig"])
case("dsse-urlsafe-unpadded", "dsse-verify", {"file": w("dsse/intoto_urlsafe.json", json.dumps(env)), "key": ["keys/ed25519.pub.pem"],
                                             "threshold": 1, "artifacts": "dsse/artifacts"}, True, note="URL-safe base64 without padding (DSSE: MUST accept)")
anon = dict(statement, subject=[{"digest": {"sha256": hashlib.sha256(os.urandom(8)).hexdigest()}}], predicateType="https://example.org/vuln-scan/v0")
w("dsse/intoto_unnamed_subject.json", envelope(IT, json.dumps(anon).encode(), [("ed", edk)]))
case("dsse-subject-without-name", "dsse-verify", {"file": "dsse/intoto_unnamed_subject.json", "key": ["keys/ed25519.pub.pem"], "threshold": 1,
                                                 "artifacts": None}, True, note="in-toto Statement v1: subject name is optional")
case("dsse-subject-without-name-required", "dsse-verify", {"file": "dsse/intoto_unnamed_subject.json", "key": ["keys/ed25519.pub.pem"],
                                                          "threshold": 1, "artifacts": None, "require_subject_names": True}, False,
     note="--require-subject-names makes the name mandatory")
empty = dict(statement, subject=[{"name": "", "digest": {"sha256": hashlib.sha256(b"").hexdigest()}}])
case("dsse-subject-empty-name", "dsse-verify", {"file": w("dsse/intoto_empty_name.json", envelope(IT, json.dumps(empty).encode(), [("ed", edk)])),
                                               "key": ["keys/ed25519.pub.pem"], "threshold": 1, "artifacts": None}, False,
     note="a subject name, when present, must be a non-empty string")
case("jcs-lone-surrogate-key", "jcs", {"file": w("jcs/lone_surrogate_key.json", '{"\\ud800":1,"a":2}')}, False,
     note="lone surrogate in a member name: JCSError before the UTF-16 sort, not UnicodeEncodeError")
p5 = merkle.inclusion_proof(5, leaves)
case("merkle-inclusion-short-node", "merkle-inclusion", {"leaf": names[5], "index": 5, "size": 13, "root": root13.hex(),
                                                         "path": ",".join([p5[0].hex()[:-2]] + [x.hex() for x in p5[1:]])}, False,
     note="first path node 31 bytes")
case("merkle-inclusion-bad-hex-root", "merkle-inclusion", {"leaf": names[5], "index": 5, "size": 13, "root": "zz" + root13.hex()[2:],
                                                           "path": ",".join(x.hex() for x in p5)}, False, note="root is not hex")
p3 = merkle.inclusion_proof(3, leaves[:4])
assert merkle.verify_inclusion(3, 4, merkle.leaf_hash(leaves[3]), p3, merkle.root(leaves[:4]))
case("merkle-inclusion-negative-index", "merkle-inclusion", {"leaf": names[3], "index": -1, "size": 4, "root": merkle.root(leaves[:4]).hex(),
                                                             "path": ",".join(x.hex() for x in p3)}, False,
     note="index -1 with the proof of the last leaf of a 4-leaf tree: the unguarded loop treats -1 like 3")

# ------------------------------------------------------------------ C2SP signed-note / tlog-checkpoint / tlog-cosignature
os.makedirs(os.path.join(OUT, "note"), exist_ok=True)


def keyid(name, t, key):
    return hashlib.sha256(name.encode() + b"\n" + bytes([t]) + key).digest()[:4]


def vkey(name, t, key):
    return "%s+%s+%s" % (name, keyid(name, t, key).hex(), base64.b64encode(bytes([t]) + key).decode())


def line(name, t, key, sig):
    return "\u2014 %s %s\n" % (name, base64.b64encode(keyid(name, t, key) + sig).decode())


def subtree_msg(name, ts, origin, size, root):
    return (b"subtree/v1\n\x00" + bytes([len(name)]) + name.encode() + ts.to_bytes(8, "big") + bytes([len(origin)]) + origin.encode() +
            bytes(8) + size.to_bytes(8, "big") + root)


LOG, WED, WPQ = "example.org/log", "witness.example/ed25519", "witness.example/ml-dsa-44"
logk, wedk, wpqk = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA44PrivateKey.generate()
logpk, wedpk, wpqpk = (x.public_key().public_bytes_raw() for x in (logk, wedk, wpqk))
w("keys/witness_mldsa44.pub.pem", wpqk.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
w("keys/witness_ed25519.pub.hex", wedpk.hex())
V_LOG, V_WED, V_WPQ = vkey(LOG, 1, logpk), vkey(WED, 4, wedpk), vkey(WPQ, 6, wpqpk)
TS = 1796860800


def cosign_ed(text, ts=TS):
    m = b"cosignature/v1\ntime %d\n" % ts + text.encode()
    s = wedk.sign(m); wedk.public_key().verify(s, m)
    return ts.to_bytes(8, "big") + s


def cosign_pq(size, root, ts=TS, want=None):
    m = subtree_msg(WPQ, ts, LOG, size, root)
    while True:
        s = wpqk.sign(m); wpqk.public_key().verify(s, m)
        y = s[-84:]
        if want is None or (0 < y[83] < 80 and y[80]):
            return ts.to_bytes(8, "big") + s


def signed(text, *lines):
    return (text + "\n" + "".join(lines)).encode()


text = "%s\n13\n%s\n" % (LOG, base64.b64encode(root13).decode())
log_line = line(LOG, 1, logpk, logk.sign(text.encode()))
ed_line, pq_sig = line(WED, 4, wedpk, cosign_ed(text)), cosign_pq(13, root13, want="room")
pq_line = line(WPQ, 6, wpqpk, pq_sig)
w("note/checkpoint_log.txt", signed(text, log_line))
w("note/checkpoint_witnessed.txt", signed(text, log_line, ed_line, pq_line))
case("note-log-ed25519", "note-verify", {"file": "note/checkpoint_log.txt", "key": [V_LOG]}, True, {"tree_size": 13},
     note="Ed25519 log signature (type 0x01), the sum.golang.org format")
case("note-witnessed-3-of-3", "note-verify", {"file": "note/checkpoint_witnessed.txt", "key": [V_LOG, V_WED, V_WPQ], "threshold": 3}, True,
     {"verified": 3}, note="log signature + Ed25519 cosignature (0x04) + ML-DSA-44 cosignature (0x06)")
case("note-cosigners-from-spki", "note-verify", {"file": "note/checkpoint_witnessed.txt", "key": [V_LOG],
                                                "cosigner": [WED + "=keys/witness_ed25519.pub.hex", WPQ + "=keys/witness_mldsa44.pub.pem"],
                                                "threshold": 3}, True, {"verified": 3}, note="cosigner keys given as hex / ML-DSA-44 SPKI PEM")
case("note-only-pq-cosigner", "note-verify", {"file": "note/checkpoint_witnessed.txt", "key": [V_WPQ]}, True, {"unknown_signatures": 2},
     note="signatures from keys the verifier does not know are ignored")
case("note-inclusion-bound", "note-verify", {"file": "note/checkpoint_witnessed.txt", "key": [V_LOG, V_WPQ], "threshold": 2, "leaf": names[5],
                                            "index": 5, "inclusion_path": ",".join(x.hex() for x in p5)}, True,
     note="RFC 9162 inclusion proof of leaf 5 against the cosigned root")
cp7 = merkle.consistency_proof(7, leaves)
case("note-consistency-bound", "note-verify", {"file": "note/checkpoint_witnessed.txt", "key": [V_LOG], "old_size": 7,
                                              "old_root": merkle.root(leaves[:7]).hex(), "consistency_path": ",".join(x.hex() for x in cp7)}, True,
     note="RFC 9162 consistency proof 7 -> 13 against the cosigned root")
case("note-inclusion-wrong-leaf", "note-verify", {"file": "note/checkpoint_witnessed.txt", "key": [V_LOG], "leaf": names[6], "index": 5,
                                                 "inclusion_path": ",".join(x.hex() for x in p5)}, False, note="leaf 6 with the proof of leaf 5")
case("note-threshold-not-met", "note-verify", {"file": "note/checkpoint_witnessed.txt", "key": [V_LOG, V_WED, V_WPQ], "threshold": 4}, False)
other = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
case("note-no-known-key", "note-verify", {"file": "note/checkpoint_witnessed.txt", "key": [vkey(LOG, 1, other)]}, False,
     note="same name, different key: the signature is unknown, so nothing verifies")
fake = "%s\n13\n%s\n" % (LOG, base64.b64encode(merkle.root(leaves[:12] + [b"x"])).decode())
w("note/checkpoint_root_swapped.txt", signed(fake, log_line, ed_line, pq_line))
case("note-root-swapped", "note-verify", {"file": "note/checkpoint_root_swapped.txt", "key": [V_WPQ]}, False,
     note="a different root under the original ML-DSA-44 cosignature")
y = bytearray(pq_sig[-84:])
dup = bytes(y[:1]) + bytes(y[:y[83]]) + bytes(80 - y[83] - 1) + bytes(c + 1 for c in y[80:84])
w("note/checkpoint_pq_repeated_hint.txt", signed(text, log_line, line(WPQ, 6, wpqpk, pq_sig[:-84] + dup)))
case("note-pq-repeated-hint", "note-verify", {"file": "note/checkpoint_pq_repeated_hint.txt", "key": [V_LOG, V_WPQ]}, False,
     note="ML-DSA-44 cosignature with a repeated hint index (CVE-2026-24850); a known key that fails rejects the note")
bad_ts = bytearray(cosign_ed(text)); bad_ts[7] ^= 1
w("note/checkpoint_cosig_time_changed.txt", signed(text, log_line, line(WED, 4, wedpk, bytes(bad_ts))))
case("note-cosignature-time-changed", "note-verify", {"file": "note/checkpoint_cosig_time_changed.txt", "key": [V_LOG, V_WED]}, False,
     note="timestamp of the Ed25519 cosignature changed after signing")
ext_text = text + "extension line\n"
w("note/checkpoint_extension_pq.txt", signed(ext_text, line(LOG, 1, logpk, logk.sign(ext_text.encode())), pq_line))
case("note-pq-cosignature-with-extension", "note-verify", {"file": "note/checkpoint_extension_pq.txt", "key": [V_LOG, V_WPQ]}, False,
     note="ML-DSA-44 cosignatures do not cover extension lines, so such a checkpoint is rejected for type 0x06")
enc = log_line.rstrip("\n").split(" ")[2]
nc = enc[:-2] + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[
    ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".index(enc[-2]) ^ 1)] + enc[-1]
assert base64.b64decode(nc) == base64.b64decode(enc) and nc != enc
w("note/checkpoint_noncanonical_b64.txt", signed(text, "\u2014 %s %s\n" % (LOG, nc)))
case("note-noncanonical-base64", "note-verify", {"file": "note/checkpoint_noncanonical_b64.txt", "key": [V_LOG]}, False,
     note="signature base64 with a non-zero padding bit (signed-note: decoders MUST reject)")
w("note/checkpoint_duplicate_line.txt", signed(text, log_line, log_line))
case("note-duplicate-signature-line", "note-verify", {"file": "note/checkpoint_duplicate_line.txt", "key": [V_LOG]}, False,
     note="tlog-checkpoint: no two signature lines with the same key name and key ID")
case("note-vkey-wrong-key-id", "note-verify", {"file": "note/checkpoint_log.txt", "key": [V_LOG.replace(V_LOG.split("+")[1], "00000000")]}, False,
     note="vkey whose key ID does not match its key")

manifest = {"schema": "supplychain-envelope-stdlib/fixtures/2", "generated": datetime.date.today().isoformat(),
            "generator": "tools/make_fixtures.py with pyca/cryptography %s and Node.js %s" % (
                __import__("cryptography").__version__, subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip()),
            "provenance": "all keys, artifacts, leaves and messages created fresh from os.urandom; no third-party test vectors",
            "cases": CASES}
json.dump(manifest, open(os.path.join(OUT, "manifest.json"), "w"), indent=1, sort_keys=True)
import argparse                                                                  # noqa: E402
rc = selftest(argparse.Namespace(fixtures=OUT, json=False))
print(len(CASES), "cases")
sys.exit(rc)
