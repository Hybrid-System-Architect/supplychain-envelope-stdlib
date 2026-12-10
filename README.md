# supplychain-envelope-stdlib

Offline verification of the envelopes and proofs that software supply chains use: RFC 9162 Merkle inclusion and
consistency proofs, C2SP signed-note checkpoints with Ed25519 and ML-DSA-44 cosignatures, COSE_Sign1 (RFC 9052), DSSE
v1 envelopes with in-toto Statement v1 subject checks, and RFC 8785 JSON canonicalisation. It is pure CPython standard
library: no installation, no third-party packages, no network. That makes it usable on air-gapped release hosts and as
a second, independent verifier next to your main toolchain.

```
PYTHONPATH=src python3 -m supplychain_envelope dsse-verify attestation.json --key signer.pub.pem --artifacts dist/
PYTHONPATH=src python3 -m supplychain_envelope cose-verify statement.cbor --key signer.pub.pem
PYTHONPATH=src python3 -m supplychain_envelope note-verify checkpoint.txt --key "<vkey>" [--key ...] [--threshold N]
PYTHONPATH=src python3 -m supplychain_envelope note-verify checkpoint.txt --key "<log vkey>" \
    --cosigner witness.example/pq=witness.pub.pem --threshold 2 --leaf entry.bin --index 5 --inclusion-path <hex,...>
PYTHONPATH=src python3 -m supplychain_envelope merkle-inclusion --leaf entry.bin --index 5 --size 13 --root <hex> --path <hex,hex,...>
PYTHONPATH=src python3 -m supplychain_envelope merkle-consistency --first 7 --second 13 --first-root <hex> --second-root <hex> --path <hex,...>
PYTHONPATH=src python3 -m supplychain_envelope jcs document.json
PYTHONPATH=src python3 -m supplychain_envelope selftest           # 74 bundled public fixtures
```

Every command accepts `--json`. The exit code is 0 for valid and 1 for invalid. Malformed input (bad hex, a hash that is
not 32 bytes, an unreadable key, broken CBOR / JSON / base64) is reported as invalid with a reason, never as a Python
traceback.

For example, the Go checksum database, with the verifier key built into the Go toolchain:

```
curl -s https://sum.golang.org/latest > latest.txt
PYTHONPATH=src python3 -m supplychain_envelope note-verify latest.txt \
    --key sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8
```

## What is verified

| Command | Verification | Source |
|---|---|---|
| `merkle-root` | MTH over files as leaves, including the empty tree | RFC 9162 Section 2.1.1 |
| `merkle-inclusion` | inclusion proof verification algorithm; every hash exactly 32 bytes, leaf index in [0, size) | RFC 9162 Section 2.1.3.2 |
| `merkle-consistency` | consistency proof verification algorithm, including the power-of-two and empty-path rules; every hash exactly 32 bytes | RFC 9162 Section 2.1.4.2 |
| `note-verify` | signed note: UTF-8 without control characters, text / signature split at the last blank line, key names, canonical base64, key ID = SHA-256(name ‖ 0x0A ‖ type ‖ key)[:4], vkeys with matching key ID, no duplicate (name, key ID) lines, unknown keys ignored, a known key that fails rejects the note, distinct known keys ≥ threshold. Checkpoint: origin, canonical tree size, 32-byte root, non-empty extension lines, empty-tree root for size 0. Signature types 0x01 (Ed25519 log signature), 0x04 (timestamped Ed25519 cosignature, `cosignature/v1`) and 0x06 (timestamped ML-DSA-44 cosignature over `CosignedSubtree`, rejected when the checkpoint has extension lines it would not cover). Optionally binds the authenticated root to an RFC 9162 inclusion or consistency proof | c2sp.org/signed-note, tlog-checkpoint, tlog-cosignature; FIPS 204; RFC 8032; RFC 9162 |
| `cose-verify` | tagged or untagged COSE_Sign1, strict CBOR (shortest form, no indefinite lengths, no duplicate keys, no trailing bytes), header labels int or tstr only, alg an int, kid a bstr, header-bucket overlap, `crit` handling, detached payload, external AAD; EdDSA Ed25519 (alg -8, -19) and ECDSA P-256 / SHA-256 (alg -7, -9) | RFC 9052, RFC 9053, RFC 9864, RFC 8949 |
| `dsse-verify` | PAE, multiple signatures with a threshold ≥ 1, strict base64 (standard or URL-safe as DSSE requires, padded or not, never mixed, no foreign characters, canonical), Ed25519 or ECDSA P-256 (DER or raw); for in-toto payloads: Statement v1 structure, DigestSet values (lowercase hex of the right length for the standard algorithms), subject names non-empty when present (required with `--artifacts` or `--require-subject-names`), and with `--artifacts DIR` the SHA-256 of every subject file (names may not leave the directory) | DSSE v1, in-toto Statement v1 |
| `jcs` | canonical form; rejects duplicate names, lone surrogates in strings and member names, NaN / Infinity, integers outside the I-JSON range, and excessive nesting | RFC 8785, RFC 7493 |

ML-DSA-44 verification is FIPS 204 ML-DSA.Verify with a strictly canonical HintBitUnpack (indices strictly increasing,
unused slots zero), so a repeated-hint second encoding of a valid signature (CVE-2026-24850) is rejected. Ed25519
decoding rejects non-canonical point encodings and S ≥ L, and uses the cofactored group equation stated in RFC 8032
Section 5.1.7. ECDSA checks that the public point is on the curve and that 1 ≤ r, s < n. Keys are read by a strict,
bounds-checked DER parser; ML-DSA-44 keys are accepted as SubjectPublicKeyInfo (RFC 9881) or raw 1312-byte hex.

in-toto Statement v1 makes `subject[*].name` optional (a vulnerability scan, for example, may leave it unset), so a
missing name is accepted by default; an empty or non-string name is always rejected.

## What is not verified

- Key trust and identity: the tool verifies against the keys you pass. It does not fetch certificates, check
  Fulcio / X.509 chains or query transparency logs online.
- Signature algorithms other than Ed25519, ECDSA P-256 and ML-DSA-44 (note type 0x02 ECDSA witnesses and 0x05 RFC 6962
  tree head signatures are treated as unknown keys); cosignature timestamps are reported, not compared with a clock.
- Not constant time; verification only, never signing.

## Self-test fixtures and independent checks

`fixtures/` holds 74 cases: 32 valid and 42 invalid, each a single named fault, among them a COSE kid that is an int,
a COSE alg hidden under the label `true`, a DSSE threshold of 0, a `!` inside DSSE base64, a lone surrogate in a JCS
member name, a 31-byte Merkle path node, a Merkle leaf index of -1, and for checkpoints: a swapped root, a
repeated-hint ML-DSA-44 cosignature, a changed cosignature timestamp, non-canonical base64, a duplicate signature line
and an ML-DSA-44 cosignature on a checkpoint with extension lines. `fixtures/manifest.json` lists the expected result
of each. `tools/make_fixtures.py` created all keys, artifacts, leaves and messages fresh. There are no third-party test
vectors. Expectations come from independent sources:
- **Merkle:** roots are recomputed by a separate iterative implementation, and proofs are re-verified by a recursive
  recomputation. The checkpoint fixtures cosign the same 13-leaf tree, so inclusion and consistency proofs bind to it.
- **RFC 8785:** expected outputs are produced by Node.js `JSON.parse` / `JSON.stringify`.
- **Signatures:** produced and pre-verified by pyca/cryptography (OpenSSL), including ML-DSA-44.

`tools/differential_check.py` compares the pure-Python Ed25519, P-256 and ML-DSA-44 verifiers with pyca/OpenSSL on
random signatures, half of them with one flipped bit. The result at release was 350 of 350 in agreement. The ML-DSA
verifier also agrees with all 631 C2SP Wycheproof ML-DSA verification vectors.

```
PYTHONPATH=src python3 -m unittest discover -s tests
```

## Tested on

CPython 3.11, 3.12 and 3.13 on Linux: 74 of 74 fixtures as expected, about 0.4 s for the full self-test.

## Licence and maintainer

Apache License 2.0, see `LICENSE` and `NOTICE`.

Maintained by **HybridSystemArchitect (HYB Systems)**.

- Email (technical and commercial OEM / licensing inquiries): hybridarchitect@proton.me
- GitHub: https://github.com/Hybrid-System-Architect
- X: https://x.com/hybridboundary
