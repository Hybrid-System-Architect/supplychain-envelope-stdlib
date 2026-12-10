# SPDX-License-Identifier: Apache-2.0
"""RFC 9162 Merkle tree hash, inclusion proofs and consistency proofs (Certificate Transparency v2 / transparency
logs). Generation follows Section 2.1.1 - 2.1.4; verification follows the algorithms of Sections 2.1.3.2 and 2.1.4.2.

Verification inputs are strict: every hash (leaf hash, path node, root) must be exactly 32 bytes, otherwise ValueError
names the offending value; indices and sizes are non-negative integers (a negative leaf index would otherwise walk the
proof as if every sibling were a left sibling and accept the proof of another leaf)."""
import hashlib


LEAF_PREFIX, NODE_PREFIX = bytes([0]), bytes([1])
EMPTY_ROOT = hashlib.sha256(b"").digest()


def leaf_hash(entry):
    return hashlib.sha256(LEAF_PREFIX + entry).digest()


def node_hash(left_hash, right_hash):
    return hashlib.sha256(NODE_PREFIX + left_hash + right_hash).digest()


def _split(n):
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def root(entries):
    """MTH(D[n]) of Section 2.1.1; the empty tree hashes to SHA-256 of the empty string."""
    size = len(entries)
    if size == 0:
        return EMPTY_ROOT
    if size == 1:
        return leaf_hash(entries[0])
    k = _split(size)
    return node_hash(root(entries[:k]), root(entries[k:]))


def inclusion_proof(m, leaves):
    """PATH(m, D[n]) of Section 2.1.3.1."""
    n = len(leaves)
    if not 0 <= m < n:
        raise ValueError("leaf index out of range")
    if n == 1:
        return []
    k = _split(n)
    if m < k:
        return inclusion_proof(m, leaves[:k]) + [root(leaves[k:])]
    return inclusion_proof(m - k, leaves[k:]) + [root(leaves[:k])]


def consistency_proof(m, leaves):
    """PROOF(m, D[n]) of Section 2.1.4.1, for 0 < m < n."""
    n = len(leaves)
    if not 0 < m < n:
        raise ValueError("consistency proofs are defined for 0 < m < n")

    def sub(m, d, complete):
        n = len(d)
        if m == n:
            return [] if complete else [root(d)]
        k = _split(n)
        if m <= k:
            return sub(m, d[:k], complete) + [root(d[k:])]
        return sub(m - k, d[k:], False) + [root(d[:k])]
    return sub(m, leaves, True)


HASH_SIZE = 32


def check_hashes(**named):
    """Raise ValueError unless every named value (a hash or a list of hashes) is made of 32-byte strings."""
    for name, value in named.items():
        for i, h in enumerate(value if isinstance(value, list) else [value]):
            if not isinstance(h, (bytes, bytearray)) or len(h) != HASH_SIZE:
                what = "%s[%d]" % (name, i) if isinstance(value, list) else name
                raise ValueError("%s is %s, expected a %d-byte SHA-256 hash" % (
                    what, "%d bytes" % len(h) if isinstance(h, (bytes, bytearray)) else type(h).__name__, HASH_SIZE))


def verify_inclusion(leaf_index, tree_size, leaf_hash_value, path, root_hash):
    """Section 2.1.3.2 (node_idx / last_idx are the RFC's fn / sn)."""
    check_hashes(leaf_hash=leaf_hash_value, path=list(path), root=root_hash)
    if not 0 <= leaf_index < tree_size:
        return False
    node_idx, last_idx, r = leaf_index, tree_size - 1, leaf_hash_value
    for sibling in path:
        if last_idx == 0:
            return False
        if node_idx & 1 or node_idx == last_idx:
            r = node_hash(sibling, r)
            if not node_idx & 1:
                while node_idx and not node_idx & 1:
                    node_idx >>= 1
                    last_idx >>= 1
        else:
            r = node_hash(r, sibling)
        node_idx >>= 1
        last_idx >>= 1
    return last_idx == 0 and r == root_hash


def verify_consistency(first, second, path, first_hash, second_hash):
    """Section 2.1.4.2 (0 < first <= second; node_idx / last_idx / first_acc / second_acc are fn / sn / fr / sr)."""
    check_hashes(path=list(path), first_root=first_hash, second_root=second_hash)
    if not 0 < first <= second:
        return False
    if first == second:                                # equal sizes: the empty proof, the two roots must match
        return not path and first_hash == second_hash
    if not path:                                       # step 1: an empty consistency path fails
        return False
    if (first & (first - 1)) == 0:                     # step 2: first is an exact power of 2
        path = [first_hash] + list(path)
    node_idx, last_idx = first - 1, second - 1
    while node_idx & 1:
        node_idx >>= 1
        last_idx >>= 1
    first_acc = second_acc = path[0]
    for c in path[1:]:
        if last_idx == 0:
            return False
        if node_idx & 1 or node_idx == last_idx:
            first_acc, second_acc = node_hash(c, first_acc), node_hash(c, second_acc)
            if not node_idx & 1:
                while node_idx and not node_idx & 1:
                    node_idx >>= 1
                    last_idx >>= 1
        else:
            second_acc = node_hash(second_acc, c)
        node_idx >>= 1
        last_idx >>= 1
    return last_idx == 0 and first_acc == first_hash and second_acc == second_hash
