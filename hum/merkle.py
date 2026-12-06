"""The ledger's Merkle tree: the construction Certificate Transparency uses (RFC 9162 §2.1).

Every ledger event is a leaf. The Target signs *tree heads* (size, time, root hash) with its
identity key. With a signed head, anyone holding the Target's public key can check, using a
handful of hashes and no access to the ledger:

    inclusion     that a given event is in the log           (proof size: log2(n) hashes)
    consistency   that a later log extends an earlier one    (nothing was edited or removed)

So an auditor who keeps the heads it has seen can later prove whether the log was only ever
appended to, even against the Target's own operator.

    leaf hash   SHA-256(0x00 || leaf)
    node hash   SHA-256(0x01 || left || right)
    MTH(D[n])   split at k, the largest power of two smaller than n

The tree code takes `get(level, index)`, which returns the hash of the complete subtree of
2**level leaves starting at leaf index * 2**level. The ledger stores those subtrees, so roots
and proofs cost O(log n) lookups.
"""
from __future__ import annotations

import hashlib
import struct
from typing import Callable, List

from .crypto import sig_input, verify

EMPTY_ROOT = hashlib.sha256(b"").digest()
Getter = Callable[[int, int], bytes]


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    """The largest power of two smaller than n (n >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)


def _mth(get: Getter, start: int, end: int) -> bytes:
    n = end - start
    if n == 0:
        return EMPTY_ROOT
    if n & (n - 1) == 0:                         # a complete subtree; always aligned in this recursion
        level = n.bit_length() - 1
        return get(level, start >> level)
    k = _split(n)
    return node_hash(_mth(get, start, start + k), _mth(get, start + k, end))


def root(get: Getter, size: int) -> bytes:
    return _mth(get, 0, size)


def inclusion_proof(get: Getter, index: int, size: int) -> List[bytes]:
    """PATH(index, D[size]) from RFC 9162 §2.1.3.1."""
    if not 0 <= index < size:
        raise ValueError("leaf index outside the tree")

    def path(m, start, end):
        n = end - start
        if n == 1:
            return []
        k = _split(n)
        if m < k:
            return path(m, start, start + k) + [_mth(get, start + k, end)]
        return path(m - k, start + k, end) + [_mth(get, start, start + k)]

    return path(index, 0, size)


def consistency_proof(get: Getter, old: int, new: int) -> List[bytes]:
    """PROOF(old, D[new]) from RFC 9162 §2.1.4.1."""
    if not 0 <= old <= new:
        raise ValueError("the old size must be between 0 and the new size")
    if old in (0, new):
        return []

    def sub(m, start, end, whole):
        n = end - start
        if m == n:
            return [] if whole else [_mth(get, start, end)]
        k = _split(n)
        if m <= k:
            return sub(m, start, start + k, whole) + [_mth(get, start + k, end)]
        return sub(m - k, start + k, end, False) + [_mth(get, start, start + k)]

    return sub(old, 0, new, True)


def verify_inclusion(leaf: bytes, index: int, size: int, proof: List[bytes], root_hash: bytes) -> bool:
    """RFC 9162 §2.1.3.2. `leaf` is the leaf hash."""
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn, sn = fn >> 1, sn >> 1
        else:
            r = node_hash(r, p)
        fn, sn = fn >> 1, sn >> 1
    return sn == 0 and r == root_hash


def verify_consistency(old: int, new: int, old_root: bytes, new_root: bytes, proof: List[bytes]) -> bool:
    """RFC 9162 §2.1.4.2: the tree of size `new` contains the tree of size `old` as a prefix."""
    if not 0 <= old <= new:
        return False
    if old == new:
        return not proof and old_root == new_root
    if old == 0:
        return not proof                         # every tree extends the empty one
    if not proof:
        return False
    path = list(proof)
    if old & (old - 1) == 0:                     # old is a power of two: its root is a node of the new tree
        path.insert(0, old_root)
    fn, sn = old - 1, new - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node_hash(c, fr), node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn, sn = fn >> 1, sn >> 1
        else:
            sr = node_hash(sr, c)
        fn, sn = fn >> 1, sn >> 1
    return fr == old_root and sr == new_root and sn == 0


# ------------------------------------------------------------------ signed tree heads
def head_message(size: int, timestamp_ms: int, root_hash: bytes) -> bytes:
    """What the Target signs for a tree head."""
    return sig_input(b"ledger head", struct.pack(">QQ", size, timestamp_ms) + root_hash)


def verify_head(key_type: int, target_pub: bytes, size: int, timestamp_ms: int, root_hash: bytes, sig: bytes) -> bool:
    return verify(key_type, target_pub, sig, head_message(size, timestamp_ms, root_hash))


class MemoryTree:
    """A Merkle tree over leaf hashes held in memory (for tests and offline tools)."""

    def __init__(self, leaves=()):
        self.levels: list = [[]]
        for h in leaves:
            self.append(h)

    def append(self, h: bytes) -> None:
        level, index = 0, len(self.levels[0])
        self.levels[0].append(h)
        while index & 1:
            h = node_hash(self.levels[level][index - 1], h)
            level, index = level + 1, index >> 1
            if len(self.levels) == level:
                self.levels.append([])
            self.levels[level].append(h)

    def get(self, level: int, index: int) -> bytes:
        return self.levels[level][index]

    @property
    def size(self) -> int:
        return len(self.levels[0])
