#!/usr/bin/env python3
"""SLH-DSA-SHA2-128s capability fragments: reproducible reference PoC.

Standard library only (hashlib, hmac, json, struct, plus argparse/pathlib/sys/time for the CLI).

Components
----------
* A pure-Python FIPS 205 SLH-DSA-SHA2-128s verifier (Algorithms 20/24, SHA2 instantiation of
  Section 11.2.1) checked against the repository ACVP sigVer group (``--check-acvp``).
* The FIPS 205 signing primitives (WOTS+, XMSS, FORS, hypertree) needed to build fragments.
* ``MasterIssuer``: holds the root keypair of one fragment class. It certifies a delegate's
  independently generated layer-j XMSS subtree root by signing it exactly once with the parent
  WOTS+ leaf and exports the reusable upper authentication chain (layers j+1..6, 704*(6-j) bytes).
  It never exports SK.seed and refuses to reuse a parent WOTS+ leaf.
* ``DelegateSigner``: holds only its own (SK.seed_f, SK.prf_f) and the public PK. It derives candidate
  randomizers R_i = PRF_msg(SK.prf_f, addrnd_i, M') and rejection-samples until idx_tree falls inside
  its assigned prefix (9 bits for j=5, 18 bits for j=4). The resulting signature is an ordinary FIPS 205
  signature that the unmodified verifier accepts under the master PK.

All secrets in this file are derived from a fixed, public TEST seed so that vectors are reproducible.
They are test material only and must never protect value.
"""

import argparse
import hashlib
import hmac
import json
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ACVP = ROOT / "test" / "vectors" / "acvp" / "sigver-tg19.json"

# FIPS 205 Table 2: SLH-DSA-SHA2-128s.
N = 16
FULL_H = 63
D = 7
HP = 9
A = 12
K = 14
LG_W = 4
W = 1 << LG_W
LEN1 = 32
LEN2 = 3
LEN = LEN1 + LEN2
M_BYTES = 30
MD_BYTES = 21
TREE_BYTES = 7
LEAF_BYTES = 2
TREE_BITS = FULL_H - HP
TREE_MASK = (1 << TREE_BITS) - 1
LEAF_MASK = (1 << HP) - 1
PK_BYTES = 2 * N
FORS_SIG_BYTES = K * (A + 1) * N
XMSS_SIG_BYTES = (LEN + HP) * N
HT_OFFSET = N + FORS_SIG_BYTES
SIG_BYTES = HT_OFFSET + D * XMSS_SIG_BYTES
assert (FORS_SIG_BYTES, XMSS_SIG_BYTES, HT_OFFSET, SIG_BYTES) == (2912, 704, 2928, 7856)

# FIPS 205 Section 4.2 address types.
WOTS_HASH = 0
WOTS_PK = 1
TREE = 2
FORS_TREE = 3
FORS_ROOTS = 4
WOTS_PRF = 5
FORS_PRF = 6

SUPPORTED_LAYERS = (4, 5)

# Fixed PoC framing shared with examples/fragments/SlhFragmentPolicyExecutor.sol.
FORMAT = "glaux.slh-capability-fragments/1"
FRAGMENT_CONTEXT = b"glaux.slh-capability-fragment.v1"
WRONG_CONTEXT = b"glaux.slh-capability-fragment.v1:other-domain"
CHAIN_ID = 31337
EXECUTOR = (0xF4A6E7).to_bytes(20, "big")
ETHER = 10**18

TEST_SEED = b"glaux/slh-capability-fragments/poc-v2/TEST-ONLY-NOT-FOR-PRODUCTION"

# label, layer j, fragment id, recipient, value (wei), role
FRAGMENT_PLAN = (
    ("A", 5, 0x124, 0xA11CE, 1 * ETHER, "normal spend"),
    ("B", 5, 0x125, 0xB0B, 2 * ETHER, "sibling of A under the same parent XMSS tree"),
    ("C", 5, 0x1C3, 0xBAD, 5 * ETHER, "covert duress fragment"),
    ("D", 4, (0x0D1 << HP) | 0x0A7, 0xD0D, 1 * ETHER, "18-bit prefix fragment"),
)
MAX_ITERATIONS = {5: 1 << 16, 4: 1 << 24}
FORS_MUTATION_OFFSET = N + 3 * (A + 1) * N + 7
LOWER_XMSS_MUTATION_OFFSET = HT_OFFSET + 2 * XMSS_SIG_BYTES + 5 * N + 3

_BYTE = [bytes((i,)) for i in range(256)]


class FragmentError(Exception):
    """Raised when an issuance or signing invariant would be violated."""


def hx(value):
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError(f"expected 0x-prefixed hex string, got {value!r}")
    return bytes.fromhex(value[2:])


def to_hex(data):
    return "0x" + bytes(data).hex()


def log(message):
    print(message, flush=True)


def test_secret(label, length=N):
    """Deterministic TEST-ONLY secret. Every party uses its own label namespace."""
    return hmac.digest(TEST_SEED, label.encode("ascii"), "sha256")[:length]


# ---------------------------------------------------------------------------------------------
# Compressed 22-byte SHA2 ADRS (FIPS 205 Section 11.2): layer(1) tree(8) type(1) keypair(4)
# chain/height(4) hash/index(4).
# ---------------------------------------------------------------------------------------------


def _adrs(layer=0, tree=0):
    a = bytearray(22)
    a[0] = layer
    a[1:9] = tree.to_bytes(8, "big")
    return a


def _set_type(a, address_type):
    a[9] = address_type
    a[10:22] = bytes(12)


def _u32(value):
    return value.to_bytes(4, "big")


def base_2b(data, b, out_len):
    """FIPS 205 Algorithm 4."""
    out = []
    total = 0
    bits = 0
    pos = 0
    mask = (1 << b) - 1
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | data[pos]
            pos += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & mask)
    return out


def wots_digits(msg):
    """Message digits followed by the 12-bit checksum, FIPS 205 Algorithm 7 lines 1-9."""
    digits = []
    for byte in msg:
        digits.append(byte >> 4)
        digits.append(byte & 15)
    csum = sum(W - 1 - d for d in digits) << ((8 - ((LEN2 * LG_W) % 8)) % 8)
    digits.extend(((csum >> 12) & 15, (csum >> 8) & 15, (csum >> 4) & 15))
    return digits


def ht_coords(idx_tree, idx_leaf, layer):
    """(tree, leaf) of the XMSS instance used at hypertree `layer`."""
    if layer == 0:
        return idx_tree, idx_leaf
    return idx_tree >> (HP * layer), (idx_tree >> (HP * (layer - 1))) & LEAF_MASK


def upper_chain_offset(layer_j):
    return HT_OFFSET + XMSS_SIG_BYTES * (layer_j + 1)


def fragment_bits(layer_j):
    return HP * (D - 1 - layer_j)


def parent_coords(layer_j, fragment_id, layer):
    """(tree, leaf) used at `layer` > layer_j for any idx_tree inside `fragment_id`."""
    shift = HP * (layer - layer_j)
    return fragment_id >> shift, (fragment_id >> (shift - HP)) & LEAF_MASK


# ---------------------------------------------------------------------------------------------
# Message hashing (SHA2, security category 1).
# ---------------------------------------------------------------------------------------------


def pure_m_prime(ctx, msg):
    """FIPS 205 Algorithm 24 / 22 line 8: M' = toByte(0,1) || toByte(|ctx|,1) || ctx || M."""
    if len(ctx) > 255:
        raise ValueError("context longer than 255 bytes")
    return b"\x00" + _BYTE[len(ctx)] + bytes(ctx) + bytes(msg)


def prf_msg(sk_prf, opt_rand, m_prime):
    return hmac.digest(sk_prf, opt_rand + m_prime, "sha256")[:N]


def mgf1_sha256(seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def h_msg(r, pk_seed, pk_root, m_prime):
    inner = hashlib.sha256(r + pk_seed + pk_root + m_prime).digest()
    return mgf1_sha256(r + pk_seed + inner, M_BYTES)


def split_digest(digest):
    """FIPS 205 Algorithm 19 lines 7-12."""
    md = digest[:MD_BYTES]
    idx_tree = int.from_bytes(digest[MD_BYTES : MD_BYTES + TREE_BYTES], "big") & TREE_MASK
    idx_leaf = int.from_bytes(digest[MD_BYTES + TREE_BYTES : M_BYTES], "big") & LEAF_MASK
    return md, idx_tree, idx_leaf


def execution_message(chain_id, executor, request):
    """abi.encodePacked(chainid, executor, uint64 nonce, to, value, tag, data)."""
    return (
        chain_id.to_bytes(32, "big")
        + executor
        + struct.pack(">Q", request["nonce"])
        + request["to"]
        + request["value"].to_bytes(32, "big")
        + request["tag"]
        + request["data"]
    )


# ---------------------------------------------------------------------------------------------
# Tweakable hash suite bound to one PK.seed.
# ---------------------------------------------------------------------------------------------


class Sha2Suite:
    """F, H, T_l and PRF of FIPS 205 Section 11.2.1 for n = 16, plus WOTS+/XMSS/FORS/hypertree."""

    def __init__(self, pk_seed):
        if len(pk_seed) != N:
            raise ValueError("PK.seed must be 16 bytes")
        self.pk_seed = bytes(pk_seed)
        # SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || M): the first block is constant.
        self._base = hashlib.sha256(self.pk_seed + bytes(64 - N))
        self._trees = {}

    def th(self, adrs, data):
        h = self._base.copy()
        h.update(adrs + data)
        return h.digest()[:N]

    # -- WOTS+ (FIPS 205 Section 5) ---------------------------------------------------------

    def chain(self, x, start, steps, adrs):
        """Algorithm 5. Hash addresses stay below 16, so only the final ADRS byte varies."""
        if steps <= 0:
            return x
        base = self._base
        prefix = bytes(adrs[:21])
        for j in range(start, start + steps):
            h = base.copy()
            h.update(prefix + _BYTE[j] + x)
            x = h.digest()[:N]
        return x

    def _wots_sk_adrs(self, adrs):
        sk_adrs = bytearray(adrs)
        _set_type(sk_adrs, WOTS_PRF)
        sk_adrs[10:14] = adrs[10:14]
        return sk_adrs

    def _wots_pk_compress(self, adrs, nodes):
        pk_adrs = bytearray(adrs)
        _set_type(pk_adrs, WOTS_PK)
        pk_adrs[10:14] = adrs[10:14]
        return self.th(pk_adrs, b"".join(nodes))

    def wots_pk_gen(self, sk_seed, adrs):
        """Algorithm 6."""
        sk_adrs = self._wots_sk_adrs(adrs)
        nodes = []
        for i in range(LEN):
            c = _u32(i)
            sk_adrs[14:18] = c
            sk = self.th(sk_adrs, sk_seed)
            adrs[14:18] = c
            nodes.append(self.chain(sk, 0, W - 1, adrs))
        return self._wots_pk_compress(adrs, nodes)

    def wots_sign(self, msg, sk_seed, adrs):
        """Algorithm 7."""
        sk_adrs = self._wots_sk_adrs(adrs)
        out = []
        for i, digit in enumerate(wots_digits(msg)):
            c = _u32(i)
            sk_adrs[14:18] = c
            sk = self.th(sk_adrs, sk_seed)
            adrs[14:18] = c
            out.append(self.chain(sk, 0, digit, adrs))
        return b"".join(out)

    def wots_pk_from_sig(self, sig, msg, adrs):
        """Algorithm 8."""
        nodes = []
        for i, digit in enumerate(wots_digits(msg)):
            adrs[14:18] = _u32(i)
            nodes.append(self.chain(sig[i * N : (i + 1) * N], digit, W - 1 - digit, adrs))
        return self._wots_pk_compress(adrs, nodes)

    # -- XMSS (FIPS 205 Section 6) ----------------------------------------------------------

    def xmss_levels(self, sk_seed, layer, tree):
        """All nodes of one XMSS tree (Algorithm 9 evaluated bottom-up), cached per key/address."""
        key = (bytes(sk_seed), layer, tree)
        cached = self._trees.get(key)
        if cached is not None:
            return cached
        adrs = _adrs(layer, tree)
        level = []
        for i in range(1 << HP):
            _set_type(adrs, WOTS_HASH)
            adrs[10:14] = _u32(i)
            level.append(self.wots_pk_gen(sk_seed, adrs))
        levels = [level]
        _set_type(adrs, TREE)
        for z in range(1, HP + 1):
            adrs[14:18] = _u32(z)
            prev = levels[-1]
            cur = []
            for i in range(len(prev) // 2):
                adrs[18:22] = _u32(i)
                cur.append(self.th(adrs, prev[2 * i] + prev[2 * i + 1]))
            levels.append(cur)
        self._trees[key] = levels
        return levels

    def xmss_root(self, sk_seed, layer, tree):
        return self.xmss_levels(sk_seed, layer, tree)[HP][0]

    def xmss_sign(self, msg, sk_seed, leaf, layer, tree):
        """Algorithm 10."""
        levels = self.xmss_levels(sk_seed, layer, tree)
        auth = b"".join(levels[z][(leaf >> z) ^ 1] for z in range(HP))
        adrs = _adrs(layer, tree)
        _set_type(adrs, WOTS_HASH)
        adrs[10:14] = _u32(leaf)
        sig = self.wots_sign(msg, sk_seed, adrs) + auth
        # Defensive self-check: the signature must recompute the tree root.
        if self.xmss_pk_from_sig(leaf, sig, msg, layer, tree) != levels[HP][0]:
            raise AssertionError("XMSS signature does not recompute its root")
        return sig

    def xmss_pk_from_sig(self, leaf, sig, msg, layer, tree):
        """Algorithm 11."""
        adrs = _adrs(layer, tree)
        _set_type(adrs, WOTS_HASH)
        adrs[10:14] = _u32(leaf)
        node = self.wots_pk_from_sig(sig[: LEN * N], msg, adrs)
        _set_type(adrs, TREE)
        for z in range(HP):
            auth = sig[(LEN + z) * N : (LEN + z + 1) * N]
            adrs[14:18] = _u32(z + 1)
            adrs[18:22] = _u32(leaf >> (z + 1))
            if (leaf >> z) & 1 == 0:
                node = self.th(adrs, node + auth)
            else:
                node = self.th(adrs, auth + node)
        return node

    # -- Hypertree (FIPS 205 Section 7) -----------------------------------------------------

    def ht_sign_layers(self, msg, sk_seed, idx_tree, idx_leaf, top):
        """Algorithm 12 restricted to layers 0..top. Returns (signature bytes, root of layer top)."""
        parts = []
        node = msg
        for layer in range(top + 1):
            tree, leaf = ht_coords(idx_tree, idx_leaf, layer)
            parts.append(self.xmss_sign(node, sk_seed, leaf, layer, tree))
            node = self.xmss_root(sk_seed, layer, tree)
        return b"".join(parts), node

    def ht_root_from_sig(self, msg, sig_ht, idx_tree, idx_leaf, top=D - 1):
        """Algorithm 13 without the final comparison, evaluated through layer `top`."""
        node = msg
        for layer in range(top + 1):
            tree, leaf = ht_coords(idx_tree, idx_leaf, layer)
            part = sig_ht[layer * XMSS_SIG_BYTES : (layer + 1) * XMSS_SIG_BYTES]
            node = self.xmss_pk_from_sig(leaf, part, node, layer, tree)
        return node

    # -- FORS (FIPS 205 Section 8) ----------------------------------------------------------

    def _fors_adrs(self, idx_tree, idx_leaf):
        adrs = _adrs(0, idx_tree)
        _set_type(adrs, FORS_TREE)
        adrs[10:14] = _u32(idx_leaf)
        return adrs

    def _fors_roots_pk(self, idx_tree, idx_leaf, roots):
        pk_adrs = _adrs(0, idx_tree)
        _set_type(pk_adrs, FORS_ROOTS)
        pk_adrs[10:14] = _u32(idx_leaf)
        return self.th(pk_adrs, b"".join(roots))

    def fors_sign(self, md, sk_seed, idx_tree, idx_leaf):
        """Algorithms 14-16. Returns (SIG_FORS, PK_FORS)."""
        indices = base_2b(md, A, K)
        adrs = self._fors_adrs(idx_tree, idx_leaf)
        sk_adrs = bytearray(adrs)
        _set_type(sk_adrs, FORS_PRF)
        sk_adrs[10:14] = adrs[10:14]
        pfx_sk = bytes(sk_adrs[:18])
        pfx_leaf = bytes(adrs[:18])
        base = self._base
        out = []
        roots = []
        for i in range(K):
            first = i << A
            selected = None
            leaves = []
            for t in range(1 << A):
                g = _u32(first + t)
                h = base.copy()
                h.update(pfx_sk + g + sk_seed)
                sk = h.digest()[:N]
                if t == indices[i]:
                    selected = sk
                h = base.copy()
                h.update(pfx_leaf + g + sk)
                leaves.append(h.digest()[:N])
            levels = [leaves]
            for z in range(1, A + 1):
                adrs[14:18] = _u32(z)
                offset = i << (A - z)
                prev = levels[-1]
                cur = []
                for t in range(len(prev) // 2):
                    adrs[18:22] = _u32(offset + t)
                    cur.append(self.th(adrs, prev[2 * t] + prev[2 * t + 1]))
                levels.append(cur)
            out.append(selected)
            out.extend(levels[z][(indices[i] >> z) ^ 1] for z in range(A))
            roots.append(levels[A][0])
        sig = b"".join(out)
        pk = self._fors_roots_pk(idx_tree, idx_leaf, roots)
        if self.fors_pk_from_sig(sig, md, idx_tree, idx_leaf) != pk:
            raise AssertionError("FORS signature does not recompute its public key")
        return sig, pk

    def fors_pk_from_sig(self, sig_fors, md, idx_tree, idx_leaf):
        """Algorithm 17."""
        indices = base_2b(md, A, K)
        adrs = self._fors_adrs(idx_tree, idx_leaf)
        roots = []
        for i in range(K):
            off = i * (A + 1) * N
            idx = indices[i]
            g = (i << A) + idx
            adrs[14:18] = _u32(0)
            adrs[18:22] = _u32(g)
            node = self.th(adrs, sig_fors[off : off + N])
            for z in range(A):
                auth = sig_fors[off + (z + 1) * N : off + (z + 2) * N]
                g >>= 1
                adrs[14:18] = _u32(z + 1)
                adrs[18:22] = _u32(g)
                if (idx >> z) & 1 == 0:
                    node = self.th(adrs, node + auth)
                else:
                    node = self.th(adrs, auth + node)
            roots.append(node)
        return self._fors_roots_pk(idx_tree, idx_leaf, roots)


# ---------------------------------------------------------------------------------------------
# Verification (FIPS 205 Algorithms 20 and 24).
# ---------------------------------------------------------------------------------------------


def slh_verify_internal(pk, m_prime, sig):
    if len(pk) != PK_BYTES or len(sig) != SIG_BYTES:
        return False
    pk = bytes(pk)
    sig = bytes(sig)
    pk_seed, pk_root = pk[:N], pk[N:]
    suite = Sha2Suite(pk_seed)
    md, idx_tree, idx_leaf = split_digest(h_msg(sig[:N], pk_seed, pk_root, m_prime))
    fors_pk = suite.fors_pk_from_sig(sig[N:HT_OFFSET], md, idx_tree, idx_leaf)
    return suite.ht_root_from_sig(fors_pk, sig[HT_OFFSET:], idx_tree, idx_leaf) == pk_root


def slh_verify_pure(pk, ctx, msg, sig):
    """FIPS 205 Algorithm 24 (pure, no prehash)."""
    if len(ctx) > 255:
        return False
    return slh_verify_internal(pk, pure_m_prime(ctx, msg), sig)


def lower_root(suite, sig, md, idx_tree, idx_leaf, layer_j):
    """Root reached by the FORS part and hypertree layers 0..layer_j of a signature."""
    fors_pk = suite.fors_pk_from_sig(sig[N:HT_OFFSET], md, idx_tree, idx_leaf)
    return suite.ht_root_from_sig(fors_pk, sig[HT_OFFSET:], idx_tree, idx_leaf, top=layer_j)


def verify_upper_chain(suite, layer_j, fragment_id, delegate_root, upper_chain, pk_root):
    if len(upper_chain) != XMSS_SIG_BYTES * (D - 1 - layer_j):
        return False
    node = delegate_root
    for k, layer in enumerate(range(layer_j + 1, D)):
        tree, leaf = parent_coords(layer_j, fragment_id, layer)
        part = upper_chain[k * XMSS_SIG_BYTES : (k + 1) * XMSS_SIG_BYTES]
        node = suite.xmss_pk_from_sig(leaf, part, node, layer, tree)
    return node == pk_root


# ---------------------------------------------------------------------------------------------
# Capability fragments.
# ---------------------------------------------------------------------------------------------


class FragmentCertificate:
    """Public issuance record. Contains no secret material."""

    def __init__(self, layer_j, fragment_id, pk_seed, pk_root, delegate_root, upper_chain):
        self.layer_j = layer_j
        self.fragment_id = fragment_id
        self.pk_seed = pk_seed
        self.pk_root = pk_root
        self.delegate_root = delegate_root
        self.upper_chain = upper_chain


class MasterIssuer:
    """Root keypair of a single fragment class with fixed layer j.

    The issuer must never produce ordinary SLH-DSA signatures with this keypair: a parent WOTS+ leaf
    that certified a delegate root may sign nothing else. `issue` enforces one certification per leaf.
    """

    def __init__(self, layer_j, sk_seed, sk_prf, pk_seed):
        if layer_j not in SUPPORTED_LAYERS:
            raise FragmentError(f"unsupported fragment layer {layer_j}")
        self.layer_j = layer_j
        self._sk_seed = bytes(sk_seed)
        self._sk_prf = bytes(sk_prf)  # Part of the FIPS 205 key; unused because the issuer never signs messages.
        self.pk_seed = bytes(pk_seed)
        self.suite = Sha2Suite(self.pk_seed)
        self.pk_root = self.suite.xmss_root(self._sk_seed, D - 1, 0)
        self._issued = {}

    @classmethod
    def from_test_seed(cls, layer_j):
        prefix = f"master-j{layer_j}"
        return cls(
            layer_j,
            test_secret(f"{prefix}/sk-seed"),
            test_secret(f"{prefix}/sk-prf"),
            test_secret(f"{prefix}/pk-seed"),
        )

    @property
    def pk(self):
        return self.pk_seed + self.pk_root

    @property
    def fragment_count(self):
        return 1 << fragment_bits(self.layer_j)

    def issue(self, fragment_id, delegate_root):
        if not 0 <= fragment_id < self.fragment_count:
            raise FragmentError(f"fragment {fragment_id} outside the {self.fragment_count}-fragment class")
        if len(delegate_root) != N:
            raise FragmentError("delegate root must be 16 bytes")
        if fragment_id in self._issued:
            raise FragmentError(f"parent WOTS+ leaf of fragment {fragment_id} already certified a root")
        parts = []
        node = bytes(delegate_root)
        for layer in range(self.layer_j + 1, D):
            tree, leaf = parent_coords(self.layer_j, fragment_id, layer)
            parts.append(self.suite.xmss_sign(node, self._sk_seed, leaf, layer, tree))
            node = self.suite.xmss_root(self._sk_seed, layer, tree)
        if node != self.pk_root:
            raise AssertionError("upper chain does not terminate at PK.root")
        self._issued[fragment_id] = bytes(delegate_root)
        return FragmentCertificate(
            self.layer_j, fragment_id, self.pk_seed, self.pk_root, bytes(delegate_root), b"".join(parts)
        )


class DelegateSigner:
    """Holds only its own SK.seed_f / SK.prf_f / addrnd key and the public master PK."""

    def __init__(self, label, layer_j, fragment_id, sk_seed, sk_prf, addrnd_key, pk_seed, pk_root):
        if layer_j not in SUPPORTED_LAYERS:
            raise FragmentError(f"unsupported fragment layer {layer_j}")
        if not 0 <= fragment_id < (1 << fragment_bits(layer_j)):
            raise FragmentError("fragment id outside the class")
        self.label = label
        self.layer_j = layer_j
        self.fragment_id = fragment_id
        self._sk_seed = bytes(sk_seed)
        self._sk_prf = bytes(sk_prf)
        self._addrnd_key = bytes(addrnd_key)
        self.pk_seed = bytes(pk_seed)
        self.pk_root = bytes(pk_root)
        self.suite = Sha2Suite(self.pk_seed)
        self.certificate = None

    @classmethod
    def from_test_seed(cls, label, layer_j, fragment_id, pk_seed, pk_root):
        prefix = f"delegate/{label}"
        return cls(
            label,
            layer_j,
            fragment_id,
            test_secret(f"{prefix}/sk-seed"),
            test_secret(f"{prefix}/sk-prf"),
            test_secret(f"{prefix}/addrnd-key"),
            pk_seed,
            pk_root,
        )

    @property
    def pk(self):
        return self.pk_seed + self.pk_root

    def subtree_root(self):
        """Root of the delegate's independently generated layer-j XMSS tree at address `fragment_id`."""
        return self.suite.xmss_root(self._sk_seed, self.layer_j, self.fragment_id)

    def install(self, cert):
        if (cert.layer_j, cert.fragment_id) != (self.layer_j, self.fragment_id):
            raise FragmentError("certificate is for another fragment")
        if (cert.pk_seed, cert.pk_root) != (self.pk_seed, self.pk_root):
            raise FragmentError("certificate is for another master key")
        if cert.delegate_root != self.subtree_root():
            raise FragmentError("certificate binds another subtree root")
        if not verify_upper_chain(
            self.suite, self.layer_j, self.fragment_id, cert.delegate_root, cert.upper_chain, self.pk_root
        ):
            raise FragmentError("upper authentication chain does not reach PK.root")
        self.certificate = cert

    def _addrnd(self, index):
        return hmac.digest(self._addrnd_key, b"glaux/fragment/addrnd" + struct.pack(">Q", index), "sha256")[:N]

    def candidate(self, m_prime, index):
        """Candidate i: R_i = PRF_msg(SK.prf_f, addrnd_i, M'), never a public counter."""
        addrnd = self._addrnd(index)
        r = prf_msg(self._sk_prf, addrnd, m_prime)
        return addrnd, r, h_msg(r, self.pk_seed, self.pk_root, m_prime)

    def grind(self, m_prime, max_iterations):
        """Rejection-sample until idx_tree lies inside the assigned prefix. Returns (index, addrnd, R, digest)."""
        shift = HP * self.layer_j
        for index in range(max_iterations):
            addrnd, r, digest = self.candidate(m_prime, index)
            idx_tree = int.from_bytes(digest[MD_BYTES : MD_BYTES + TREE_BYTES], "big") & TREE_MASK
            if idx_tree >> shift == self.fragment_id:
                return index, addrnd, r, digest
        raise FragmentError(f"no grounded randomizer within {max_iterations} candidates")

    def _assemble(self, r, digest):
        md, idx_tree, idx_leaf = split_digest(digest)
        sig_fors, fors_pk = self.suite.fors_sign(md, self._sk_seed, idx_tree, idx_leaf)
        lower, root = self.suite.ht_sign_layers(fors_pk, self._sk_seed, idx_tree, idx_leaf, self.layer_j)
        sig = r + sig_fors + lower + self.certificate.upper_chain
        if len(sig) != SIG_BYTES:
            raise AssertionError("signature length")
        return sig, root, idx_tree, idx_leaf

    def sign(self, message, ctx):
        if self.certificate is None:
            raise FragmentError("fragment not certified")
        m_prime = pure_m_prime(ctx, message)
        started = time.perf_counter()
        index, addrnd, r, digest = self.grind(m_prime, MAX_ITERATIONS[self.layer_j])
        grind_seconds = time.perf_counter() - started
        sig, root, idx_tree, idx_leaf = self._assemble(r, digest)
        if root != self.certificate.delegate_root:
            raise AssertionError("lower layers do not reach the certified subtree root")
        return {
            "signature": sig,
            "iterations": index + 1,
            "addrnd": addrnd,
            "randomizer": r,
            "idx_tree": idx_tree,
            "idx_leaf": idx_leaf,
            "grind_seconds": grind_seconds,
            "total_seconds": time.perf_counter() - started,
        }

    def sign_ungrounded(self, message, ctx):
        """NEGATIVE CONTROL ONLY: use the first candidate R whose idx_tree falls outside the prefix."""
        m_prime = pure_m_prime(ctx, message)
        shift = HP * self.layer_j
        for index in range(MAX_ITERATIONS[self.layer_j]):
            addrnd, r, digest = self.candidate(m_prime, index)
            if split_digest(digest)[1] >> shift != self.fragment_id:
                break
        else:
            raise FragmentError("no ungrounded candidate found")
        sig, _, idx_tree, idx_leaf = self._assemble(r, digest)
        return {
            "signature": sig,
            "candidate_index": index,
            "addrnd": addrnd,
            "randomizer": r,
            "idx_tree": idx_tree,
            "idx_leaf": idx_leaf,
        }


# ---------------------------------------------------------------------------------------------
# ACVP check.
# ---------------------------------------------------------------------------------------------


def check_acvp(path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    group = doc["group"]
    if group.get("parameterSet") != "SLH-DSA-SHA2-128s" or group.get("preHash") != "pure":
        raise ValueError(f"{path}: unexpected ACVP group {group!r}")
    count = doc["count"]
    count = int(count, 0) if isinstance(count, str) else int(count)
    vectors = doc["vectors"]
    if count != len(vectors) or count != 14:
        raise ValueError(f"{path}: expected 14 vectors, found count={count}, len={len(vectors)}")
    failures = 0
    accepted = 0
    for v in vectors:
        pk, ctx, msg, sig = (hx(v[key]) for key in ("pk", "context", "message", "signature"))
        if "mPrime" in v and hx(v["mPrime"]) != pure_m_prime(ctx, msg):
            failures += 1
            log(f"  FAIL {v['id']}: M' framing differs from ACVP mPrime")
            continue
        verdict = slh_verify_pure(pk, ctx, msg, sig)
        expected = bool(v["testPassed"])
        if "expectedPure" in v and bool(v["expectedPure"]) != expected:
            raise ValueError(f"{v['id']}: testPassed and expectedPure disagree")
        accepted += verdict
        status = "ok  " if verdict == expected else "FAIL"
        failures += verdict != expected
        log(f"  {status} {v['id']}: verdict={verdict} expected={expected} ({v.get('reason', '')})")
    log(f"ACVP {path.name}: {len(vectors) - failures}/{len(vectors)} vectors match, {accepted} accepted.")
    return failures == 0


# ---------------------------------------------------------------------------------------------
# Vector generation and verification.
# ---------------------------------------------------------------------------------------------


def _mutate(sig, offset):
    out = bytearray(sig)
    out[offset] ^= 0x01
    return bytes(out)


def _request_json(request):
    return {
        "to": to_hex(request["to"]),
        "value": request["value"],
        "nonce": request["nonce"],
        "tag": to_hex(request["tag"]),
        "data": to_hex(request["data"]),
    }


def _negative(description, pk, ctx, message, sig, **extra):
    entry = {
        "description": description,
        "baseVector": "A",
        "pk": to_hex(pk),
        "context": to_hex(ctx),
        "message": to_hex(message),
        "signature": to_hex(sig),
        "expected": False,
    }
    entry.update(extra)
    return entry


def generate_vectors(out_path, metrics_out=None):
    started = time.perf_counter()
    metrics = {"fragments": {}}

    masters = {}
    for layer_j in (5, 4):
        t = time.perf_counter()
        masters[layer_j] = MasterIssuer.from_test_seed(layer_j)
        log(f"[issuer j={layer_j}] keygen PK.root={masters[layer_j].pk_root.hex()} ({time.perf_counter() - t:.2f} s)")

    delegates = {}
    for label, layer_j, fragment_id, _, _, role in FRAGMENT_PLAN:
        t = time.perf_counter()
        master = masters[layer_j]
        delegate = DelegateSigner.from_test_seed(label, layer_j, fragment_id, master.pk_seed, master.pk_root)
        delegate.install(master.issue(fragment_id, delegate.subtree_root()))
        delegates[label] = delegate
        log(
            f"[issue {label}] j={layer_j} fragment={fragment_id} ({role}): "
            f"{len(delegate.certificate.upper_chain)}-byte upper chain ({time.perf_counter() - t:.2f} s)"
        )

    # The issuer must refuse to certify a second root with an already-used parent WOTS+ leaf.
    try:
        masters[5].issue(delegates["A"].fragment_id, delegates["B"].subtree_root())
    except FragmentError:
        log("[issue] parent WOTS+ leaf reuse refused, as required")
    else:
        raise AssertionError("issuer reused a parent WOTS+ leaf")

    duress_salt = test_secret("duress/salt", 32)
    positives = {}
    results = {}
    messages = {}
    for label, layer_j, fragment_id, recipient, value, role in FRAGMENT_PLAN:
        delegate = delegates[label]
        tag = duress_salt if label == "C" else test_secret(f"request/{label}/tag", 32)
        request = {"to": recipient.to_bytes(20, "big"), "value": value, "nonce": 0, "tag": tag, "data": b""}
        message = execution_message(CHAIN_ID, EXECUTOR, request)
        result = delegate.sign(message, FRAGMENT_CONTEXT)
        sig = result["signature"]
        if not slh_verify_pure(delegate.pk, FRAGMENT_CONTEXT, message, sig):
            raise AssertionError(f"positive vector {label} does not verify")
        results[label] = result
        messages[label] = message
        bits = fragment_bits(layer_j)
        log(
            f"[sign {label}] j={layer_j} {bits}-bit prefix: {result['iterations']} candidates "
            f"(expected {1 << bits}), grind {result['grind_seconds']:.3f} s, total {result['total_seconds']:.2f} s, "
            f"idx_tree=0x{result['idx_tree']:014x}"
        )
        metrics["fragments"][label] = {
            "layerJ": layer_j,
            "prefixBits": bits,
            "iterations": result["iterations"],
            "grindSeconds": round(result["grind_seconds"], 6),
            "signSeconds": round(result["total_seconds"], 6),
        }
        positives[label] = {
            "description": f"Fragment {label}: {role}",
            "layerJ": layer_j,
            "fragmentId": fragment_id,
            "fragmentBits": bits,
            "pk": to_hex(delegate.pk),
            "context": to_hex(FRAGMENT_CONTEXT),
            "message": to_hex(message),
            "signature": to_hex(sig),
            "request": _request_json(request),
            "idxTree": result["idx_tree"],
            "idxLeaf": result["idx_leaf"],
            "iterations": result["iterations"],
            "expectedIterations": 1 << bits,
            "addrnd": to_hex(result["addrnd"]),
            "randomizer": to_hex(result["randomizer"]),
            "delegateRoot": to_hex(delegate.certificate.delegate_root),
            "upperChainOffset": upper_chain_offset(layer_j),
            "upperChain": to_hex(delegate.certificate.upper_chain),
            "expected": True,
        }

    a = delegates["A"]
    a_sig = results["A"]["signature"]
    a_msg = messages["A"]
    splice_at = upper_chain_offset(a.layer_j)
    t = time.perf_counter()
    unground = a.sign_ungrounded(a_msg, FRAGMENT_CONTEXT)
    log(f"[negative] ungrounded randomizer signature built ({time.perf_counter() - t:.2f} s)")

    negatives = {
        "crossFragmentSplice": _negative(
            "Fragment A lower signature (R, FORS, layers 0..5) spliced with fragment B upper chain",
            a.pk,
            FRAGMENT_CONTEXT,
            a_msg,
            a_sig[:splice_at] + delegates["B"].certificate.upper_chain,
            lowerFrom="A",
            upperFrom="B",
            spliceOffset=splice_at,
        ),
        "ungroundRandomizer": _negative(
            "Delegate A keyed randomizer whose idx_tree is outside A's prefix, with A's valid upper chain",
            a.pk,
            FRAGMENT_CONTEXT,
            a_msg,
            unground["signature"],
            candidateIndex=unground["candidate_index"],
            addrnd=to_hex(unground["addrnd"]),
            randomizer=to_hex(unground["randomizer"]),
            idxTree=unground["idx_tree"],
            idxTreePrefix=unground["idx_tree"] >> (HP * a.layer_j),
            assignedFragmentId=a.fragment_id,
        ),
        "forsMutation": _negative(
            "Fragment A signature with one FORS byte XORed with 0x01",
            a.pk,
            FRAGMENT_CONTEXT,
            a_msg,
            _mutate(a_sig, FORS_MUTATION_OFFSET),
            mutatedOffset=FORS_MUTATION_OFFSET,
            xorMask=1,
        ),
        "lowerXmssMutation": _negative(
            "Fragment A signature with one byte of the delegate's layer-2 XMSS signature XORed with 0x01",
            a.pk,
            FRAGMENT_CONTEXT,
            a_msg,
            _mutate(a_sig, LOWER_XMSS_MUTATION_OFFSET),
            mutatedOffset=LOWER_XMSS_MUTATION_OFFSET,
            xorMask=1,
        ),
        "wrongContext": _negative(
            "Valid fragment A signature presented under a different domain context string",
            a.pk,
            WRONG_CONTEXT,
            a_msg,
            a_sig,
        ),
    }
    for name, entry in negatives.items():
        if slh_verify_pure(hx(entry["pk"]), hx(entry["context"]), hx(entry["message"]), hx(entry["signature"])):
            raise AssertionError(f"negative control {name} verifies")
        log(f"[negative] {name}: rejected")

    doc = {
        "format": FORMAT,
        "parameterSet": "SLH-DSA-SHA2-128s",
        "generator": "scripts/fragments/slh_fragments.py",
        "testSeed": TEST_SEED.decode("ascii"),
        "warning": "All key material is derived from a public test seed. Never use it to protect value.",
        "context": to_hex(FRAGMENT_CONTEXT),
        "chainId": CHAIN_ID,
        "executor": to_hex(EXECUTOR),
        "messageEncoding": "abi.encodePacked(uint256 chainid, address executor, uint64 nonce, address to, "
        "uint256 value, bytes32 tag, bytes data)",
        "classes": {
            f"j{layer_j}": {
                "layerJ": layer_j,
                "pk": to_hex(masters[layer_j].pk),
                "fragmentBits": fragment_bits(layer_j),
                "fragmentCount": masters[layer_j].fragment_count,
                "upperChainBytes": XMSS_SIG_BYTES * (D - 1 - layer_j),
            }
            for layer_j in (5, 4)
        },
        "duress": {
            "fragmentId": delegates["C"].fragment_id,
            "salt": to_hex(duress_salt),
            "commitment": "keccak256(abi.encodePacked(bytes32 salt, uint256 fragmentId))",
        },
        "positive": positives,
        "negative": negatives,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    metrics["totalSeconds"] = round(time.perf_counter() - started, 3)
    log(f"Wrote {out_path} in {metrics['totalSeconds']:.1f} s (wall times are logged here, not in the vectors).")
    if metrics_out is not None:
        metrics_out.parent.mkdir(parents=True, exist_ok=True)
        metrics_out.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
        log(f"Wrote non-deterministic timing metrics to {metrics_out}")
    return True


def verify_vectors(path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    failures = []

    def check(condition, label):
        if condition:
            log(f"  ok   {label}")
        else:
            log(f"  FAIL {label}")
            failures.append(label)

    check(doc.get("format") == FORMAT, "format")
    check(doc.get("parameterSet") == "SLH-DSA-SHA2-128s", "parameter set")
    check(hx(doc["context"]) == FRAGMENT_CONTEXT, "fragment context")
    chain_id = doc["chainId"]
    executor = hx(doc["executor"])
    check(chain_id == CHAIN_ID and executor == EXECUTOR, "executor binding")
    classes = doc["classes"]
    positives = doc["positive"]
    check(sorted(positives) == ["A", "B", "C", "D"], "positive vector set")

    duress_salt = hx(doc["duress"]["salt"])
    check(doc["duress"]["fragmentId"] == positives["C"]["fragmentId"], "duress commitment targets fragment C")

    for label, layer_j, fragment_id, recipient, value, _ in FRAGMENT_PLAN:
        v = positives[label]
        pk, ctx, msg, sig = (hx(v[key]) for key in ("pk", "context", "message", "signature"))
        check(pk == hx(classes[f"j{layer_j}"]["pk"]), f"{label}: class j={layer_j} key")
        check(v["layerJ"] == layer_j and v["fragmentId"] == fragment_id, f"{label}: fragment assignment")
        check(slh_verify_pure(pk, ctx, msg, sig), f"{label}: FIPS 205 pure signature verifies")

        req = v["request"]
        request = {
            "to": hx(req["to"]),
            "value": req["value"],
            "nonce": req["nonce"],
            "tag": hx(req["tag"]),
            "data": hx(req["data"]),
        }
        check(request["to"] == recipient.to_bytes(20, "big") and request["value"] == value, f"{label}: request")
        check(execution_message(chain_id, executor, request) == msg, f"{label}: executor message framing")
        check((request["tag"] == duress_salt) == (label == "C"), f"{label}: duress tag only on fragment C")

        m_prime = pure_m_prime(ctx, msg)
        md, idx_tree, idx_leaf = split_digest(h_msg(sig[:N], pk[:N], pk[N:], m_prime))
        check(idx_tree == v["idxTree"] and idx_leaf == v["idxLeaf"], f"{label}: recorded idx_tree/idx_leaf")
        check(idx_tree >> (HP * layer_j) == fragment_id, f"{label}: idx_tree inside {fragment_bits(layer_j)}-bit prefix")

        offset = upper_chain_offset(layer_j)
        upper = hx(v["upperChain"])
        check(v["upperChainOffset"] == offset and sig[offset:] == upper, f"{label}: reusable upper chain suffix")
        suite = Sha2Suite(pk[:N])
        delegate_root = hx(v["delegateRoot"])
        check(
            verify_upper_chain(suite, layer_j, fragment_id, delegate_root, upper, pk[N:]),
            f"{label}: upper chain certifies the delegate root to PK.root",
        )
        check(
            lower_root(suite, sig, md, idx_tree, idx_leaf, layer_j) == delegate_root,
            f"{label}: lower layers terminate at the certified delegate root",
        )

        delegate = DelegateSigner.from_test_seed(label, layer_j, fragment_id, pk[:N], pk[N:])
        try:
            index, addrnd, r, _ = delegate.grind(m_prime, v["iterations"])
            grounded = index + 1 == v["iterations"] and addrnd == hx(v["addrnd"]) and r == sig[:N]
        except FragmentError:
            grounded = False
        check(grounded, f"{label}: R = PRF_msg(SK.prf_f, addrnd_i, M') at exactly {v['iterations']} candidates")

    a = positives["A"]
    a_pk, a_ctx, a_msg, a_sig = (hx(a[key]) for key in ("pk", "context", "message", "signature"))
    negatives = doc["negative"]
    expected_names = ["crossFragmentSplice", "forsMutation", "lowerXmssMutation", "ungroundRandomizer", "wrongContext"]
    check(sorted(negatives) == expected_names, "negative control set")
    for name in expected_names:
        n = negatives[name]
        pk, ctx, msg, sig = (hx(n[key]) for key in ("pk", "context", "message", "signature"))
        check(n["expected"] is False, f"{name}: expected verdict is false")
        check(not slh_verify_pure(pk, ctx, msg, sig), f"{name}: rejected by the Python verifier")

    splice = negatives["crossFragmentSplice"]
    s_sig = hx(splice["signature"])
    off = splice["spliceOffset"]
    check(
        s_sig[:off] == a_sig[:off] and s_sig[off:] == hx(positives["B"]["upperChain"]),
        "crossFragmentSplice: exactly A lower || B upper",
    )

    unground = negatives["ungroundRandomizer"]
    u_sig = hx(unground["signature"])
    u_md, u_tree, _ = split_digest(h_msg(u_sig[:N], a_pk[:N], a_pk[N:], pure_m_prime(a_ctx, a_msg)))
    delegate_a = DelegateSigner.from_test_seed("A", 5, a["fragmentId"], a_pk[:N], a_pk[N:])
    u_addrnd, u_r, _ = delegate_a.candidate(pure_m_prime(a_ctx, a_msg), unground["candidateIndex"])
    check(u_r == u_sig[:N] and u_addrnd == hx(unground["addrnd"]), "ungroundRandomizer: R is a genuine keyed candidate")
    check(u_tree >> (HP * 5) != a["fragmentId"], "ungroundRandomizer: idx_tree outside A's prefix")
    check(u_sig[upper_chain_offset(5) :] == hx(a["upperChain"]), "ungroundRandomizer: carries A's valid upper chain")

    for name, lo, hi in (
        ("forsMutation", N, HT_OFFSET),
        ("lowerXmssMutation", HT_OFFSET, upper_chain_offset(5)),
    ):
        m_sig = hx(negatives[name]["signature"])
        diff = [i for i in range(SIG_BYTES) if m_sig[i] != a_sig[i]]
        check(
            diff == [negatives[name]["mutatedOffset"]] and lo <= diff[0] < hi,
            f"{name}: single-byte change inside [{lo}, {hi})",
        )

    wrong = negatives["wrongContext"]
    check(
        hx(wrong["signature"]) == a_sig and hx(wrong["context"]) != a_ctx and hx(wrong["message"]) == a_msg,
        "wrongContext: only the context differs from A",
    )

    log(f"Fragment vectors {path}: {'all checks passed' if not failures else f'{len(failures)} check(s) FAILED'}.")
    return not failures


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--check-acvp", action="store_true", help="verify the ACVP sigVer pure group")
    parser.add_argument("--acvp-file", type=Path, default=DEFAULT_ACVP, help="ACVP group JSON")
    parser.add_argument("--generate-vectors", type=Path, metavar="PATH", help="write deterministic fragment vectors")
    parser.add_argument("--verify-vectors", type=Path, metavar="PATH", help="verify fragment vectors")
    parser.add_argument("--metrics-out", type=Path, metavar="PATH", help="optional wall-time metrics JSON")
    args = parser.parse_args(argv)
    if not (args.check_acvp or args.generate_vectors or args.verify_vectors):
        parser.print_help()
        return 2

    ok = True
    try:
        if args.check_acvp:
            ok &= check_acvp(args.acvp_file)
        if args.generate_vectors:
            ok &= generate_vectors(args.generate_vectors, args.metrics_out)
        if args.verify_vectors:
            ok &= verify_vectors(args.verify_vectors)
    except (OSError, KeyError, ValueError, FragmentError, AssertionError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
