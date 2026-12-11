"""Malware checks, stage 5: the relays' side of the add-in's distributed point function.

The sender's add-in (Mpc.Core/Dpf.cs) makes, for the SHA-256 and for the MD5 of each
attachment, a key pair of the point function "1 at that hash, 0 elsewhere" and puts one key of
each pair in each relay's share file. A relay evaluates its keys at the hashes on a public
malware list (SHA-256 keys at the SHA-256 entries, MD5 keys at the MD5 ones) and adds the
results mod p = 2^61 - 1; the two relays' sums add up to 1 if the attachment is on the list and
to 0 if not, and neither relay learns which. Keys over 256-bit inputs (SHA-256) and 128-bit
inputs (MD5) differ only in their number of levels; each key says which it is. This must match Dpf.cs bit for bit (see the key layout
and the PRG there); test vectors from the add-in are in tests/data/dpf_vectors.json.

Needs the "cryptography" package for AES (python3-cryptography on Ubuntu).
"""
import hashlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

P = (1 << 61) - 1
SHA256_BITS = 256
MD5_BITS = 128
DOMAINS = (SHA256_BITS, MD5_BITS)
SEED = 16
_MASK_T = ~1 & ((1 << 128) - 1)                         # clears the t bit (bit 0 of byte 0)


def _fixed_key(label):
    return hashlib.sha256(label.encode("ascii")).digest()[:16]


_KEY_LEFT = _fixed_key("SMILIES DPF v1 PRG left")
_KEY_RIGHT = _fixed_key("SMILIES DPF v1 PRG right")


def key_length(domain_bits):
    """Encoded length of a key: 4381 bytes for 256 bits, 2205 for 128."""
    return 5 + SEED + domain_bits * (SEED + 1) + 8


def length_at(data, offset=0):
    """The length of the key starting at offset, from its header (as DpfKey.LengthAt)."""
    if len(data) - offset < 5:
        raise ValueError("too short to be a DPF key")
    if data[offset] != 1:
        raise ValueError("unsupported DPF key version %d" % data[offset])
    bits = data[offset + 2] | (data[offset + 3] << 8)
    if bits not in DOMAINS:
        raise ValueError("unsupported DPF domain size %d" % bits)
    return key_length(bits)


def split_keys(data):
    """The keys stored back to back in a share file's key area, as bytes; ValueError if the
    area isn't a whole number of keys."""
    keys, at = [], 0
    while at < len(data):
        n = length_at(data, at)
        if len(data) - at < n:
            raise ValueError("the last DPF key is cut short")
        keys.append(bytes(data[at:at + n]))
        at += n
    return keys


class DpfKey:
    """One party's key, decoded and checked as DpfKey.Decode does."""

    def __init__(self, data):
        n = length_at(data)
        if len(data) != n:
            raise ValueError("this DPF key is %d bytes, not %d" % (n, len(data)))
        if data[1] > 1:
            raise ValueError("DPF key party must be 0 or 1")
        if data[4] != 1:
            raise ValueError("unsupported DPF PRG %d" % data[4])
        self.domain_bits = data[2] | (data[3] << 8)
        self.input_length = self.domain_bits // 8
        self.party = data[1]
        self.seed = bytes(data[5:5 + SEED])
        self.seed_cw = []
        self.bit_cw = []
        at = 5 + SEED
        for i in range(self.domain_bits):
            self.seed_cw.append(int.from_bytes(data[at:at + SEED], "little"))
            bits = data[at + SEED]
            if bits > 3:
                raise ValueError("invalid DPF correction word at level %d" % i)
            self.bit_cw.append(bits)
            at += SEED + 1
        self.output_cw = int.from_bytes(data[at:at + 8], "little")
        if self.output_cw >= P:
            raise ValueError("DPF output correction word is not below p")


class Dpf:
    def __init__(self):
        self._left = Cipher(algorithms.AES(_KEY_LEFT), modes.ECB()).encryptor()
        self._right = Cipher(algorithms.AES(_KEY_RIGHT), modes.ECB()).encryptor()

    def evaluate_many(self, key, xs):
        """This key's share of f(x), mod p, for each x in xs (a list; each of the key's input
        size, 32 or 16 bytes), as a list. All inputs go down the tree together: per level, one
        AES call per direction."""
        n = len(xs)
        if n == 0:
            return []
        for x in xs:
            if len(x) != key.input_length:
                raise ValueError("this key's inputs are %d bytes" % key.input_length)
        # Seeds as 128-bit integers in little-endian byte order (byte 0 = lowest 8 bits).
        seeds = [int.from_bytes(key.seed, "little")] * n
        ts = [key.party] * n
        for level in range(key.domain_bits):
            byte, shift = level >> 3, 7 - (level & 7)
            bits = [(x[byte] >> shift) & 1 for x in xs]
            out = [0] * n
            for direction, aes in ((0, self._left), (1, self._right)):
                idx = [j for j in range(n) if bits[j] == direction]
                if not idx:
                    continue
                blocks = b"".join(seeds[j].to_bytes(SEED, "little") for j in idx)
                enc = aes.update(blocks)
                for k, j in enumerate(idx):
                    # MMO: AES(s) xor s.
                    out[j] = int.from_bytes(enc[16 * k:16 * k + 16], "little") ^ seeds[j]
            cw = key.seed_cw[level]
            bcw = key.bit_cw[level]
            for j in range(n):
                child = out[j]
                t_child = child & 1
                child &= _MASK_T
                if ts[j]:
                    child ^= cw
                    t_child ^= (bcw >> bits[j]) & 1
                seeds[j] = child
                ts[j] = t_child
        results = []
        for j in range(n):
            v = (seeds[j] >> 64) & ((1 << 64) - 1)      # bytes 8..15, little-endian
            y = v % P
            if ts[j]:
                y = (y + key.output_cw) % P
            results.append((-y) % P if key.party == 1 else y)
        return results

    def evaluate(self, key, x):
        return self.evaluate_many(key, [x])[0]

    def sum_over(self, key, xs):
        """This key's share of "the point is in xs", mod p (xs without duplicates)."""
        return sum(self.evaluate_many(key, list(xs))) % P


def generate(alpha, beta=1, rng=None):
    """Tests only (the add-in makes the real keys): the two encoded keys of "beta at alpha", as
    Dpf.Generate in Dpf.cs does. alpha is 32 bytes (SHA-256) or 16 (MD5)."""
    domain_bits = len(alpha) * 8
    if domain_bits not in DOMAINS:
        raise ValueError("alpha is 32 or 16 bytes")
    import os as _os
    rng = rng or _os.urandom
    d = Dpf()

    def expand(seed):
        blk = seed.to_bytes(SEED, "little")
        left = int.from_bytes(d._left.update(blk), "little") ^ seed
        right = int.from_bytes(d._right.update(blk), "little") ^ seed
        return left & _MASK_T, left & 1, right & _MASK_T, right & 1

    seed0, seed1 = rng(SEED), rng(SEED)
    s0, s1 = int.from_bytes(seed0, "little"), int.from_bytes(seed1, "little")
    t0, t1 = 0, 1
    cws = []
    for i in range(domain_bits):
        s0l, t0l, s0r, t0r = expand(s0)
        s1l, t1l, s1r, t1r = expand(s1)
        a = (alpha[i >> 3] >> (7 - (i & 7))) & 1
        s_cw = (s0r ^ s1r) if a == 0 else (s0l ^ s1l)
        tl_cw = t0l ^ t1l ^ a ^ 1
        tr_cw = t0r ^ t1r ^ a
        cws.append((s_cw, tl_cw | (tr_cw << 1)))
        t_keep_cw = tl_cw if a == 0 else tr_cw
        k0, k1 = (s0l, s1l) if a == 0 else (s0r, s1r)
        kt0, kt1 = (t0l, t1l) if a == 0 else (t0r, t1r)
        s0 = k0 ^ s_cw if t0 else k0
        s1 = k1 ^ s_cw if t1 else k1
        t0, t1 = kt0 ^ (t0 & t_keep_cw), kt1 ^ (t1 & t_keep_cw)

    def convert(s):
        return ((s >> 64) & ((1 << 64) - 1)) % P

    cw = (beta - convert(s0) + convert(s1)) % P
    if t1:
        cw = (-cw) % P
    body = b"".join(c.to_bytes(SEED, "little") + bytes([b]) for c, b in cws) + cw.to_bytes(8, "little")
    head = lambda party, seed: bytes([1, party, domain_bits & 0xFF, domain_bits >> 8, 1]) + seed  # noqa: E731
    return head(0, seed0) + body, head(1, seed1) + body
