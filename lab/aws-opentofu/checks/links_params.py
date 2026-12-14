"""Malware checks, stage 9 (links, method B): the parameters both MPC programs and the relays'
Python code use. Standard library only; also imported by the MP-SPDZ programs.

Method B: the relays find links in the shared body (markers) and reveal where each starts;
they fingerprint every candidate piece of each link (the host and its suffixes after a dot, the
whole link) without opening where the host or the link ends, turn the fingerprints into tags with
a keyed PRF in MPC (key: relay A's, new for each message; tags opened to relay B only), and relay
B looks the tags up among the tags relay A made of the list entries.
"""
import hashlib

P61 = (1 << 61) - 1

# Markers that start a link, matched without regard to case. The host starts after the scheme.
MARKERS = (("https", b"https://"), ("http", b"http://"), ("www", b"www."))
HOST_OFFSET = {"https": 8, "http": 7, "www": 0}

WINDOW = 256             # bytes of each link looked at, from its start; a longer link is cut here
SLOTS = WINDOW + 3       # tags per link: one per host-suffix position, three for the whole link

# A link ends at the first of these (0 also pads windows past the end of the body).
END_CHARS = bytes([0, 9, 10, 13, 32, 34, 35, 39, 60, 62])     # NUL tab LF CR space " # ' < >
BEFORE_DOMAIN = b".@"     # a host suffix starts at the host's start or after one of these
AFTER_DOMAIN = b"/:?"     # the host ends at the first of these (or of END_CHARS) after the scheme
FULL_MIN = 4              # shortest link (without scheme) looked up whole
TRAILING = b"/.,;:!?)"    # a link is also looked up without its last one or two bytes if they are these
                          # (a trailing slash, or punctuation after a link in a sentence)

ROUNDS = 24               # keyed PRF: x -> (x + k_i)^17, ROUNDS times, then + k_ROUNDS
EXPONENT = 17             # gcd(17, p - 1) = 1, so x^17 is a permutation of the field
KEYS = ROUNDS + 1

CHUNK = 131072            # the body is searched for markers in pieces of this many bytes ...
OVERLAP = max(len(m) for _, m in MARKERS) - 1   # ... overlapping so a marker across a boundary is found
BODY_BUCKETS = tuple(1024 << k for k in range(8))              # piece sizes: 1 KB .. 128 KB
LINK_BUCKETS = (1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64)
BATCH = LINK_BUCKETS[-1]  # links are tagged in batches of this many


def _base():
    r = int.from_bytes(hashlib.sha256(b"SMILIES link fingerprint v1").digest()[:8], "little") % P61
    return r if r > 1 else 2


R = _base()


def fold(b):
    """Bytes compared without regard to case: bit 5 dropped (a and A, but also @ and `, [ and {)."""
    return b & 0xDF


def fingerprint(data):
    """F = sum of (fold(b_j) + 1) * R^j mod p over the bytes of a link piece."""
    f, power = 0, 1
    for b in data:
        f = (f + (fold(b) + 1) * power) % P61
        power = power * R % P61
    return f


def prf(keys, x):
    """The keyed PRF (MiMC-style, exponent 17) of a field element."""
    for k in keys[:ROUNDS]:
        x = pow((x + k) % P61, EXPONENT, P61)
    return (x + keys[ROUNDS]) % P61


def bucket(value, buckets):
    for b in buckets:
        if value <= b:
            return b
    return buckets[-1]
