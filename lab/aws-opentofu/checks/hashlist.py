#!/usr/bin/env python3
"""Malware checks, stage 5: the list of known-malware file hashes on the relays.

    hashlist.py build [--clamav DIR] [--extra FILE] [--out DIR] [--keep N]
    hashlist.py stats [--out DIR]

build reads ClamAV's databases (the .cvd and .cld files freshclam keeps in /var/lib/clamav):
every whole-file hash signature (.hdb and .hsb) that is an MD5 or a SHA-256, with its file size.
ClamAV writes these as "HashString:FileSize:MalwareName[:FunctionalityLevel]"; FileSize "*"
matches any size. Almost all of ClamAV's are MD5 (about 540,000 against a few hundred SHA-256),
which is why the add-in sends keys for both. SHA-1 lines are skipped (there are only a handful),
and so are the "potentially unwanted" lists (.hdu, .hsu), which ClamAV itself leaves off by
default. FILE adds your own entries, one per line: "<hash> <size>" or "<hash> *", where the
hash is a SHA-256 or an MD5 (for testing: a harmless file's). The result is an index sorted by
size, named after a hash of its contents (its id), so that two relays can tell whether they hold
the same list; the newest N versions are kept, since both relays of a pair must evaluate against
the same one.

The relays look up only entries of the attachment's size (which is public) and those of any
size, and evaluate their DPF keys at those hashes: the SHA-256 key at the SHA-256 entries, the
MD5 key at the MD5 ones (dpf.py). Standard library only.
"""
import argparse
import glob
import hashlib
import json
import mmap
import os
import struct
import sys
import tarfile
import time

ANY_SIZE = (1 << 64) - 1            # FileSize "*"
SHA256, MD5 = 0, 1                  # record kinds
DIGEST = {64: SHA256, 32: MD5}      # hex length -> kind
RECORD = struct.Struct("<QB32s")    # size, kind, hash (an MD5 padded with zeros to 32 bytes)
HASH_FILES = (".hdb", ".hsb")
DEFAULT_OUT = "/var/lib/mpc-check/hashes"
PREFIX = "hashes-"


def read_cvd(path):
    """{member name: bytes} of the hash databases in a ClamAV .cvd (gzip tar) or .cld (tar),
    after the 512-byte header. Streamed: main.cvd is ~160 MB and the relays are small."""
    out = {}
    with open(path, "rb") as f:
        if not f.read(512).startswith(b"ClamAV-VDB:"):
            raise ValueError("%s is not a ClamAV database" % path)
        magic = f.read(2)
        f.seek(512)
        with tarfile.open(fileobj=f, mode="r|gz" if magic == b"\x1f\x8b" else "r|") as tar:
            for member in tar:
                if member.isfile() and member.name.lower().endswith(HASH_FILES):
                    out[os.path.basename(member.name)] = tar.extractfile(member).read()
    return out


def _entry(hex_hash, size_field):
    kind = DIGEST.get(len(hex_hash))
    if kind is None:
        return None
    digest = bytes.fromhex(hex_hash)
    size = ANY_SIZE if size_field == "*" else int(size_field)
    return size, kind, digest.ljust(32, b"\0")


def parse_hash_lines(text, source=None):
    """(entries, counts): (size, kind, padded hash) for each MD5 or SHA-256 line, and how many
    of each there were, plus "other" (SHA-1, unreadable)."""
    entries, counts = [], {"sha256": 0, "md5": 0, "other": 0}
    for line in text.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        try:
            e = _entry(fields[0], fields[1]) if len(fields) >= 3 else None
        except ValueError:
            e = None
        if e is None:
            counts["other"] += 1
            continue
        entries.append(e)
        counts["sha256" if e[1] == SHA256 else "md5"] += 1
    return entries, counts


def parse_extra(path):
    entries = []
    with open(path) as f:
        for n, line in enumerate(f, 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            fields = line.split()
            try:
                e = _entry(fields[0].lower(), fields[1]) if len(fields) == 2 else None
            except ValueError:
                e = None
            if e is None:
                raise ValueError("%s line %d: expected '<sha256 or md5> <size>' or '<sha256 or md5> *'" % (path, n))
            entries.append(e)
    return entries


def build(clamav_dir, extra, out_dir, keep=3):
    """Writes a new index if the entries changed. Returns its id."""
    entries, stats = [], {"sources": {}}
    for path in sorted(glob.glob(os.path.join(clamav_dir, "*.cvd")) + glob.glob(os.path.join(clamav_dir, "*.cld"))):
        try:
            members = read_cvd(path)
        except (ValueError, tarfile.TarError, OSError) as e:
            print("hashlist: skipping %s: %s" % (path, e), file=sys.stderr)
            continue
        for name, text in members.items():
            found, counts = parse_hash_lines(text, name)
            entries.extend(found)
            stats["sources"]["%s/%s" % (os.path.basename(path), name)] = counts
    if extra and os.path.exists(extra):
        found = parse_extra(extra)
        entries.extend(found)
        stats["sources"][os.path.basename(extra)] = {
            "sha256": sum(1 for e in found if e[1] == SHA256), "md5": sum(1 for e in found if e[1] == MD5), "other": 0}

    records = sorted(set(entries))
    del entries
    blob = b"".join(RECORD.pack(*r) for r in records)
    list_id = hashlib.sha256(blob).hexdigest()[:16]
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "%s%s.idx" % (PREFIX, list_id))
    if not os.path.exists(path):
        tmp = path + ".part"
        with open(tmp, "wb") as f:
            f.write(blob)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    stats.update(id=list_id, entries=len(records), built=int(time.time()),
                 sha256=sum(1 for r in records if r[1] == SHA256), md5=sum(1 for r in records if r[1] == MD5),
                 any_size=sum(1 for r in records if r[0] == ANY_SIZE))
    with open(os.path.join(out_dir, "%s%s.json" % (PREFIX, list_id)), "w") as f:
        json.dump(stats, f, indent=1)
    os.utime(path)   # newest first, even if this version existed before
    for old in [i for i in available(out_dir) if i != list_id][max(keep - 1, 0):]:
        for ext in (".idx", ".json"):
            try:
                os.unlink(os.path.join(out_dir, "%s%s%s" % (PREFIX, old, ext)))
            except FileNotFoundError:
                pass
    return list_id


def available(out_dir=DEFAULT_OUT):
    """Ids of the indexes kept here, newest first."""
    paths = glob.glob(os.path.join(out_dir, PREFIX + "*.idx"))
    paths.sort(key=os.path.getmtime, reverse=True)
    return [os.path.basename(p)[len(PREFIX):-len(".idx")] for p in paths]


class HashList:
    """One index, memory-mapped; lookups by size with a binary search."""

    def __init__(self, list_id, out_dir=DEFAULT_OUT):
        self.id = list_id
        path = os.path.join(out_dir, "%s%s.idx" % (PREFIX, list_id))
        self._f = open(path, "rb")
        size = os.fstat(self._f.fileno()).st_size
        self._n = size // RECORD.size
        self._m = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ) if size else b""

    def close(self):
        if self._m:
            self._m.close()
        self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __len__(self):
        return self._n

    def _size_at(self, i):
        return struct.unpack_from("<Q", self._m, i * RECORD.size)[0]

    def _first(self, size):
        lo, hi = 0, self._n
        while lo < hi:
            mid = (lo + hi) // 2
            if self._size_at(mid) < size:
                lo = mid + 1
            else:
                hi = mid
        return lo

    def _with_size(self, size):
        i = self._first(size)
        while i < self._n:
            s, kind, digest = RECORD.unpack_from(self._m, i * RECORD.size)
            if s != size:
                break
            yield kind, digest if kind == SHA256 else digest[:16]
            i += 1

    def candidates(self, size):
        """(SHA-256 hashes, MD5 hashes) listed for files of this size or of any size, each
        sorted and without duplicates."""
        found = (set(), set())
        for s in (size, ANY_SIZE):
            for kind, digest in self._with_size(s):
                found[kind].add(digest)
        return sorted(found[SHA256]), sorted(found[MD5])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--clamav", default="/var/lib/clamav")
    b.add_argument("--extra", default="/etc/mpc-check/extra-hashes.txt")
    b.add_argument("--out", default=DEFAULT_OUT)
    b.add_argument("--keep", type=int, default=3)
    s = sub.add_parser("stats")
    s.add_argument("--out", default=DEFAULT_OUT)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        list_id = build(args.clamav, args.extra, args.out, args.keep)
        with open(os.path.join(args.out, "%s%s.json" % (PREFIX, list_id))) as f:
            info = json.load(f)
        print("hashlist %s: %d entries: %d MD5, %d SHA-256 (%d for any size)"
              % (list_id, info["entries"], info["md5"], info["sha256"], info["any_size"]))
        return 0
    for list_id in available(args.out):
        with open(os.path.join(args.out, "%s%s.json" % (PREFIX, list_id))) as f:
            info = json.load(f)
        print(json.dumps(info))
    return 0


if __name__ == "__main__":
    sys.exit(main())
