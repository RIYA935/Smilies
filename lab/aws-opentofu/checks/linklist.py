#!/usr/bin/env python3
"""Malware checks, stage 9: the lists of malicious links and domains on the relays.

    linklist.py build [--out DIR] [--extra FILE] [--urlhaus-key FILE] [--no-download] [--keep N]
    linklist.py stats [--out DIR]

build downloads the lists and writes an index of their fingerprints (links_params.fingerprint),
by category:
  - phishing links: the OpenPhish community feed (free; non-commercial use only)
  - malware links: URLhaus's recent export (needs an abuse.ch Auth-Key, in --urlhaus-key; without
    one URLhaus is left out)
  - your own entries, one per line in --extra: "<malware|phishing> <link|domain> <value>"
    (for testing: a harmless link or domain)
A link entry is kept without its scheme (http://, https://), its #fragment and a trailing "/";
a domain entry is a host name with at least one dot, and also matches its subdomains. Case
doesn't matter. Only relay A (the one that drives the job) uses the lists: for each message it
turns the fingerprints into tags under a new key and sends them to relay B.

The index is named after a hash of its contents; the newest N are kept. Standard library only.
"""
import argparse
import csv
import glob
import hashlib
import json
import os
import struct
import sys
import time
import urllib.request

import links_params as L

DEFAULT_OUT = "/var/lib/mpc-check/links"
OPENPHISH = "https://openphish.com/feed.txt"
URLHAUS = "https://urlhaus-api.abuse.ch/v2/files/exports/%s/recent.csv"
CATEGORIES = ("malware", "phishing")
PREFIX = "links-"


def normalize_link(text):
    """A listed link as the relays compare it, or None if it can't be one."""
    s = text.strip()
    low = s.lower()
    for scheme in ("https://", "http://"):
        if low.startswith(scheme):
            s = s[len(scheme):]
            break
    else:
        if not low.startswith("www."):
            return None
    s = s.split("#", 1)[0].rstrip("/")
    data = s.encode("utf-8", "replace")
    if len(data) < L.FULL_MIN or len(data) > L.WINDOW or any(b in L.END_CHARS for b in data):
        return None
    return data


def normalize_domain(text):
    s = text.strip().rstrip(".")
    data = s.encode("idna") if s else b""
    if b"." not in data or len(data) > 253 or any(b in L.END_CHARS + L.AFTER_DOMAIN for b in data):
        return None
    return data


def fetch(url, timeout=60, limit=64 << 20):
    req = urllib.request.Request(url, headers={"User-Agent": "smilies-mpc-lab/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(limit)


def parse_lines(raw):
    return [line for line in raw.decode("utf-8", "replace").splitlines() if line.strip() and not line.startswith("#")]


def urlhaus_links(raw):
    """The links in URLhaus's CSV export (a cut-off download gives the rows that are complete)."""
    out = []
    lines = raw.decode("utf-8", "replace").splitlines()
    if raw and not raw.endswith(b"\n"):
        lines = lines[:-1]
    for row in csv.reader(line for line in lines if not line.startswith("#")):
        out.extend(field for field in row if field.lower().startswith(("http://", "https://")))
    return out


def parse_extra(path):
    entries = []
    with open(path) as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            fields = line.split(None, 2)
            if len(fields) != 3 or fields[0] not in CATEGORIES or fields[1] not in ("link", "domain"):
                raise ValueError("%s line %d: expected '<malware|phishing> <link|domain> <value>'" % (path, n))
            entries.append(tuple(fields))
    return entries


def build(out_dir, extra=None, urlhaus_key=None, download=True, keep=3, log=print):
    sets = {c: set() for c in CATEGORIES}
    stats = {"sources": {}}

    def add(source, category, kind, values):
        norm = normalize_link if kind == "link" else normalize_domain
        kept = 0
        for v in values:
            data = norm(v)
            if data is not None:
                sets[category].add(L.fingerprint(data))
                kept += 1
        stats["sources"][source] = {"kept": kept, "skipped": len(values) - kept}

    if download:
        try:
            add("openphish", "phishing", "link", parse_lines(fetch(OPENPHISH)))
        except Exception as e:
            log("linklist: OpenPhish left out: %s" % e)
        key = None
        if urlhaus_key and os.path.exists(urlhaus_key):
            with open(urlhaus_key) as f:
                key = f.read().strip()
        if key:
            try:
                add("urlhaus", "malware", "link", urlhaus_links(fetch(URLHAUS % key)))
            except Exception as e:
                log("linklist: URLhaus left out: %s" % str(e).replace(key, "<key>"))
    if extra and os.path.exists(extra):
        for category, kind, value in parse_extra(extra):
            add("extra %s %s" % (category, kind), category, kind, [value])

    blobs = {c: b"".join(struct.pack("<Q", f) for f in sorted(sets[c])) for c in CATEGORIES}
    list_id = hashlib.sha256(b"".join(blobs[c] + b"|" for c in CATEGORIES)).hexdigest()[:16]
    os.makedirs(out_dir, exist_ok=True)
    base = os.path.join(out_dir, PREFIX + list_id)
    for c in CATEGORIES:
        path = "%s.%s" % (base, c)
        if not os.path.exists(path):
            with open(path + ".part", "wb") as f:
                f.write(blobs[c])
            os.replace(path + ".part", path)
    stats.update(id=list_id, built=int(time.time()), **{c: len(sets[c]) for c in CATEGORIES})
    with open(base + ".json", "w") as f:
        json.dump(stats, f, indent=1)
    os.utime(base + ".json")
    for old in [i for i in available(out_dir) if i != list_id][max(keep - 1, 0):]:
        for path in glob.glob(os.path.join(out_dir, PREFIX + old + ".*")):
            os.unlink(path)
    return list_id


def available(out_dir=DEFAULT_OUT):
    """Ids of the indexes kept here, newest first."""
    paths = glob.glob(os.path.join(out_dir, PREFIX + "*.json"))
    paths.sort(key=os.path.getmtime, reverse=True)
    return [os.path.basename(p)[len(PREFIX):-len(".json")] for p in paths]


def load(out_dir=DEFAULT_OUT, list_id=None):
    """(id, {category: [fingerprints]}) of the newest index (or the given one), or None."""
    ids = available(out_dir)
    if list_id is None:
        if not ids:
            return None
        list_id = ids[0]
    out = {}
    for c in CATEGORIES:
        with open(os.path.join(out_dir, "%s%s.%s" % (PREFIX, list_id, c)), "rb") as f:
            raw = f.read()
        out[c] = [struct.unpack_from("<Q", raw, i)[0] for i in range(0, len(raw), 8)]
    return list_id, out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--out", default=DEFAULT_OUT)
    b.add_argument("--extra", default="/etc/mpc-check/extra-links.txt")
    b.add_argument("--urlhaus-key", default="/etc/mpc-check/urlhaus.key")
    b.add_argument("--no-download", action="store_true")
    b.add_argument("--keep", type=int, default=3)
    s = sub.add_parser("stats")
    s.add_argument("--out", default=DEFAULT_OUT)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        list_id = build(args.out, args.extra, args.urlhaus_key, not args.no_download, args.keep,
                        log=lambda m: print(m, file=sys.stderr))
        with open(os.path.join(args.out, PREFIX + list_id + ".json")) as f:
            info = json.load(f)
        print("linklist %s: %d malware, %d phishing entries" % (list_id, info["malware"], info["phishing"]))
        return 0
    for list_id in available(args.out):
        with open(os.path.join(args.out, PREFIX + list_id + ".json")) as f:
            print(f.read().replace("\n", " "))
    return 0


if __name__ == "__main__":
    sys.exit(main())
