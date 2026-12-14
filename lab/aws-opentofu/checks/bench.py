#!/usr/bin/env python3
"""Benchmark of stage 9 (links) between the two relays of a pair, over the real network.

Run on both relays of a pair at about the same time (within a minute), as mpccheck, with the
same arguments, while no mail is being checked (the jobs use the same MP-SPDZ port):

    sudo -u mpccheck python3 /usr/local/lib/mpc-check/bench.py --domain blue.mpc \\
        --sizes 2,16,64,256 --links 1,10,50 --repeat 3 --out /tmp/bench.csv

Each case is a synthetic body of SIZE KB with LINKS links spread through it (both relays make
the same body and shares from --seed; a benchmark, not a secret). Each relay runs its party of
step 1 (find, per 128 KB piece) and step 2 (tags, per batch of 64 links) exactly as mpc-check
does; relay A also times tagging a list of --list-size entries (what it does for each message).
Per case and repeat it records: wall time of each step, MP-SPDZ's own time, the data this relay
sent and the rounds (from MP-SPDZ's log), and the first-time compile time (not counted in the
steps). Results go to --out (CSV) and to the screen; relay B's lines also say whether the
lookups found the one listed link (they should: "hit 1").
"""
import argparse
import csv
import hashlib
import importlib.machinery
import importlib.util
import os
import random
import re
import shutil
import sys
import tempfile
import time


def load_daemon(path):
    loader = importlib.machinery.SourceFileLoader("mpc_check_daemon", path)
    spec = importlib.util.spec_from_loader("mpc_check_daemon", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def synthetic_body(size, links, seed):
    """size bytes of text with `links` links spread evenly; the last one is the listed one."""
    rnd = random.Random(seed)
    words = ["lorem", "ipsum", "dolor", "sit", "amet", "consectetur", "adipiscing", "elit", "sed",
             "do", "eiusmod", "tempor", "incididunt", "ut", "labore", "et", "dolore", "magna", "aliqua"]
    link_texts = [" https://host%d.example-bench.test/path/%d/page.html?id=%d " % (i, i, rnd.randrange(10 ** 6))
                  for i in range(links)]
    if links:
        link_texts[-1] = " https://cdn.listed-bench.test/download/file.exe "
    filler_len = max(0, size - sum(len(t) for t in link_texts))
    filler = []
    total = 0
    while total < filler_len:
        w = rnd.choice(words) + ("\r\n" if rnd.random() < 0.08 else " ")
        filler.append(w)
        total += len(w)
    text = "".join(filler)[:filler_len]
    step = len(text) // (links + 1) if links else 0
    parts, pos = [], 0
    for i in range(links):
        parts.append(text[pos:pos + step])
        parts.append(link_texts[i])
        pos += step
    parts.append(text[pos:])
    return "".join(parts).encode()


def shares(body, seed):
    rnd = random.Random(seed + 1)
    a = bytes(rnd.randrange(256) for _ in body)
    return a, bytes((x - y) % 256 for x, y in zip(body, a))


def spdz_stats(log_path):
    """(seconds, MB sent by this party, rounds) from an MP-SPDZ log."""
    try:
        with open(log_path) as f:
            text = f.read()
    except FileNotFoundError:
        return None, None, None
    t = re.search(r"Time = ([\d.]+) seconds", text)
    d = re.search(r"Data sent = ([\d.]+) MB in ~(\d+) rounds", text)
    return (float(t.group(1)) if t else None, float(d.group(1)) if d else None, int(d.group(2)) if d else None)


def run_case(cm, links, L, mpspdz, party, hosts, rundir, workdir, size_kb, nlinks, seed, list_size, timeout):
    body = synthetic_body(size_kb * 1024, nlinks, seed)
    a, b = shares(body, seed)
    share = (a, b)[party]
    rnd = random.Random(seed + 2)
    keys = [rnd.randrange(L.P61) for _ in range(L.KEYS)]
    row = {"body_kb": size_kb, "links": nlinks, "party": party}

    fps = [rnd.randrange(L.P61) for _ in range(max(list_size - 1, 0))] + [L.fingerprint(b"listed-bench.test")]
    t0 = time.time()
    tags = links.list_tags(keys, fps)
    row["list_tag_s"] = round(time.time() - t0, 2) if party == 0 else ""

    compile_s = 0.0
    find = {"s": 0.0, "spdz_s": 0.0, "mb": 0.0, "rounds": 0, "runs": 0}
    found = None
    for start, n, size in links.chunks(len(share)):
        t0 = time.time()
        name = cm.compile_any(mpspdz, links.FIND, [str(size)], ["links_params.py"])
        compile_s += time.time() - t0
        t0 = time.time()
        out = cm.run_program(mpspdz, party, name, links.find_inputs(share, start, n, size), hosts, workdir, timeout, rundir)
        find["s"] += time.time() - t0
        s, mb, r = spdz_stats(os.path.join(workdir, links.FIND + ".log"))
        find["spdz_s"] += s or 0
        find["mb"] += mb or 0
        find["rounds"] += r or 0
        find["runs"] += 1
        found = links.parse_markers(out, start, found)
    found_links = links.links_from_markers(found or {})

    tag = {"s": 0.0, "spdz_s": 0.0, "mb": 0.0, "rounds": 0, "runs": 0}
    hit = 0
    for batch in links.batches(found_links):
        text, n = links.tag_inputs(party, share, batch, keys)
        t0 = time.time()
        name = cm.compile_any(mpspdz, links.TAG, [str(n)], ["links_params.py"])
        compile_s += time.time() - t0
        t0 = time.time()
        out = cm.run_program(mpspdz, party, name, text, hosts, workdir, timeout, rundir)
        tag["s"] += time.time() - t0
        s, mb, r = spdz_stats(os.path.join(workdir, links.TAG + ".log"))
        tag["spdz_s"] += s or 0
        tag["mb"] += mb or 0
        tag["rounds"] += r or 0
        tag["runs"] += 1
        if party == 1:
            hit |= links.hits(links.parse_tags(out, n), set(tags), set())[0]

    row.update(links_found=len(found_links),
               find_s=round(find["s"], 2), find_spdz_s=round(find["spdz_s"], 2), find_mb=round(find["mb"], 1),
               find_rounds=find["rounds"], find_runs=find["runs"],
               tag_s=round(tag["s"], 2), tag_spdz_s=round(tag["spdz_s"], 2), tag_mb=round(tag["mb"], 1),
               tag_rounds=tag["rounds"], tag_runs=tag["runs"],
               total_s=round(find["s"] + tag["s"], 2), compile_s=round(compile_s, 1),
               hit=hit if party == 1 else "")
    return row


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--domain", required=True, help="the mail domain whose relay pair this is, e.g. blue.mpc")
    ap.add_argument("--config", default="/etc/mpc-check.conf")
    ap.add_argument("--daemon", default="/usr/local/sbin/mpc-check")
    ap.add_argument("--sizes", default="2,16,64,256", help="body sizes in KB")
    ap.add_argument("--links", default="1,10,50", help="numbers of links")
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--list-size", type=int, default=50000, help="entries relay A tags per message")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--timeout", type=float, default=900)
    ap.add_argument("--out", default="/tmp/bench-links.csv")
    args = ap.parse_args(argv)

    mc = load_daemon(args.daemon)
    config = mc.load_config(args.config)
    peer = config.domains.get(args.domain)
    if peer is None:
        sys.exit("bench: no [domain %s] in %s" % (args.domain, args.config))
    cm = mc.checks(config)
    import links
    import links_params as L
    party = 0 if peer["role"] == "A" else 1
    hosts = mc.mpc_hosts(config, peer)
    rundir = os.path.join(config.work, args.domain)
    workdir = tempfile.mkdtemp(prefix="bench-", dir=config.work)
    sizes = [int(x) for x in args.sizes.split(",") if x]
    counts = [int(x) for x in args.links.split(",") if x]
    print("bench: party %d (role %s), hosts %s; %d cases x %d" % (party, peer["role"], hosts, len(sizes) * len(counts), args.repeat))
    rows = []
    try:
        for size_kb in sizes:
            for nlinks in counts:
                for rep in range(args.repeat):
                    seed = int(hashlib.sha256(b"%d-%d-%d-%d" % (args.seed, size_kb, nlinks, rep)).hexdigest()[:8], 16)
                    row = run_case(cm, links, L, config.mpspdz, party, hosts, rundir, workdir,
                                   size_kb, nlinks, seed, args.list_size, args.timeout)
                    row["repeat"] = rep + 1
                    rows.append(row)
                    print("%4d KB %3d links #%d: find %6.2fs (%5.1f MB, %d runs)  tag %6.2fs (%6.1f MB, %d runs)  total %6.2fs%s"
                          % (size_kb, nlinks, rep + 1, row["find_s"], row["find_mb"], row["find_runs"], row["tag_s"],
                             row["tag_mb"], row["tag_runs"], row["total_s"],
                             "  hit %s" % row["hit"] if party == 1 and nlinks else ""), flush=True)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    fields = ["body_kb", "links", "repeat", "party", "links_found", "find_s", "find_spdz_s", "find_mb", "find_rounds",
              "find_runs", "tag_s", "tag_spdz_s", "tag_mb", "tag_rounds", "tag_runs", "total_s", "compile_s",
              "list_tag_s", "hit"]
    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print("bench: results in %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
