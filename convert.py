#!/usr/bin/env python3
"""
Convert uBlock Origin / Adblock Plus filter lists into a hosts file for AdAway.

Only network rules that block a WHOLE domain are kept. Cosmetic rules (##),
scriptlets, path/URL rules, and context-dependent rules ($domain=, $redirect,
$removeparam, ...) cannot be enforced by a hosts file and are dropped.

Usage:
    python convert.py                      # uses sources.txt, custom/, excludes.txt
    python convert.py --no-third-party     # skip $third-party rules (less overblocking)
"""
import argparse
import datetime as dt
import ipaddress
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).parent

# Options that still mean "block this whole domain" at DNS level.
SAFE_OPTIONS = {"important", "all", "document", "doc", "popup", "1p", "first-party"}
THIRD_PARTY_OPTIONS = {"third-party", "3p"}

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$"
)
# ||domain^   ||domain^|   ||domain^$opts   ||domain$opts
NET_RULE_RE = re.compile(r"^(@@)?\|\|([^\^/$|*]+)(?:\^\|?|\|)?(?:\$(.*))?$")
HOSTS_LINE_RE = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1|::1?|::)\s+(\S+)")


def fetch(src: str) -> str:
    if src.startswith(("http://", "https://")):
        req = urllib.request.Request(src, headers={"User-Agent": "ublock2hosts/1.0"})
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read().decode("utf-8", "replace")
    return (ROOT / src).read_text(encoding="utf-8", errors="replace")


def valid_domain(d: str) -> bool:
    if not DOMAIN_RE.match(d):
        return False
    try:
        ipaddress.ip_address(d)
        return False
    except ValueError:
        return True


def parse_filters(text: str, allow_third_party: bool):
    block, allow = set(), set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "![#" or "#" in line[1:] and "##" in line:
            continue
        if any(m in line for m in ("##", "#@#", "#?#", "#$#", "#%#")):
            continue  # cosmetic / scriptlet

        m = HOSTS_LINE_RE.match(line)
        if m:
            d = m.group(1).lower()
            if valid_domain(d):
                block.add(d)
            continue

        m = NET_RULE_RE.match(line)
        if m:
            is_exception, domain, opts = m.groups()
            domain = domain.lower().rstrip(".")
            if not valid_domain(domain):
                continue
            optset = {o.strip().lower() for o in opts.split(",")} if opts else set()
            if is_exception:
                # Only whole-domain exceptions matter for a hosts file.
                if not optset or optset <= SAFE_OPTIONS | THIRD_PARTY_OPTIONS:
                    allow.add(domain)
                continue
            allowed_opts = SAFE_OPTIONS | (THIRD_PARTY_OPTIONS if allow_third_party else set())
            if optset <= allowed_opts:
                block.add(domain)
            continue

        # Plain hostname lines (uBO accepts these as block rules)
        d = line.lower()
        if valid_domain(d):
            block.add(d)
    return block, allow


def read_list(path: Path):
    if not path.exists():
        return []
    return [l.split("#", 1)[0].strip() for l in path.read_text().splitlines()
            if l.split("#", 1)[0].strip()]


def covered_by(domain: str, parents: set) -> bool:
    parts = domain.split(".")
    return any(".".join(parts[i:]) in parents for i in range(len(parts)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default="sources.txt")
    ap.add_argument("--excludes", default="excludes.txt",
                    help="hosts lists you already use in AdAway; their domains are skipped")
    ap.add_argument("--out", default="hosts.txt")
    ap.add_argument("--no-third-party", action="store_true")
    args = ap.parse_args()

    block, allow = set(), set()
    used = []
    for src in read_list(ROOT / args.sources):
        try:
            b, a = parse_filters(fetch(src), not args.no_third_party)
        except Exception as e:
            print(f"WARN: failed {src}: {e}", file=sys.stderr)
            continue
        print(f"{src}: +{len(b)} block, +{len(a)} allow", file=sys.stderr)
        block |= b
        allow |= a
        used.append(src)

    # Your own rules
    custom_block = {d.lower() for d in read_list(ROOT / "custom/block.txt") if valid_domain(d.lower())}
    custom_allow = {d.lower() for d in read_list(ROOT / "custom/allow.txt") if valid_domain(d.lower())}
    allow |= custom_allow

    # uBO exceptions unblock the domain and its subdomains; custom block wins over them.
    block = {d for d in block if not covered_by(d, allow)} | (custom_block - custom_allow)

    # Drop what your other AdAway sources already cover (keeps this file small).
    existing = set()
    for src in read_list(ROOT / args.excludes):
        try:
            for line in fetch(src).splitlines():
                m = HOSTS_LINE_RE.match(line.strip())
                if m:
                    existing.add(m.group(1).lower())
        except Exception as e:
            print(f"WARN: failed exclude {src}: {e}", file=sys.stderr)
    if existing:
        before = len(block)
        block = {d for d in block if d not in existing or d in custom_block}
        print(f"excluded {before - len(block)} already in your other sources", file=sys.stderr)

    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    header = [f"# Generated {now}", f"# Domains: {len(block)}", "# Sources:"]
    header += [f"#   {s}" for s in used] + ["#   custom/block.txt", ""]
    body = [f"0.0.0.0 {d}" for d in sorted(block)]
    (ROOT / args.out).write_text("\n".join(header + body) + "\n")
    print(f"wrote {args.out}: {len(block)} domains", file=sys.stderr)


if __name__ == "__main__":
    main()
