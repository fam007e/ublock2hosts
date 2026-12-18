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
import math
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
DOMAIN_COUNT_RE = re.compile(r"^# Domains:\s*(\d+)\s*$")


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


def resolve_blocks(block: set, allow: set, custom_block: set, custom_allow: set) -> set:
    source_blocks = {d for d in block if not covered_by(d, allow | custom_allow)}
    custom_blocks = {d for d in custom_block if not covered_by(d, custom_allow)}
    return source_blocks | custom_blocks


def extract_hosts_domains(text: str) -> set:
    domains = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "!")):
            continue

        line = line.split("#", 1)[0].strip()
        if not line:
            continue

        m = HOSTS_LINE_RE.match(line)
        if m:
            domain = m.group(1).lower()
        else:
            # Also accept a bare hostname in an exclude list.
            domain = line.lower()

        if valid_domain(domain):
            domains.add(domain)
    return domains


def read_domain_count(path: Path):
    if not path.is_file():
        return None
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            match = DOMAIN_COUNT_RE.match(line.rstrip("\r\n"))
            if match:
                return int(match.group(1))
    return None


def domain_drop_percent(current: int, previous: int):
    if previous <= 0 or current >= previous:
        return None
    return (previous - current) / previous * 100


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default="sources.txt")
    ap.add_argument("--excludes", default="excludes.txt",
                    help="hosts lists you already use in AdAway; their domains are skipped")
    ap.add_argument("--out", default="hosts.txt")
    ap.add_argument("--no-third-party", action="store_true")
    ap.add_argument(
        "--max-drop",
        type=float,
        default=10,
        metavar="PERCENT",
        help="maximum allowed domain-count decrease from the existing output (default: 10%%)",
    )
    args = ap.parse_args()
    if not math.isfinite(args.max_drop) or not 0 <= args.max_drop <= 100:
        ap.error("--max-drop must be a finite percentage between 0 and 100")

    output_path = ROOT / args.out
    sources_path = ROOT / args.sources
    excludes_path = ROOT / args.excludes
    block, allow = set(), set()
    used = []
    failures = []

    if not sources_path.is_file():
        print(f"WARN: failed {args.sources}: file not found", file=sys.stderr)
        failures.append(args.sources)

    if not excludes_path.is_file():
        print(f"WARN: failed {args.excludes}: file not found", file=sys.stderr)
        exclude_sources = []
    else:
        exclude_sources = read_list(excludes_path)

    for src in read_list(ROOT / args.sources):
        try:
            b, a = parse_filters(fetch(src), not args.no_third_party)
        except Exception as e:
            print(f"WARN: failed {src}: {e}", file=sys.stderr)
            failures.append(src)
            continue
        if not b and not a:
            print(f"ERROR: {src} yielded no rules", file=sys.stderr)
            failures.append(src)
            continue
        print(f"{src}: +{len(b)} block, +{len(a)} allow", file=sys.stderr)
        block |= b
        allow |= a
        used.append(src)

    # Your own rules
    custom_block = {d.lower() for d in read_list(ROOT / "custom/block.txt") if valid_domain(d.lower())}
    custom_allow = {d.lower() for d in read_list(ROOT / "custom/allow.txt") if valid_domain(d.lower())}
    # uBO exceptions unblock a domain and its subdomains. Custom blocks win uBO
    # exceptions, but custom allow rules always win both kinds of block rules.
    block = resolve_blocks(block, allow, custom_block, custom_allow)

    # Drop what your other AdAway sources already cover (keeps this file small).
    existing = set()
    exclude_loaded = 0
    exclude_failures = 0
    for src in exclude_sources:
        try:
            domains = extract_hosts_domains(fetch(src))
        except Exception as e:
            print(f"WARN: failed exclude {src}: {e}", file=sys.stderr)
            exclude_failures += 1
        else:
            exclude_loaded += 1
            existing |= domains
    print(
        f"Exclude feeds: {exclude_loaded}/{len(exclude_sources)} fetched; "
        f"{exclude_failures} failed; {len(existing)} unique domains parsed",
        file=sys.stderr,
    )
    if existing:
        before = len(block)
        block = {d for d in block if d not in existing or d in custom_block}
        print(f"excluded {before - len(block)} already in your other sources", file=sys.stderr)

    # Never publish a partial file or commit an incomplete replacement.
    if failures:
        print(
            f"ERROR: {len(failures)} source(s) failed; {args.out} was not changed",
            file=sys.stderr,
        )
        return 1
    if not block:
        print(f"ERROR: no domains to write; {args.out} was not changed", file=sys.stderr)
        return 1

    previous_count = read_domain_count(output_path)
    if previous_count is None:
        print(
            f"INFO: no valid '# Domains: N' baseline in {args.out}; "
            "domain-count drop check skipped",
            file=sys.stderr,
        )
    else:
        drop = domain_drop_percent(len(block), previous_count)
        if drop is not None and drop > args.max_drop:
            override = math.ceil(drop * 100) / 100
            print(
                f"ERROR: refusing to replace {args.out}: domain count fell from "
                f"{previous_count} to {len(block)} ({drop:.2f}%), exceeding "
                f"--max-drop {args.max_drop:g}%. Override with --max-drop "
                f"{override:g} or set max_drop in workflow_dispatch.",
                file=sys.stderr,
            )
            return 1
        change = "no decrease" if drop is None else f"{drop:.2f}% decrease"
        print(
            f"INFO: domain-count drop check passed: {previous_count} -> "
            f"{len(block)} ({change}; limit {args.max_drop:g}%)",
            file=sys.stderr,
        )

    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    header = [f"# Generated {now}", f"# Domains: {len(block)}", "# Sources:"]
    header += [f"#   {s}" for s in used] + ["#   custom/block.txt", ""]
    body = [f"0.0.0.0 {d}" for d in sorted(block)]
    output_path.write_text("\n".join(header + body) + "\n")
    print(f"wrote {args.out}: {len(block)} domains", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
