#!/usr/bin/env python3
import argparse
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

import dns.resolver
import dns.reversename
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

__version__ = "1.0.0"

USE_COLOR = sys.stderr.isatty() and not os.environ.get("NO_COLOR")
HOST_RE = re.compile(r"^(?!-)[A-Za-z0-9_-]{1,63}(?<!-)(\.[A-Za-z0-9_-]{1,63})+$")

_config = {"nameservers": None, "timeout": 3.0}
_local = threading.local()


def paint(code):
    return f"\033[{code}m" if USE_COLOR else ""


BOLD, DIM, RED, GREEN, YELLOW, CYAN, MAGENTA, RESET = (
    paint(c) for c in ("1", "2", "31", "32", "33", "36", "35", "0")
)


def banner():
    print(
        f"\n  {BOLD}ipFlip{RESET} {DIM}v{__version__}{RESET}\n"
        f"  {DIM}scope ips to in-scope domains · github.com/robotshell{RESET}\n",
        file=sys.stderr,
    )


def info(msg):
    print(f"{CYAN}[*]{RESET} {msg}", file=sys.stderr)


def good(msg):
    print(f"{GREEN}[+]{RESET} {msg}", file=sys.stderr)


def warn(msg):
    print(f"{YELLOW}[!]{RESET} {msg}", file=sys.stderr)


def fail(msg):
    print(f"{RED}[x]{RESET} {msg}", file=sys.stderr)
    sys.exit(1)


def resolver():
    r = getattr(_local, "resolver", None)
    if r is None:
        r = dns.resolver.Resolver(configure=_config["nameservers"] is None)
        if _config["nameservers"]:
            r.nameservers = _config["nameservers"]
        r.timeout = _config["timeout"]
        r.lifetime = _config["timeout"]
        _local.resolver = r
    return r


def clean_host(name):
    name = name.strip().strip(".").lower()
    if name.startswith("*."):
        name = name[2:]
    if not name or not HOST_RE.match(name):
        return None
    try:
        ipaddress.ip_address(name)
        return None
    except ValueError:
        return name


def expand_targets(entries):
    ips = []
    seen = set()
    for entry in entries:
        entry = entry.strip()
        if not entry:
            continue
        try:
            if "/" in entry:
                for ip in ipaddress.ip_network(entry, strict=False).hosts():
                    key = str(ip)
                    if key not in seen:
                        seen.add(key)
                        ips.append(key)
            else:
                ip = str(ipaddress.ip_address(entry))
                if ip not in seen:
                    seen.add(ip)
                    ips.append(ip)
        except ValueError:
            warn(f"skipping invalid target: {entry}")
    return ips


def ptr_names(ip):
    names = set()
    try:
        rev = dns.reversename.from_address(ip)
        for rdata in resolver().resolve(rev, "PTR"):
            host = clean_host(str(rdata))
            if host:
                names.add(host)
    except Exception:
        pass
    return names


def parse_cert(der):
    names = set()
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        for name in san.value.get_values_for_type(x509.DNSName):
            names.add(name)
    except x509.ExtensionNotFound:
        pass
    for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        names.add(attr.value)
    return {h for h in (clean_host(n) for n in names) if h}


def tls_names(ip, port):
    ctx = ssl._create_unverified_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=_config["timeout"]) as sock:
            with ctx.wrap_socket(sock, server_hostname=None) as tls:
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return set()
    if not der:
        return set()
    try:
        return parse_cert(der)
    except ValueError:
        return set()


def gather(ip, tls_ports):
    found = {}
    for host in ptr_names(ip):
        found.setdefault(host, set()).add("ptr")
    for port in tls_ports:
        for host in tls_names(ip, port):
            found.setdefault(host, set()).add(f"tls:{port}")
    return ip, found


def forward_ips(host):
    ips = set()
    for rdtype in ("A", "AAAA"):
        try:
            for rdata in resolver().resolve(host, rdtype):
                ips.add(str(rdata))
        except Exception:
            pass
    return ips


def normalize_input(entry):
    entry = re.sub(r"^https?://", "", entry.strip()).split("/")[0]
    entry = entry.split(":")[0]
    return clean_host(entry)


def load_values(value):
    if os.path.isfile(value):
        with open(value, encoding="utf-8") as fh:
            return [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    return [v.strip() for v in value.split(",") if v.strip()]


def read_domains(value):
    domains = {}
    for raw in load_values(value):
        host = normalize_input(raw)
        if host:
            domains.setdefault(host, set()).add("input")
    return domains


def read_entries(args):
    entries = []
    if args.ip:
        entries.append(args.ip)
    if args.list:
        try:
            with open(args.list, encoding="utf-8") as fh:
                entries += [l.strip() for l in fh if l.strip() and not l.startswith("#")]
        except OSError as e:
            fail(f"can't read {args.list}: {e.strerror}")
    if not entries and not sys.stdin.isatty():
        entries += [l.strip() for l in sys.stdin if l.strip()]
    return entries


def parse_ports(value):
    ports = [int(p) for p in value.split(",") if p.strip().isdigit()]
    return ports or [443]


def parse_args():
    p = argparse.ArgumentParser(
        prog="ipflip",
        description="Discover in-scope domains behind a list of IPs",
        formatter_class=lambda prog: argparse.HelpFormatter(prog, max_help_position=32),
    )
    p.add_argument("-i", "--ip", help="single ip or cidr")
    p.add_argument("-l", "--list", help="file with one ip or cidr per line")
    p.add_argument("-d", "--domains", help="filter mode: a subdomain, a file or a comma list to check against the scope")
    p.add_argument("--tls-ports", type=parse_ports, default=[443, 8443], help="tls ports to read certs from (default 443,8443)")
    p.add_argument("--no-verify", action="store_true", help="don't forward-confirm domains against the scope")
    p.add_argument("-a", "--all", action="store_true", help="also print unconfirmed candidates")
    p.add_argument("-r", "--resolvers", help="comma separated resolvers or a file (default system)")
    p.add_argument("-T", "--threads", type=int, default=100, help="concurrent workers (default 100)")
    p.add_argument("--timeout", type=float, default=3.0, help="dns and tls timeout (default 3)")
    p.add_argument("-o", "--output", help="save domains to a file")
    p.add_argument("--json", help="save full results to a json file")
    p.add_argument("-s", "--silent", action="store_true", help="print only domains")
    p.add_argument("-v", "--version", action="version", version=f"ipFlip {__version__}")
    return p, p.parse_args()


def load_resolvers(value):
    if not value:
        return None
    if os.path.isfile(value):
        with open(value, encoding="utf-8") as fh:
            return [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    return [v.strip() for v in value.split(",") if v.strip()]


def main():
    parser, args = parse_args()
    if not args.silent:
        banner()

    _config["timeout"] = args.timeout
    _config["nameservers"] = load_resolvers(args.resolvers)

    entries = read_entries(args)
    if not entries:
        parser.print_usage(sys.stderr)
        fail("no target given, use -i, -l or pipe them through stdin")

    scope = expand_targets(entries)
    if not scope:
        fail("no valid ip in scope")
    scope_set = set(scope)

    candidates = {}
    if args.domains:
        candidates = read_domains(args.domains)
        if not candidates:
            fail("no valid subdomain to check")
        if not args.silent:
            info(f"{len(scope)} ip(s) in scope, checking {len(candidates)} subdomain(s)")
    else:
        if not args.silent:
            info(f"{len(scope)} ip(s) in scope, gathering candidates")
        try:
            with ThreadPoolExecutor(max_workers=args.threads) as pool:
                futures = [pool.submit(gather, ip, args.tls_ports) for ip in scope]
                for future in as_completed(futures):
                    _, found = future.result()
                    for host, sources in found.items():
                        candidates.setdefault(host, set()).update(sources)
        except KeyboardInterrupt:
            warn("interrupted")
        if not args.silent:
            info(f"{len(candidates)} candidate domain(s), confirming scope")

    results = []
    printed = set()

    def resolve_one(host):
        ips = set() if args.no_verify else forward_ips(host)
        confirmed = args.no_verify or bool(ips & scope_set)
        return host, sorted(ips), confirmed

    try:
        with ThreadPoolExecutor(max_workers=args.threads) as pool:
            futures = [pool.submit(resolve_one, host) for host in candidates]
            for future in as_completed(futures):
                host, ips, confirmed = future.result()
                entry = {
                    "domain": host,
                    "sources": sorted(candidates[host]),
                    "resolved_ips": ips,
                    "in_scope": sorted(set(ips) & scope_set),
                    "confirmed": confirmed,
                }
                results.append(entry)
                if (confirmed or args.all) and host not in printed:
                    printed.add(host)
                    if args.silent or not sys.stdout.isatty():
                        print(host, flush=True)
                    else:
                        target = ", ".join(entry["in_scope"]) or ", ".join(ips)
                        print(f"{host} {DIM}->{RESET} {target}" if target else host, flush=True)
    except KeyboardInterrupt:
        warn("interrupted")

    confirmed = sorted(e["domain"] for e in results if e["confirmed"])
    if not args.silent:
        print(file=sys.stderr)
        good(f"{len(confirmed)} in-scope domain(s) out of {len(results)} candidate(s)")

    if args.output:
        rows = sorted((e for e in results if e["domain"] in printed), key=lambda e: e["domain"])
        lines = []
        for e in rows:
            if args.silent:
                lines.append(e["domain"])
            else:
                target = ", ".join(e["in_scope"]) or ", ".join(e["resolved_ips"])
                lines.append(f"{e['domain']} -> {target}" if target else e["domain"])
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        if not args.silent:
            info(f"saved to {args.output}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(sorted(results, key=lambda e: e["domain"]), fh, indent=2, ensure_ascii=False)
        if not args.silent:
            info(f"results saved to {args.json}")


if __name__ == "__main__":
    main()
