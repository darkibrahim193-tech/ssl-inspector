#!/usr/bin/env python3
"""SSL-INSPECTOR - professional SSL/TLS certificate checker for security researchers.

Exit codes: 0 = all OK, 1 = warnings, 2 = critical findings, 3 = usage error.
"""

from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from modules import GITHUB_URL, __author__, __tagline__, __version__, finding, worst_severity
from modules.cert_fetcher import build_chain, check_trust, fetch_certificate
from modules.cert_parser import analyze_certificate, parse_certificate, parse_chain
from modules.grader import grade_target
from modules.header_checker import check_headers
from modules.protocol_scanner import scan_protocols
from modules.reporter import (Painter, colors_enabled, print_banner, print_report,
                              print_summary, write_html, write_json)
from modules.vuln_checker import run_all, vuln_findings

EXIT_CODES = {"OK": 0, "WARN": 1, "CRITICAL": 2}


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # exit 3 so 2 stays "critical findings"
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: error: {message}\n")


def parse_target(raw: str, default_port: int = 443) -> Tuple[str, int]:
    """Split ``host``, ``host:port``, ``[ipv6]:port`` or a URL into (host, port).

    Raises:
        ValueError: if the host is empty or the port is not 1-65535.
    """
    text = raw.strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split("?", 1)[0].rsplit("@", 1)[-1]
    host, port = text, str(default_port)
    if text.startswith("["):
        end = text.find("]")
        host, rest = text[1:end], text[end + 1:]
        port = rest[1:] if rest.startswith(":") and len(rest) > 1 else port
    elif text.count(":") == 1:
        host, port = text.split(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"invalid target: {raw!r}")
    return host.strip().lower(), int(port)


def load_targets(args: argparse.Namespace) -> List[Tuple[str, int]]:
    """Collect targets from the command line and ``--file`` (deduplicated)."""
    raw: List[str] = list(args.targets)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            raw += [ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
    targets: List[Tuple[str, int]] = []
    for item in raw:
        try:
            target = parse_target(item, args.port)
        except ValueError as exc:
            print(f"[!] skipping {exc}", file=sys.stderr)
            continue
        if target not in targets:
            targets.append(target)
    return targets


def _finish(result: Dict[str, Any]) -> Dict[str, Any]:
    result["status"] = worst_severity(result["findings"])
    return result


def scan_target(host: str, port: int, args: argparse.Namespace) -> Dict[str, Any]:
    """Run every enabled check against one target; never raises."""
    result: Dict[str, Any] = {
        "target": f"{host}:{port}", "host": host, "port": port, "error": None,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "certificate": None, "protocols": [], "vulnerabilities": [], "http": {},
        "findings": [], "grade": {"grade": "N/A", "score": 0, "caps": []}, "status": "OK"}
    findings: List[Dict[str, Any]] = result["findings"]
    try:
        fetched = fetch_certificate(host, port, args.timeout)
        if fetched["error"]:
            result["error"] = fetched["error"]
            code = "connection_failed" if fetched["network_error"] else "cert_unavailable"
            findings.append(finding("CRITICAL", code, fetched["error"]))
            if fetched["network_error"]:
                return _finish(result)
        else:
            cert = parse_certificate(fetched["der"])
            chain, source = build_chain(fetched["der"], fetched["chain_der"], args.timeout)
            trusted, trust_error = check_trust(host, port, args.timeout)
            cert.update(trusted=trusted, trust_error=trust_error, chain=parse_chain(chain),
                        chain_source=source, negotiated=f"{fetched['tls_version']} {fetched['cipher']}")
            result["certificate"] = cert
            findings += analyze_certificate(host, cert, trusted, trust_error)
        scan = scan_protocols(host, port, args.timeout, full=not args.no_ciphers)
        result["protocols"] = scan["protocols"]
        if scan["reachable"]:
            findings += scan["findings"]
        if scan["reachable"] and not args.no_vulns:
            result["vulnerabilities"] = run_all(host, port, args.timeout, fetched["der"])
            findings += vuln_findings(result["vulnerabilities"])
        result["http"] = check_headers(host, port, args.timeout)
        findings += result["http"]["findings"]
        result["grade"] = grade_target(findings, result["certificate"], result["protocols"],
                                       result["http"].get("hsts", {}))
    except Exception as exc:  # noqa: BLE001 - one bad target must not stop the batch
        result["error"] = f"{exc.__class__.__name__}: {exc}"
        findings.append(finding("CRITICAL", "scan_error", f"Unexpected scan error: {result['error']}"))
    return _finish(result)


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line parser."""
    parser = _Parser(
        prog="ssl_inspector.py", formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"SSL-INSPECTOR v{__version__} - {__tagline__}\nGitHub: {GITHUB_URL}",
        epilog=(f"examples:\n  ssl_inspector.py example.com\n  ssl_inspector.py example.com:8443 other.org\n"
                f"  ssl_inspector.py -f domains.txt --json out.json --html report.html\n\n"
                f"exit codes: 0 = OK, 1 = warnings, 2 = critical, 3 = usage error\n"
                f"Author: {__author__} | GitHub: {GITHUB_URL}\n"
                f"Only scan systems you own or are explicitly authorised to test."))
    parser.add_argument("targets", nargs="*", metavar="TARGET", help="domain, host:port or URL")
    parser.add_argument("-f", "--file", help="file with one target per line (# for comments)")
    parser.add_argument("-p", "--port", type=int, default=443, help="default port (default: 443)")
    parser.add_argument("-t", "--timeout", type=float, default=8.0, help="socket timeout in seconds (default: 8)")
    parser.add_argument("-T", "--threads", type=int, default=4, help="parallel targets (default: 4)")
    parser.add_argument("-j", "--json", metavar="FILE", help="write JSON results to FILE ('-' for stdout)")
    parser.add_argument("--html", metavar="FILE", help="write an HTML report to FILE")
    parser.add_argument("--no-vulns", action="store_true", help="skip vulnerability probes")
    parser.add_argument("--no-ciphers", action="store_true", help="faster scan: do not enumerate every cipher")
    parser.add_argument("--no-color", action="store_true", help="disable coloured output")
    parser.add_argument("-q", "--quiet", action="store_true", help="no console report")
    parser.add_argument("-V", "--version", action="version", version=f"SSL-INSPECTOR {__version__}")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point; returns the process exit code."""
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    quiet_json = any(a in ("-j", "--json") for a in argv) and "-" in argv
    paint = Painter(colors_enabled("--no-color" in argv, sys.stderr if quiet_json else sys.stdout))
    if any(a in ("-h", "--help") for a in argv):
        print_banner(paint)
    args = parser.parse_args(argv)
    args.quiet = args.quiet or args.json == "-"
    if not args.targets and not args.file:
        parser.error("provide at least one TARGET or --file")
    try:
        targets = load_targets(args)
    except OSError as exc:
        parser.error(f"cannot read target file: {exc}")
    if not targets:
        parser.error("no valid targets")
    if not args.quiet:
        print_banner(paint)
    print(f"[*] Scanning {len(targets)} target(s)...", file=sys.stderr)
    with ThreadPoolExecutor(max_workers=max(1, min(args.threads, len(targets)))) as pool:
        futures = [pool.submit(scan_target, h, p, args) for h, p in targets]
        results = []
        for future in futures:
            results.append(future.result())
            if not args.quiet:
                print_report(results[-1], paint)
    if not args.quiet and len(results) > 1:
        print_summary(results, paint)
    try:
        if args.json:
            write_json(args.json, results)
        if args.html:
            write_html(args.html, results)
    except OSError as exc:
        print(f"[!] could not write report: {exc}", file=sys.stderr)
    return EXIT_CODES[worst_severity(f for r in results for f in r["findings"])]


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] interrupted", file=sys.stderr)
        sys.exit(130)
