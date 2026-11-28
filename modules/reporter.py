"""Console (colour), JSON and HTML reporting."""

from __future__ import annotations

import html
import json
import os
import sys
from typing import Any, Dict, List, TextIO

from . import GITHUB_URL, __author__, __tagline__, __version__

BANNER = r"""
 ____   ____   _             ___  _   _  ____   ____   _____   ____  _____   ___   ____
/ ___| / ___| | |           |_ _|| \ | |/ ___| |  _ \ | ____| / ___||_   _| / _ \ |  _ \
\___ \ \___ \ | |     _____  | | |  \| |\___ \ | |_) ||  _|  | |      | |  | | | || |_) |
 ___) | ___) || |___ |_____| | | | |\  | ___) ||  __/ | |___ | |___   | |  | |_| ||  _ <
|____/ |____/ |_____|       |___||_| \_||____/ |_|    |_____| \____|  |_|   \___/ |_| \_\
"""
SEV_COLOR = {"CRITICAL": "1;31", "WARN": "1;33", "OK": "32", "INFO": "36"}
STATUS_COLOR = {"VULNERABLE": "1;31", "WEAK": "1;33", "NOT_VULNERABLE": "32",
                "INCONCLUSIVE": "36", "N/A": "90"}
HTML_GRADE = {"A": "#1fa84f", "B": "#8bc34a", "C": "#f0b429", "D": "#f08a29", "E": "#e5531f",
              "F": "#d32f2f", "N": "#777"}


class Painter:
    """Wrap text in ANSI colours when enabled."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def __call__(self, text: Any, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else str(text)


def colors_enabled(no_color: bool, stream: TextIO = sys.stdout) -> bool:
    """Decide whether ANSI colours should be used for ``stream``."""
    if no_color or "NO_COLOR" in os.environ or not stream.isatty():
        return False
    if os.name == "nt":
        os.system("")  # enables ANSI escape processing on Windows 10+
    return True


def print_banner(paint: Painter, out: TextIO = sys.stdout) -> None:
    """Print the ASCII banner, tagline, version, author and GitHub link."""
    print(paint(BANNER.rstrip("\n"), "1;36"), file=out)
    print(f"\n   {paint(__tagline__, '1;35')}", file=out)
    print(f"   v{__version__}  |  Author: {__author__}  |  GitHub: {paint(GITHUB_URL, '4;34')}\n", file=out)


def _grade_color(grade: str) -> str:
    return {"A": "1;32", "B": "1;33", "C": "1;33"}.get(grade[:1], "1;31")


def _row(paint: Painter, label: str, value: Any) -> str:
    return f"  {paint(f'{label:<14}', '90')}: {value}"


def _yes_no(paint: Painter, value: bool, good: bool) -> str:
    return paint("yes" if value else "no", "32" if value == good else "1;31")


def print_report(result: Dict[str, Any], paint: Painter, out: TextIO = sys.stdout) -> None:
    """Print the human-readable report for one scanned target."""
    grade = result["grade"]
    g = grade["grade"]
    print(f"{paint('=' * 78, '90')}\n {paint(result['target'], '1;37')}   "
          f"Grade: {paint(g, _grade_color(g))} (score {grade['score']}/100)   "
          f"Status: {paint(result['status'], SEV_COLOR.get(result['status'], '0'))}", file=out)
    print(paint("=" * 78, "90"), file=out)
    cert = result.get("certificate")
    if cert:
        key = cert["key"]
        sans = ", ".join(cert["sans"][:6]) + (f" (+{len(cert['sans']) - 6} more)" if len(cert["sans"]) > 6 else "")
        left = cert["days_remaining"]
        left_c = "1;31" if left <= 7 else "1;33" if left <= 30 else "32"
        print(paint("\n Certificate", "1;34"), file=out)
        for label, value in (
                ("Subject", cert["subject"]), ("Common Name", cert["common_name"]),
                ("SANs", sans or "-"), ("Issuer", cert["issuer"]),
                ("Valid from", cert["not_before"][:19]),
                ("Valid until", f"{cert['not_after'][:19]}  ({paint(f'{left} days left', left_c)})"),
                ("Key", f"{key['algorithm']} {key['size']}-bit" + (f" ({key['curve']})" if key["curve"] else "")),
                ("Signature", cert["signature_algorithm"]),
                ("Self-signed", _yes_no(paint, cert["self_signed"], False)),
                ("Trusted", {True: paint("yes", "32"), False: paint("no", "1;31"),
                             None: paint("unknown", "36")}[cert.get("trusted")]),
                ("OCSP", ", ".join(cert["ocsp_urls"]) or "-"),
                ("CRL", ", ".join(cert["crl_urls"]) or "-"),
                ("SHA-256", cert["sha256"])):
            print(_row(paint, label, value), file=out)
        print(paint(f"\n Chain ({cert.get('chain_source', '?')})", "1;34"), file=out)
        for i, c in enumerate(cert.get("chain", [])):
            print(f"  [{i}] {c['role']:<12} {c['subject']}\n      issuer: {c['issuer']}  ({c['key']})", file=out)
    if result.get("protocols"):
        print(paint("\n Protocols", "1;34"), file=out)
        for p in result["protocols"]:
            legacy = p["name"] in ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1")
            state = paint("enabled", "1;31" if legacy else "32") if p["supported"] else paint("disabled", "90")
            weak = [c for c in p["ciphers"] if c["weakness"]]
            note = paint(f"  {len(p['ciphers'])} cipher(s), {len(weak)} weak", "90") if p["supported"] else ""
            print(f"  {p['name']:<9} {state}{note}", file=out)
    if result.get("vulnerabilities"):
        print(paint("\n Vulnerability probes", "1;34"), file=out)
        for v in result["vulnerabilities"]:
            print(f"  {v['name']:<11} {paint(v['status'], STATUS_COLOR[v['status']]):<24} {v['detail']}", file=out)
    http = result.get("http") or {}
    if http.get("headers"):
        print(paint(f"\n HTTP headers (status {http['status']})", "1;34"), file=out)
        for k, v in http["headers"].items():
            print(_row(paint, k, v[:70]), file=out)
    print(paint("\n Findings", "1;34"), file=out)
    order = {"CRITICAL": 0, "WARN": 1, "INFO": 2, "OK": 3}
    for item in sorted(result["findings"], key=lambda x: order[x["severity"]]):
        sev = item["severity"]
        tag = paint("[" + sev + "]", SEV_COLOR[sev])
        print(f"  {tag:<19} {item['message']}", file=out)
    for cap in result["grade"].get("caps", []):
        print(paint(f"  grade capped at {cap['grade']}: {cap['reason']}", "90"), file=out)
    print(file=out)


def print_summary(results: List[Dict[str, Any]], paint: Painter, out: TextIO = sys.stdout) -> None:
    """Print a one-line-per-target summary table (for multi-target scans)."""
    print(paint(" Summary", "1;34"), file=out)
    for r in results:
        g = r["grade"]["grade"]
        print(f"  {r['target']:<40} {paint(f'{g:<4}', _grade_color(g))} "
              f"{paint(r['status'], SEV_COLOR.get(r['status'], '0'))}", file=out)
    print(file=out)


def write_json(path: str, results: List[Dict[str, Any]]) -> None:
    """Write results as JSON to ``path`` (``-`` means stdout)."""
    text = json.dumps({"tool": "SSL-INSPECTOR", "version": __version__, "author": __author__,
                       "results": results}, indent=2, default=str)
    if path == "-":
        print(text)
    else:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")


_CSS = """body{font-family:Segoe UI,Arial,sans-serif;background:#0d1117;color:#c9d1d9;margin:0;padding:24px}
pre.b{color:#58a6ff;font-size:9px;line-height:1.1;overflow-x:auto}h1,h2,h3{color:#e6edf3}a{color:#58a6ff}
table{border-collapse:collapse;width:100%;margin:8px 0 18px}td,th{border:1px solid #30363d;padding:6px 10px;
text-align:left;font-size:13px;word-break:break-word}th{background:#161b22}section{background:#161b22;
border:1px solid #30363d;border-radius:8px;padding:16px;margin-bottom:24px}.g{display:inline-block;
min-width:34px;text-align:center;border-radius:6px;color:#fff;font-weight:700;padding:2px 8px}
.CRITICAL,.VULNERABLE{color:#ff7b72;font-weight:700}.WARN,.WEAK{color:#e3b341;font-weight:700}
.OK,.NOT_VULNERABLE{color:#3fb950}.INFO,.INCONCLUSIVE{color:#79c0ff}"""


def _e(value: Any) -> str:
    return html.escape(str(value))


def _badge(grade: str) -> str:
    return f'<span class="g" style="background:{HTML_GRADE.get(grade[:1], "#777")}">{_e(grade)}</span>'


def _table(headers: List[str], rows: List[List[str]]) -> str:
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def write_html(path: str, results: List[Dict[str, Any]]) -> None:
    """Write a self-contained HTML report to ``path``."""
    parts = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>SSL-INSPECTOR Report</title>"
             f"<meta name='viewport' content='width=device-width,initial-scale=1'><style>{_CSS}</style></head><body>",
             f"<pre class='b'>{_e(BANNER)}</pre><p><b>{_e(__tagline__)}</b> &middot; v{_e(__version__)} &middot; "
             f"{_e(__author__)} &middot; <a href='{_e(GITHUB_URL)}'>{_e(GITHUB_URL)}</a></p>",
             "<h2>Summary</h2>"]
    parts.append(_table(["Target", "Grade", "Status", "Findings"], [
        [_e(r["target"]), _badge(r["grade"]["grade"]), f"<span class='{_e(r['status'])}'>{_e(r['status'])}</span>",
         _e(len(r["findings"]))] for r in results]))
    for r in results:
        parts.append(f"<section><h2>{_e(r['target'])} {_badge(r['grade']['grade'])}</h2>")
        cert = r.get("certificate")
        if cert:
            key = cert["key"]
            rows = [["Subject", cert["subject"]], ["SANs", ", ".join(cert["sans"]) or "-"],
                    ["Issuer", cert["issuer"]], ["Valid", f"{cert['not_before'][:19]} to {cert['not_after'][:19]}"],
                    ["Days remaining", cert["days_remaining"]], ["Key", f"{key['algorithm']} {key['size']}"],
                    ["Signature", cert["signature_algorithm"]], ["Self-signed", cert["self_signed"]],
                    ["Trusted", cert.get("trusted")], ["OCSP", ", ".join(cert["ocsp_urls"]) or "-"],
                    ["CRL", ", ".join(cert["crl_urls"]) or "-"], ["SHA-256", cert["sha256"]]]
            parts.append("<h3>Certificate</h3>" + _table(["Field", "Value"], [[_e(a), _e(b)] for a, b in rows]))
            parts.append("<h3>Chain</h3>" + _table(["#", "Role", "Subject", "Issuer"], [
                [_e(i), _e(c["role"]), _e(c["subject"]), _e(c["issuer"])]
                for i, c in enumerate(cert.get("chain", []))]))
        if r.get("protocols"):
            parts.append("<h3>Protocols</h3>" + _table(["Protocol", "Supported", "Ciphers"], [
                [_e(p["name"]), _e("yes" if p["supported"] else "no"),
                 _e(", ".join(c["name"] for c in p["ciphers"]) or "-")] for p in r["protocols"]]))
        if r.get("vulnerabilities"):
            parts.append("<h3>Vulnerability probes</h3>" + _table(["Probe", "Status", "Detail"], [
                [_e(v["name"]), f"<span class='{_e(v['status'])}'>{_e(v['status'])}</span>", _e(v["detail"])]
                for v in r["vulnerabilities"]]))
        parts.append("<h3>Findings</h3>" + _table(["Severity", "Message"], [
            [f"<span class='{_e(f['severity'])}'>{_e(f['severity'])}</span>", _e(f["message"])]
            for f in r["findings"]]))
        parts.append("</section>")
    parts.append("<p><small>Only scan systems you are authorised to test.</small></p></body></html>")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(parts))
