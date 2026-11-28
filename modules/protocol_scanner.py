"""TLS protocol version and cipher suite probing."""

from __future__ import annotations

from typing import Any, Dict, List

from . import finding
from .ciphers import (BITS, LEGACY_SUITES, TLS13_SUITES, WEAK_SUITES, cipher_name,
                      is_forward_secret, weakness)
from .tls_raw import VERSIONS, probe_hello, probe_sslv2

PROTOCOL_CODES = {"SSL 2.0": "sslv2", "SSL 3.0": "sslv3", "TLS 1.0": "tls10", "TLS 1.1": "tls11"}
CRITICAL_WEAKNESS = {"NULL", "EXPORT", "RC4", "DES", "ANON"}


def _enumerate(host: str, port: int, version: int, suites: List[int], timeout: float,
               tls13: bool = False, limit: int = 40) -> List[int]:
    """Find accepted suites by repeatedly removing the one the server picks."""
    remaining, found = list(suites), []
    while remaining and len(found) < limit:
        res = probe_hello(host, port, version, remaining, timeout, tls13)
        if not (res["ok"] and res["version"] == version and res["cipher"] in remaining):
            break
        found.append(res["cipher"])
        remaining.remove(res["cipher"])
    return found


def _cipher_entry(code: int) -> Dict[str, Any]:
    name = cipher_name(code)
    return {"id": f"0x{code:04X}", "name": name, "bits": BITS.get(code, 0),
            "weakness": weakness(name), "forward_secrecy": is_forward_secret(code)}


def _scan_one(host: str, port: int, name: str, version: int, timeout: float,
              full: bool) -> Dict[str, Any]:
    entry: Dict[str, Any] = {"name": name, "supported": False, "ciphers": []}
    if name == "SSL 2.0":
        entry["supported"] = probe_sslv2(host, port, timeout)
        return entry
    tls13 = version == 0x0304
    suites = TLS13_SUITES if tls13 else LEGACY_SUITES
    first = probe_hello(host, port, version, suites, timeout, tls13)
    entry["connected"] = first["connected"]
    if not (first["ok"] and first["version"] == version):
        return entry
    entry["supported"] = True
    if tls13 or full:
        codes = _enumerate(host, port, version, suites, timeout, tls13)
    else:
        codes = [first["cipher"]] + _enumerate(host, port, version, WEAK_SUITES, timeout)
    entry["ciphers"] = [_cipher_entry(c) for c in dict.fromkeys(codes)]
    return entry


def _findings(protocols: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    supported = {p["name"] for p in protocols if p["supported"]}
    for name, code in PROTOCOL_CODES.items():
        if name in supported:
            sev = "CRITICAL" if name in ("SSL 2.0", "SSL 3.0") else "WARN"
            out.append(finding(sev, f"proto_{code}", f"Legacy protocol enabled: {name}"))
    if "TLS 1.3" in supported:
        out.append(finding("OK", "tls13", "TLS 1.3 is supported"))
    else:
        out.append(finding("INFO", "no_tls13", "TLS 1.3 is not supported"))
    if not supported & {"TLS 1.2", "TLS 1.3"}:
        out.append(finding("CRITICAL", "no_tls12", "Neither TLS 1.2 nor TLS 1.3 is supported"))
    groups: Dict[str, List[str]] = {}
    for proto in protocols:
        for c in proto["ciphers"]:
            if c["weakness"]:
                groups.setdefault(c["weakness"], []).append(f"{c['name']} [{proto['name']}]")
    for tag, items in sorted(groups.items()):
        sev = "CRITICAL" if tag in CRITICAL_WEAKNESS else "WARN"
        shown = ", ".join(items[:3]) + (f" (+{len(items) - 3} more)" if len(items) > 3 else "")
        out.append(finding(sev, f"cipher_{tag.lower()}", f"Weak {tag} cipher suites accepted: {shown}"))
    ciphers = [c for p in protocols for c in p["ciphers"]]
    if ciphers and not any(c["forward_secrecy"] for c in ciphers):
        out.append(finding("WARN", "no_forward_secrecy", "No forward-secrecy cipher suites offered"))
    return out


def scan_protocols(host: str, port: int, timeout: float = 8.0, full: bool = True) -> Dict[str, Any]:
    """Detect supported protocols (SSL 2.0 - TLS 1.3) and accepted cipher suites.

    Args:
        host: Target hostname or IP.
        port: TCP port.
        timeout: Per-connection timeout in seconds.
        full: Enumerate every accepted suite; when False only the preferred
            suite and weak suites are tested (faster).

    Returns:
        Dict with ``reachable``, ``protocols`` (ordered list) and ``findings``.
    """
    protocols = [_scan_one(host, port, "SSL 2.0", 0x0200, timeout, full)]
    reachable = False
    for name, version in VERSIONS:
        entry = _scan_one(host, port, name, version, timeout, full)
        reachable = reachable or entry.get("connected", False)
        protocols.append(entry)
    reachable = reachable or protocols[0]["supported"]
    if not reachable:
        return {"reachable": False, "protocols": protocols,
                "findings": [finding("CRITICAL", "protocol_scan_failed",
                                     "Could not connect for protocol probing")]}
    return {"reachable": True, "protocols": protocols, "findings": _findings(protocols)}
