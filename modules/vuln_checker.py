"""Active vulnerability probes: Heartbleed, POODLE, FREAK, Logjam, ROBOT, DROWN.

All probes are non-destructive detection checks (no exploitation, no data is
extracted beyond whether a flaw is indicated).
"""

from __future__ import annotations

import os
import socket
import struct
from typing import Any, Dict, List, Optional

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from . import finding
from .ciphers import (CBC_SUITES, DHE_SUITES, EXPORT_DHE_SUITES, EXPORT_RSA_SUITES,
                      LEGACY_SUITES, RSA_KX_SUITES)
from .tls_raw import (NET_ERRORS, build_client_hello, probe_hello, probe_sslv2,
                      read_handshake, read_record, record)

VULN, SAFE, UNKNOWN, NA, WEAK = "VULNERABLE", "NOT_VULNERABLE", "INCONCLUSIVE", "N/A", "WEAK"


def _result(name: str, status: str, detail: str) -> Dict[str, str]:
    return {"name": name, "status": status, "detail": detail}


def check_heartbleed(host: str, port: int, timeout: float = 8.0) -> Dict[str, str]:
    """CVE-2014-0160: send an oversized heartbeat request and look for a reply."""
    name = "Heartbleed"
    hello = build_client_hello(0x0303, LEGACY_SUITES, host, heartbeat=True)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(hello)
            msgs, alert = read_handshake(sock, (14,))
            if alert is not None or not any(t == 14 for t, _ in msgs):
                return _result(name, NA, "No TLS 1.2 or lower handshake possible")
            sock.sendall(record(24, b"\x01\x40\x00"))
            sock.settimeout(min(timeout, 4.0))
            try:
                while True:
                    ctype, _, payload = read_record(sock)
                    if ctype == 24 and len(payload) > 3:
                        return _result(name, VULN, "Server answered an oversized heartbeat (memory leak)")
                    if ctype == 21:
                        break
            except NET_ERRORS:
                pass
    except NET_ERRORS as exc:
        return _result(name, UNKNOWN, f"Connection failed: {exc}")
    return _result(name, SAFE, "No heartbeat response to malformed request")


def check_poodle(host: str, port: int, timeout: float = 8.0) -> Dict[str, str]:
    """CVE-2014-3566: SSLv3 with CBC cipher suites."""
    res = probe_hello(host, port, 0x0300, CBC_SUITES, timeout)
    if not res["connected"]:
        return _result("POODLE", UNKNOWN, f"Connection failed: {res['error']}")
    if res["ok"] and res["version"] == 0x0300:
        return _result("POODLE", VULN, "SSLv3 enabled with CBC cipher suites")
    return _result("POODLE", SAFE, "SSLv3 with CBC ciphers not accepted")


def check_freak(host: str, port: int, timeout: float = 8.0) -> Dict[str, str]:
    """CVE-2015-0204: server accepts RSA_EXPORT cipher suites."""
    for version in (0x0301, 0x0303):
        res = probe_hello(host, port, version, EXPORT_RSA_SUITES, timeout)
        if not res["connected"]:
            return _result("FREAK", UNKNOWN, f"Connection failed: {res['error']}")
        if res["ok"] and res["cipher"] in EXPORT_RSA_SUITES:
            return _result("FREAK", VULN, "RSA_EXPORT cipher suites accepted")
    return _result("FREAK", SAFE, "RSA_EXPORT cipher suites rejected")


def _dh_prime_bits(host: str, port: int, timeout: float) -> Optional[int]:
    """Negotiate a DHE suite (TLS 1.2) and return the server's DH prime size."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(build_client_hello(0x0303, DHE_SUITES, host))
            msgs, _ = read_handshake(sock, (14,))
    except NET_ERRORS:
        return None
    for mtype, body in msgs:
        if mtype == 12 and len(body) > 2:
            plen = struct.unpack("!H", body[:2])[0]
            return int.from_bytes(body[2:2 + plen], "big").bit_length()
    return None


def check_logjam(host: str, port: int, timeout: float = 8.0) -> Dict[str, str]:
    """CVE-2015-4000: DHE_EXPORT support or weak Diffie-Hellman parameters."""
    for version in (0x0301, 0x0303):
        res = probe_hello(host, port, version, EXPORT_DHE_SUITES, timeout)
        if not res["connected"]:
            return _result("Logjam", UNKNOWN, f"Connection failed: {res['error']}")
        if res["ok"] and res["cipher"] in EXPORT_DHE_SUITES:
            return _result("Logjam", VULN, "DHE_EXPORT cipher suites accepted")
    bits = _dh_prime_bits(host, port, timeout)
    if bits is None:
        return _result("Logjam", SAFE, "No finite-field DHE key exchange offered")
    if bits < 1024:
        return _result("Logjam", VULN, f"Very weak DH parameters ({bits}-bit)")
    if bits < 2048:
        return _result("Logjam", WEAK, f"DH parameters below 2048 bits ({bits}-bit)")
    return _result("Logjam", SAFE, f"DH parameters are {bits}-bit")


def check_drown(host: str, port: int, timeout: float = 8.0) -> Dict[str, str]:
    """CVE-2016-0800: SSLv2 enabled on the server."""
    if probe_sslv2(host, port, timeout):
        return _result("DROWN", VULN, "SSLv2 is enabled (keys may be exposed to DROWN)")
    return _result("DROWN", SAFE, "SSLv2 not supported")


def _rsa_ciphertext(n: int, e: int, variant: str) -> bytes:
    """Build an RSA-encrypted pre-master secret with a deliberate padding variant."""
    k = (n.bit_length() + 7) // 8
    pad = lambda size: bytes(b or 1 for b in os.urandom(size))  # noqa: E731 - non-zero bytes
    tail = os.urandom(46)
    blocks = {
        "valid": b"\x00\x02" + pad(k - 51) + b"\x00\x03\x03" + tail,
        "bad_header": b"\x00\x04" + pad(k - 51) + b"\x00\x03\x03" + tail,
        "no_separator": b"\x00\x02" + pad(k - 2),
        "short_pms": b"\x00\x02" + pad(k - 50) + b"\x00\x03\x03" + tail[:45],
        "wrong_version": b"\x00\x02" + pad(k - 51) + b"\x00\x02\x02" + tail,
    }
    return pow(int.from_bytes(blocks[variant], "big"), e, n).to_bytes(k, "big")


def _robot_trial(host: str, port: int, timeout: float, ciphertext: bytes) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(build_client_hello(0x0303, RSA_KX_SUITES, host))
            msgs, alert = read_handshake(sock, (14,))
            if alert is not None or not any(t == 14 for t, _ in msgs):
                return "handshake_failed"
            cke = struct.pack("!H", len(ciphertext)) + ciphertext
            cke = b"\x10" + len(cke).to_bytes(3, "big") + cke
            sock.sendall(record(22, cke) + record(20, b"\x01") + record(22, os.urandom(40)))
            try:
                ctype, _, payload = read_record(sock)
            except socket.timeout:
                return "timeout"
            except EOFError:
                return "close"
            except OSError:
                return "reset"
            return f"alert:{payload[1]}" if ctype == 21 and len(payload) > 1 else f"record:{ctype}"
    except OSError:
        return "error"


def check_robot(host: str, port: int, timeout: float, leaf_der: Optional[bytes]) -> Dict[str, str]:
    """ROBOT (Bleichenbacher oracle): compare server reactions to bad RSA padding."""
    name = "ROBOT"
    if leaf_der is None:
        return _result(name, NA, "No certificate available")
    pub = x509.load_der_x509_certificate(leaf_der).public_key()
    if not isinstance(pub, rsa.RSAPublicKey):
        return _result(name, NA, "Certificate does not use an RSA key")
    first = probe_hello(host, port, 0x0303, RSA_KX_SUITES, timeout)
    if not (first["ok"] and first["version"] == 0x0303):
        return _result(name, NA, "RSA key exchange not supported (TLS 1.2)")
    numbers = pub.public_numbers()
    wait = min(timeout, 3.0)
    outcomes: Dict[str, List[str]] = {}
    for variant in ("valid", "bad_header", "no_separator", "short_pms", "wrong_version"):
        outcomes[variant] = [_robot_trial(host, port, wait, _rsa_ciphertext(numbers.n, numbers.e, variant))
                             for _ in range(2)]
    flat = [r for runs in outcomes.values() for r in runs]
    if "handshake_failed" in flat or "error" in flat or any(len(set(r)) > 1 for r in outcomes.values()):
        return _result(name, UNKNOWN, "Unstable responses; result inconclusive")
    firsts = {variant: runs[0] for variant, runs in outcomes.items()}
    if len(set(firsts.values())) > 1:
        detail = ", ".join(f"{k}={v}" for k, v in firsts.items())
        return _result(name, VULN, f"Padding oracle indicated: {detail}")
    return _result(name, SAFE, f"Uniform response to invalid padding ({flat[0]})")


def run_all(host: str, port: int, timeout: float = 8.0,
            leaf_der: Optional[bytes] = None) -> List[Dict[str, str]]:
    """Run every probe; a failing probe yields INCONCLUSIVE rather than raising."""
    checks = [("Heartbleed", lambda: check_heartbleed(host, port, timeout)),
              ("POODLE", lambda: check_poodle(host, port, timeout)),
              ("FREAK", lambda: check_freak(host, port, timeout)),
              ("Logjam", lambda: check_logjam(host, port, timeout)),
              ("ROBOT", lambda: check_robot(host, port, timeout, leaf_der)),
              ("DROWN", lambda: check_drown(host, port, timeout))]
    results = []
    for name, func in checks:
        try:
            results.append(func())
        except Exception as exc:  # noqa: BLE001 - probes must never crash a scan
            results.append(_result(name, UNKNOWN, f"Probe error: {exc.__class__.__name__}"))
    return results


def vuln_findings(results: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    """Convert probe results into structured findings."""
    severity = {VULN: "CRITICAL", WEAK: "WARN", UNKNOWN: "INFO", NA: "INFO", SAFE: "OK"}
    return [finding(severity[r["status"]], f"vuln_{r['name'].lower()}",
                    f"{r['name']}: {r['status']} - {r['detail']}", status=r["status"])
            for r in results]
