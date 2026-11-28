"""HSTS and HTTP security header checks (performed over HTTPS)."""

from __future__ import annotations

import http.client
import ssl
from typing import Any, Dict

from . import __version__, finding

HSTS_MIN_AGE = 15_552_000  # 180 days
TRACKED = ("strict-transport-security", "content-security-policy", "x-frame-options",
           "x-content-type-options", "referrer-policy", "permissions-policy", "server")


def parse_hsts(value: str) -> Dict[str, Any]:
    """Parse a Strict-Transport-Security header value."""
    info: Dict[str, Any] = {"max_age": 0, "include_subdomains": False, "preload": False}
    for part in value.split(";"):
        token = part.strip().lower()
        if token.startswith("max-age="):
            try:
                info["max_age"] = int(token.split("=", 1)[1].strip('"'))
            except ValueError:
                pass
        elif token == "includesubdomains":
            info["include_subdomains"] = True
        elif token == "preload":
            info["preload"] = True
    return info


def _hsts_finding(headers: Dict[str, str]) -> Dict[str, Any]:
    value = headers.get("strict-transport-security")
    if not value:
        return finding("WARN", "hsts_missing", "HSTS header (Strict-Transport-Security) is missing")
    info = parse_hsts(value)
    if info["max_age"] < HSTS_MIN_AGE:
        return finding("WARN", "hsts_weak",
                       f"HSTS max-age is short ({info['max_age']}s, recommended >= {HSTS_MIN_AGE}s)")
    extra = ", includeSubDomains" if info["include_subdomains"] else ""
    extra += ", preload" if info["preload"] else ""
    return finding("OK", "hsts_ok", f"HSTS enabled (max-age={info['max_age']}{extra})")


def check_headers(host: str, port: int, timeout: float = 8.0) -> Dict[str, Any]:
    """Request ``/`` over HTTPS and evaluate HSTS plus common security headers.

    Never raises; if the port does not speak HTTP the result carries an
    ``error`` and a single informational finding.
    """
    out: Dict[str, Any] = {"status": None, "headers": {}, "hsts": {"present": False},
                           "error": None, "findings": []}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    try:
        authority = host if port == 443 else f"{host}:{port}"
        conn.request("GET", "/", headers={"Host": authority, "Accept": "*/*",
                                          "User-Agent": f"SSL-Inspector/{__version__}",
                                          "Connection": "close"})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        out["status"] = resp.status
    except (OSError, http.client.HTTPException, UnicodeError) as exc:
        out["error"] = str(exc) or exc.__class__.__name__
        out["findings"].append(finding("INFO", "http_unavailable",
                                       f"HTTP header check not possible: {out['error']}"))
        return out
    finally:
        conn.close()
    out["headers"] = {k: headers[k] for k in TRACKED if k in headers}
    if "strict-transport-security" in headers:
        out["hsts"] = {"present": True, **parse_hsts(headers["strict-transport-security"])}
    out["findings"].append(_hsts_finding(headers))
    csp = headers.get("content-security-policy", "").lower()
    checks = {
        "content-security-policy": bool(csp),
        "x-frame-options": "x-frame-options" in headers or "frame-ancestors" in csp,
        "x-content-type-options": headers.get("x-content-type-options", "").lower() == "nosniff",
        "referrer-policy": "referrer-policy" in headers,
    }
    for name, present in checks.items():
        if not present:
            out["findings"].append(finding("INFO", f"header_missing_{name.replace('-', '_')}",
                                           f"Security header missing or weak: {name}"))
    return out
