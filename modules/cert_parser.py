"""X.509 certificate parsing and validation."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

from . import finding

UTC = timezone.utc


def _when(cert: x509.Certificate, attr: str) -> datetime:
    value = getattr(cert, attr + "_utc", None)
    return value if value is not None else getattr(cert, attr).replace(tzinfo=UTC)


def _first(name: x509.Name, oid: Any) -> Optional[str]:
    attrs = name.get_attributes_for_oid(oid)
    return str(attrs[0].value) if attrs else None


def _key_info(cert: x509.Certificate) -> Dict[str, Any]:
    try:
        pub = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return {"algorithm": "unknown", "size": 0, "curve": None}
    if isinstance(pub, rsa.RSAPublicKey):
        return {"algorithm": "RSA", "size": pub.key_size, "curve": None}
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return {"algorithm": "EC", "size": pub.curve.key_size, "curve": pub.curve.name}
    if isinstance(pub, dsa.DSAPublicKey):
        return {"algorithm": "DSA", "size": pub.key_size, "curve": None}
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return {"algorithm": "Ed25519", "size": 256, "curve": "ed25519"}
    if isinstance(pub, ed448.Ed448PublicKey):
        return {"algorithm": "Ed448", "size": 448, "curve": "ed448"}
    return {"algorithm": type(pub).__name__, "size": 0, "curve": None}


def _signature(cert: x509.Certificate) -> Tuple[str, Optional[str]]:
    try:
        algo = cert.signature_hash_algorithm
        hash_name = algo.name if algo else None
    except (UnsupportedAlgorithm, ValueError):
        hash_name = None
    oid = cert.signature_algorithm_oid
    return getattr(oid, "_name", oid.dotted_string), hash_name


def is_self_signed(cert: x509.Certificate) -> bool:
    """True if the certificate is issued and signed by its own key."""
    if cert.subject != cert.issuer:
        return False
    try:
        cert.verify_directly_issued_by(cert)
        return True
    except AttributeError:  # cryptography < 40: fall back to name comparison
        return True
    except Exception:  # noqa: BLE001 - any verification failure
        return False


def _extension(cert: x509.Certificate, ext_class: Any) -> Any:
    try:
        return cert.extensions.get_extension_for_class(ext_class).value
    except (x509.ExtensionNotFound, ValueError):
        return None


def _urls(items: Any) -> List[str]:
    return [i.value for i in items if isinstance(i, x509.UniformResourceIdentifier)]


def parse_certificate(der: bytes) -> Dict[str, Any]:
    """Parse a DER certificate into a JSON-friendly dictionary."""
    cert = x509.load_der_x509_certificate(der)
    not_before, not_after = _when(cert, "not_valid_before"), _when(cert, "not_valid_after")
    now = datetime.now(UTC)
    sig_name, sig_hash = _signature(cert)
    san = _extension(cert, x509.SubjectAlternativeName)
    sans = []
    if san is not None:
        sans = list(san.get_values_for_type(x509.DNSName))
        sans += [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    ocsp, issuers, crl = [], [], []
    aia = _extension(cert, x509.AuthorityInformationAccess)
    for desc in aia or []:
        target = ocsp if desc.access_method == AuthorityInformationAccessOID.OCSP else issuers
        target.extend(_urls([desc.access_location]))
    for point in _extension(cert, x509.CRLDistributionPoints) or []:
        crl.extend(_urls(point.full_name or []))
    basic = _extension(cert, x509.BasicConstraints)
    return {
        "subject": cert.subject.rfc4514_string(),
        "common_name": _first(cert.subject, NameOID.COMMON_NAME),
        "sans": sans,
        "issuer": cert.issuer.rfc4514_string(),
        "issuer_cn": _first(cert.issuer, NameOID.COMMON_NAME),
        "serial": format(cert.serial_number, "x"),
        "version": cert.version.name,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": int((not_after - now).total_seconds() // 86400),
        "not_yet_valid": not_before > now,
        "key": _key_info(cert),
        "signature_algorithm": sig_name,
        "signature_hash": sig_hash,
        "self_signed": is_self_signed(cert),
        "is_ca": bool(basic.ca) if basic is not None else False,
        "ocsp_urls": ocsp,
        "crl_urls": crl,
        "ca_issuer_urls": issuers,
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
    }


def parse_chain(chain_der: List[bytes]) -> List[Dict[str, Any]]:
    """Summarise a chain (leaf first) with leaf/intermediate/root roles."""
    summary = []
    for index, der in enumerate(chain_der):
        info = parse_certificate(der)
        role = "leaf" if index == 0 else ("root" if info["self_signed"] else "intermediate")
        key = info["key"]
        summary.append({"role": role, "subject": info["subject"], "issuer": info["issuer"],
                        "not_after": info["not_after"], "key": f"{key['algorithm']} {key['size']}",
                        "signature_algorithm": info["signature_algorithm"],
                        "self_signed": info["self_signed"], "sha256": info["sha256"]})
    return summary


def hostname_matches(host: str, cert: Dict[str, Any]) -> bool:
    """Check ``host`` against the SANs (or CN fallback), honouring wildcards."""
    host = host.lower().rstrip(".")
    cn = cert.get("common_name")
    names = [n.lower() for n in cert["sans"]] or ([cn.lower()] if cn else [])
    try:
        return str(ipaddress.ip_address(host)) in names
    except ValueError:
        pass
    for name in names:
        if name == host:
            return True
        if name.startswith("*.") and name.count(".") == host.count(".") and host.endswith(name[1:]):
            return True
    return False


def analyze_certificate(host: str, cert: Dict[str, Any], trusted: Optional[bool],
                        trust_error: Optional[str]) -> List[Dict[str, Any]]:
    """Turn a parsed certificate into structured findings."""
    out: List[Dict[str, Any]] = []
    days = cert["days_remaining"]
    if cert["not_yet_valid"]:
        out.append(finding("CRITICAL", "cert_not_yet_valid", "Certificate is not valid yet"))
    if days < 0:
        out.append(finding("CRITICAL", "cert_expired", f"Certificate expired {-days} day(s) ago"))
    elif days <= 7:
        out.append(finding("CRITICAL", "cert_expiry", f"Certificate expires in {days} day(s)"))
    elif days <= 30:
        out.append(finding("WARN", "cert_expiry", f"Certificate expires in {days} day(s)"))
    else:
        out.append(finding("OK", "cert_validity", f"Certificate valid for {days} more day(s)"))
    algo, size = cert["key"]["algorithm"], cert["key"]["size"]
    if (algo in ("RSA", "DSA") and size < 2048) or (algo == "EC" and size < 224):
        out.append(finding("CRITICAL", "weak_key", f"Weak public key: {algo} {size}-bit"))
    else:
        out.append(finding("OK", "key_strength", f"Public key: {algo} {size}-bit"))
    sig_hash = cert["signature_hash"]
    if sig_hash in ("md5", "sha1"):
        out.append(finding("CRITICAL", f"sig_{sig_hash}",
                           f"Weak signature algorithm: {cert['signature_algorithm']}"))
    else:
        out.append(finding("OK", "sig_ok", f"Signature algorithm: {cert['signature_algorithm']}"))
    if cert["self_signed"]:
        out.append(finding("CRITICAL", "self_signed", "Certificate is self-signed"))
    if not hostname_matches(host, cert):
        out.append(finding("CRITICAL", "hostname_mismatch",
                           f"Certificate does not match hostname '{host}'"))
    if trusted is False and not cert["self_signed"] and days >= 0:
        hint = " (chain may be incomplete)" if "issuer" in (trust_error or "") else ""
        out.append(finding("CRITICAL", "untrusted_chain",
                           f"Certificate chain not trusted: {trust_error}{hint}"))
    elif trusted is None:
        out.append(finding("INFO", "trust_unknown", "Trust validation could not be performed"))
    if not cert["ocsp_urls"]:
        out.append(finding("INFO", "no_ocsp", "No OCSP responder URL in certificate"))
    if not cert["crl_urls"]:
        out.append(finding("INFO", "no_crl", "No CRL distribution point in certificate"))
    return out
