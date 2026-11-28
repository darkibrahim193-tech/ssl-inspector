"""Certificate retrieval: SNI-aware TLS fetch, trust validation, chain building."""

from __future__ import annotations

import socket
import ssl
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import AuthorityInformationAccessOID

MAX_AIA_BYTES = 200_000


def _insecure_context() -> ssl.SSLContext:
    """Context that accepts any certificate and any protocol OpenSSL allows."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except (ssl.SSLError, ValueError, AttributeError):
        pass
    return ctx


def _to_der(cert: Any) -> Optional[bytes]:
    if isinstance(cert, bytes):
        return cert
    try:
        return ssl.PEM_cert_to_DER_cert(cert.public_bytes())
    except Exception:  # noqa: BLE001 - interpreter-specific cert objects
        return None


def _handshake_chain(tls: ssl.SSLSocket) -> List[bytes]:
    """Return the peer chain from the handshake (Python 3.10+), else empty."""
    getter = getattr(tls, "get_unverified_chain", None) or getattr(
        getattr(tls, "_sslobj", None), "get_unverified_chain", None)
    if getter is None:
        return []
    try:
        return [d for d in (_to_der(c) for c in getter()) if d]
    except Exception:  # noqa: BLE001
        return []


def fetch_certificate(host: str, port: int, timeout: float = 8.0) -> Dict[str, Any]:
    """Connect with SNI and return the leaf certificate (DER) and handshake info.

    Never raises: failures are reported through the ``error`` and
    ``network_error`` keys of the returned dict.
    """
    out: Dict[str, Any] = {"der": None, "chain_der": [], "tls_version": None,
                           "cipher": None, "error": None, "network_error": False}
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with _insecure_context().wrap_socket(raw, server_hostname=host) as tls:
                out["der"] = tls.getpeercert(binary_form=True)
                out["tls_version"] = tls.version()
                cipher = tls.cipher()
                out["cipher"] = cipher[0] if cipher else None
                out["chain_der"] = _handshake_chain(tls)
    except ssl.SSLError as exc:
        out["error"] = f"TLS handshake failed: {exc.reason or exc}"
    except (OSError, UnicodeError) as exc:
        out["error"] = f"Connection failed: {exc}"
        out["network_error"] = True
    return out


def check_trust(host: str, port: int, timeout: float = 8.0) -> Tuple[Optional[bool], Optional[str]]:
    """Validate the certificate against the system CA store and hostname.

    Returns:
        (trusted, reason): ``trusted`` is None when the check itself failed.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host):
                return True, None
    except ssl.SSLCertVerificationError as exc:
        return False, exc.verify_message or str(exc)
    except (ssl.SSLError, OSError, UnicodeError) as exc:
        return None, str(exc)


def _download_issuer(url: str, timeout: float) -> Optional[x509.Certificate]:
    if not url.lower().startswith(("http://", "https://")):
        return None
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310
            data = resp.read(MAX_AIA_BYTES)
    except (OSError, ValueError):
        return None
    for loader in (x509.load_der_x509_certificate, x509.load_pem_x509_certificate):
        try:
            return loader(data)
        except ValueError:
            continue
    return None


def _issuer_url(cert: x509.Certificate) -> Optional[str]:
    try:
        aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except (x509.ExtensionNotFound, ValueError):
        return None
    for desc in aia:
        if desc.access_method == AuthorityInformationAccessOID.CA_ISSUERS:
            return desc.access_location.value
    return None


def build_chain(leaf_der: bytes, handshake_chain: List[bytes],
                timeout: float = 8.0) -> Tuple[List[bytes], str]:
    """Return (chain_der, source) with the leaf first.

    Uses the chain presented in the handshake when available; otherwise
    follows the ``CA Issuers`` AIA URLs embedded in the certificates.
    """
    if len(handshake_chain) > 1:
        return handshake_chain, "handshake"
    chain = [leaf_der]
    current = x509.load_der_x509_certificate(leaf_der)
    source = "leaf-only"
    for _ in range(4):
        if current.subject == current.issuer:
            break
        url = _issuer_url(current)
        issuer = _download_issuer(url, timeout) if url else None
        if issuer is None:
            break
        chain.append(issuer.public_bytes(Encoding.DER))
        current, source = issuer, "aia"
    return chain, source
