"""Low-level TLS/SSL record helpers used for protocol and vulnerability probing.

ClientHello messages are crafted by hand so legacy protocols (SSLv2, SSLv3,
TLS 1.0/1.1) and weak ciphers can be tested independently of the local
OpenSSL build.  Nothing here ever completes a handshake or sends payloads
beyond what each individual probe needs.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
from typing import Any, Dict, List, Optional, Sequence, Tuple

NET_ERRORS = (OSError, EOFError)
VERSIONS: List[Tuple[str, int]] = [
    ("SSL 3.0", 0x0300), ("TLS 1.0", 0x0301), ("TLS 1.1", 0x0302),
    ("TLS 1.2", 0x0303), ("TLS 1.3", 0x0304),
]
_SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
             0x0401, 0x0501, 0x0601, 0x0201, 0x0203]
_GROUPS = [0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101, 0x0102]


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _ext(ext_type: int, data: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(data)) + data


def _u16_list(values: Sequence[int]) -> bytes:
    return struct.pack("!H", len(values) * 2) + b"".join(struct.pack("!H", v) for v in values)


def _x25519_public() -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    public = X25519PrivateKey.generate().public_key()
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def record(ctype: int, payload: bytes, version: int = 0x0303) -> bytes:
    """Wrap ``payload`` in a TLS record of type ``ctype``."""
    return struct.pack("!BHH", ctype, version, len(payload)) + payload


def build_client_hello(version: int, suites: Sequence[int], host: Optional[str] = None,
                       tls13: bool = False, heartbeat: bool = False) -> bytes:
    """Build a ClientHello record offering ``suites`` at protocol ``version``.

    Args:
        version: Legacy client version (0x0300 ... 0x0303).
        suites: Cipher suite code points to offer.
        host: Hostname for the SNI extension (skipped for IP addresses).
        tls13: Offer TLS 1.3 only (adds supported_versions and key_share).
        heartbeat: Advertise the heartbeat extension (used by Heartbleed probe).
    """
    exts = b""
    if version > 0x0300 or tls13:
        if host and not _is_ip(host):
            name = host.encode("idna")
            exts += _ext(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name)
        exts += _ext(10, _u16_list(_GROUPS)) + _ext(11, b"\x01\x00")
        exts += _ext(13, _u16_list(_SIG_ALGS))
        if heartbeat:
            exts += _ext(15, b"\x01")
        if tls13:
            exts += _ext(43, b"\x02\x03\x04")
            share = struct.pack("!HH", 0x001D, 32) + _x25519_public()
            exts += _ext(51, struct.pack("!H", len(share)) + share)
    body = struct.pack("!H", 0x0303 if tls13 else version) + os.urandom(32) + b"\x00"
    body += _u16_list(suites) + b"\x01\x00"
    if exts:
        body += struct.pack("!H", len(exts)) + exts
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return record(0x16, handshake, 0x0300 if version == 0x0300 else 0x0301)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise EOFError("connection closed")
        buf += chunk
    return buf


def read_record(sock: socket.socket) -> Tuple[int, int, bytes]:
    """Read one TLS record; returns (content_type, version, payload)."""
    ctype, version, length = struct.unpack("!BHH", _recv_exact(sock, 5))
    return ctype, version, _recv_exact(sock, length)


def read_handshake(sock: socket.socket, stop_types: Sequence[int] = (2,)
                   ) -> Tuple[List[Tuple[int, bytes]], Optional[int]]:
    """Collect handshake messages until one of ``stop_types`` is seen.

    Returns:
        (messages, alert) where ``alert`` is None on success, the TLS alert
        description if the server sent one, or -1 on a network error/timeout.
    """
    msgs: List[Tuple[int, bytes]] = []
    buf = b""
    try:
        while True:
            ctype, _, payload = read_record(sock)
            if ctype == 21:
                return msgs, payload[1] if len(payload) > 1 else 0
            if ctype != 22:
                continue
            buf += payload
            while len(buf) >= 4:
                size = int.from_bytes(buf[1:4], "big")
                if len(buf) < 4 + size:
                    break
                msgs.append((buf[0], buf[4:4 + size]))
                buf = buf[4 + size:]
            if any(t in stop_types for t, _ in msgs):
                return msgs, None
    except (NET_ERRORS + (struct.error,)):
        return msgs, -1


def parse_server_hello(body: bytes) -> Dict[str, int]:
    """Extract negotiated version and cipher from a ServerHello body."""
    version = struct.unpack("!H", body[:2])[0]
    pos = 34 + 1 + body[34]
    cipher = struct.unpack("!H", body[pos:pos + 2])[0]
    pos += 3
    if len(body) >= pos + 2:
        end = pos + 2 + struct.unpack("!H", body[pos:pos + 2])[0]
        pos += 2
        while pos + 4 <= end:
            etype, elen = struct.unpack("!HH", body[pos:pos + 4])
            if etype == 43 and elen == 2:
                version = struct.unpack("!H", body[pos + 4:pos + 6])[0]
            pos += 4 + elen
    return {"version": version, "cipher": cipher}


def probe_hello(host: str, port: int, version: int, suites: Sequence[int],
                timeout: float = 8.0, tls13: bool = False) -> Dict[str, Any]:
    """Send a ClientHello and report what the server answered.

    Returns a dict with ``connected``, ``ok`` (ServerHello received),
    ``version``, ``cipher``, ``alert`` and ``error`` keys.
    """
    result: Dict[str, Any] = {"connected": False, "ok": False, "version": None,
                              "cipher": None, "alert": None, "error": None}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            result["connected"] = True
            sock.settimeout(timeout)
            sock.sendall(build_client_hello(version, suites, host, tls13))
            msgs, alert = read_handshake(sock, (2,))
    except NET_ERRORS as exc:
        result["error"] = str(exc) or exc.__class__.__name__
        return result
    result["alert"] = alert
    for mtype, body in msgs:
        if mtype == 2:
            try:
                result.update(parse_server_hello(body))
                result["ok"] = True
            except (IndexError, struct.error):
                result["error"] = "malformed ServerHello"
    return result


def probe_sslv2(host: str, port: int, timeout: float = 8.0) -> bool:
    """Return True if the server answers an SSLv2 ClientHello with a ServerHello."""
    specs = [0x010080, 0x020080, 0x030080, 0x040080, 0x050080, 0x060040, 0x0700C0]
    spec_bytes = b"".join(s.to_bytes(3, "big") for s in specs)
    challenge = os.urandom(16)
    body = b"\x01" + struct.pack("!HHHH", 0x0002, len(spec_bytes), 0, len(challenge))
    body += spec_bytes + challenge
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(struct.pack("!H", 0x8000 | len(body)) + body)
            data = sock.recv(64)
    except NET_ERRORS:
        return False
    return len(data) > 3 and bool(data[0] & 0x80) and data[2] == 4
