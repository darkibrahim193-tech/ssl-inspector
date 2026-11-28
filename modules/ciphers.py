"""Cipher suite catalogue (IANA code points) and weakness classification."""

from __future__ import annotations

from typing import Dict, List, Tuple

# (code point, IANA name without the TLS_ prefix, effective key bits)
CIPHERS: List[Tuple[int, str, int]] = [
    (0x1301, "TLS_AES_128_GCM_SHA256", 128),
    (0x1302, "TLS_AES_256_GCM_SHA384", 256),
    (0x1303, "TLS_CHACHA20_POLY1305_SHA256", 256),
    (0xC02B, "ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 128),
    (0xC02C, "ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 256),
    (0xC02F, "ECDHE_RSA_WITH_AES_128_GCM_SHA256", 128),
    (0xC030, "ECDHE_RSA_WITH_AES_256_GCM_SHA384", 256),
    (0xCCA8, "ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 256),
    (0xCCA9, "ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 256),
    (0x009E, "DHE_RSA_WITH_AES_128_GCM_SHA256", 128),
    (0x009F, "DHE_RSA_WITH_AES_256_GCM_SHA384", 256),
    (0xCCAA, "DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 256),
    (0xC023, "ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 128),
    (0xC024, "ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", 256),
    (0xC027, "ECDHE_RSA_WITH_AES_128_CBC_SHA256", 128),
    (0xC028, "ECDHE_RSA_WITH_AES_256_CBC_SHA384", 256),
    (0xC009, "ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 128),
    (0xC00A, "ECDHE_ECDSA_WITH_AES_256_CBC_SHA", 256),
    (0xC013, "ECDHE_RSA_WITH_AES_128_CBC_SHA", 128),
    (0xC014, "ECDHE_RSA_WITH_AES_256_CBC_SHA", 256),
    (0x0067, "DHE_RSA_WITH_AES_128_CBC_SHA256", 128),
    (0x006B, "DHE_RSA_WITH_AES_256_CBC_SHA256", 256),
    (0x0033, "DHE_RSA_WITH_AES_128_CBC_SHA", 128),
    (0x0039, "DHE_RSA_WITH_AES_256_CBC_SHA", 256),
    (0x009C, "RSA_WITH_AES_128_GCM_SHA256", 128),
    (0x009D, "RSA_WITH_AES_256_GCM_SHA384", 256),
    (0x003C, "RSA_WITH_AES_128_CBC_SHA256", 128),
    (0x003D, "RSA_WITH_AES_256_CBC_SHA256", 256),
    (0x002F, "RSA_WITH_AES_128_CBC_SHA", 128),
    (0x0035, "RSA_WITH_AES_256_CBC_SHA", 256),
    # --- weak / legacy suites -------------------------------------------
    (0x0000, "NULL_WITH_NULL_NULL", 0),
    (0x0001, "RSA_WITH_NULL_MD5", 0),
    (0x0002, "RSA_WITH_NULL_SHA", 0),
    (0x003B, "RSA_WITH_NULL_SHA256", 0),
    (0xC006, "ECDHE_ECDSA_WITH_NULL_SHA", 0),
    (0xC010, "ECDHE_RSA_WITH_NULL_SHA", 0),
    (0x0003, "RSA_EXPORT_WITH_RC4_40_MD5", 40),
    (0x0006, "RSA_EXPORT_WITH_RC2_CBC_40_MD5", 40),
    (0x0008, "RSA_EXPORT_WITH_DES40_CBC_SHA", 40),
    (0x0011, "DHE_DSS_EXPORT_WITH_DES40_CBC_SHA", 40),
    (0x0014, "DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", 40),
    (0x0017, "DH_anon_EXPORT_WITH_RC4_40_MD5", 40),
    (0x0019, "DH_anon_EXPORT_WITH_DES40_CBC_SHA", 40),
    (0x0004, "RSA_WITH_RC4_128_MD5", 128),
    (0x0005, "RSA_WITH_RC4_128_SHA", 128),
    (0xC007, "ECDHE_ECDSA_WITH_RC4_128_SHA", 128),
    (0xC011, "ECDHE_RSA_WITH_RC4_128_SHA", 128),
    (0x0009, "RSA_WITH_DES_CBC_SHA", 56),
    (0x0012, "DHE_DSS_WITH_DES_CBC_SHA", 56),
    (0x0015, "DHE_RSA_WITH_DES_CBC_SHA", 56),
    (0x000A, "RSA_WITH_3DES_EDE_CBC_SHA", 112),
    (0x0016, "DHE_RSA_WITH_3DES_EDE_CBC_SHA", 112),
    (0xC008, "ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", 112),
    (0xC012, "ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", 112),
    (0x0018, "DH_anon_WITH_RC4_128_MD5", 128),
    (0x001B, "DH_anon_WITH_3DES_EDE_CBC_SHA", 112),
    (0x0034, "DH_anon_WITH_AES_128_CBC_SHA", 128),
    (0x003A, "DH_anon_WITH_AES_256_CBC_SHA", 256),
    (0xC018, "ECDH_anon_WITH_AES_128_CBC_SHA", 128),
    (0xC019, "ECDH_anon_WITH_AES_256_CBC_SHA", 256),
]

NAMES: Dict[int, str] = {code: name for code, name, _ in CIPHERS}
BITS: Dict[int, int] = {code: bits for code, _, bits in CIPHERS}
TLS13_SUITES: List[int] = [0x1301, 0x1302, 0x1303]


def weakness(name: str) -> str:
    """Classify a cipher suite name: NULL, EXPORT, ANON, RC4, DES, 3DES or ''."""
    upper = name.upper()
    for tag, token in (("EXPORT", "EXPORT"), ("NULL", "NULL"), ("ANON", "ANON"),
                       ("RC4", "RC4"), ("3DES", "3DES"), ("DES", "WITH_DES")):
        if token in upper:
            return tag
    return ""


def cipher_name(code: int) -> str:
    """Return the IANA-style name for ``code`` (hex string if unknown)."""
    return NAMES.get(code, f"0x{code:04X}")


def is_forward_secret(code: int) -> bool:
    """True if the suite provides forward secrecy (ECDHE/DHE or TLS 1.3)."""
    return code in TLS13_SUITES or "DHE" in cipher_name(code)


LEGACY_SUITES: List[int] = [c for c in NAMES if c not in TLS13_SUITES]
WEAK_SUITES: List[int] = [c for c in LEGACY_SUITES if weakness(NAMES[c])]
CBC_SUITES: List[int] = [c for c in LEGACY_SUITES if "CBC" in NAMES[c]]
RSA_KX_SUITES: List[int] = [0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035]
EXPORT_RSA_SUITES: List[int] = [0x0003, 0x0006, 0x0008]
EXPORT_DHE_SUITES: List[int] = [0x0011, 0x0014, 0x0017, 0x0019]
DHE_SUITES: List[int] = [c for c in LEGACY_SUITES
                         if NAMES[c].startswith("DHE_") and not weakness(NAMES[c])]
