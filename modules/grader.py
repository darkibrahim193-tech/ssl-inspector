"""Security grading engine (A+ to F), inspired by the SSL Labs methodology."""

from __future__ import annotations

from typing import Any, Dict, List

GRADES = ["A+", "A", "A-", "B", "C", "D", "E", "F"]
PROTOCOL_SCORE = {"SSL 2.0": 0, "SSL 3.0": 80, "TLS 1.0": 90, "TLS 1.1": 95,
                  "TLS 1.2": 100, "TLS 1.3": 100}
# finding code -> worst grade allowed while that finding exists
CAPS = {
    "cert_expired": "F", "cert_not_yet_valid": "F", "hostname_mismatch": "F",
    "self_signed": "F", "untrusted_chain": "F", "sig_md5": "F", "sig_sha1": "C",
    "weak_key": "C", "proto_sslv2": "F", "proto_sslv3": "C", "proto_tls10": "B",
    "proto_tls11": "B", "no_tls12": "C", "no_forward_secrecy": "B",
    "cipher_null": "F", "cipher_export": "F", "cipher_anon": "F", "cipher_des": "F",
    "cipher_rc4": "C", "cipher_3des": "B",
}


def _worse(a: str, b: str) -> str:
    return a if GRADES.index(a) >= GRADES.index(b) else b


def _key_score(key: Dict[str, Any]) -> int:
    algo, size = key.get("algorithm"), key.get("size", 0)
    if algo in ("EC", "Ed25519", "Ed448"):
        return 40 if size < 224 else 80 if size < 256 else 90 if size < 384 else 100
    if size < 512:
        return 20
    return 40 if size < 1024 else 80 if size < 2048 else 90 if size < 4096 else 100


def _cipher_score(bits: int) -> int:
    return 0 if bits <= 0 else 20 if bits < 128 else 80 if bits < 256 else 100


def _base_letter(score: float) -> str:
    for limit, letter in ((80, "A"), (65, "B"), (50, "C"), (35, "D"), (20, "E")):
        if score >= limit:
            return letter
    return "F"


def grade_target(findings: List[Dict[str, Any]], cert: Dict[str, Any],
                 protocols: List[Dict[str, Any]], hsts: Dict[str, Any]) -> Dict[str, Any]:
    """Compute the overall grade.

    Score = 30% protocol support + 30% key exchange + 40% cipher strength,
    then capped by individual findings (expired cert, weak protocols, ...).
    A+ requires no caps and strong HSTS; A- means strong TLS but no HSTS.
    """
    supported = [PROTOCOL_SCORE[p["name"]] for p in protocols if p["supported"]]
    if not supported or not cert:
        return {"grade": "N/A", "score": 0, "base_grade": "N/A", "scores": {}, "caps": []}
    proto = (max(supported) + min(supported)) / 2
    key = _key_score(cert["key"])
    bits = [c["bits"] for p in protocols for c in p["ciphers"]]
    ciph = (_cipher_score(max(bits)) + _cipher_score(min(bits))) / 2 if bits else 0
    score = round(0.3 * proto + 0.3 * key + 0.4 * ciph)
    base = grade = _base_letter(score)
    caps = []
    for item in findings:
        cap = CAPS.get(item["code"])
        if item["code"].startswith("vuln_"):
            cap = {"CRITICAL": "F", "WARN": "B"}.get(item["severity"])
        if cap:
            caps.append({"grade": cap, "reason": item["message"]})
            grade = _worse(grade, cap)
    if grade == "A":
        if hsts.get("present") and hsts.get("max_age", 0) >= 15_552_000 and not caps:
            grade = "A+"
        elif not hsts.get("present"):
            grade = "A-"
    return {"grade": grade, "score": score, "base_grade": base,
            "scores": {"protocol": round(proto), "key_exchange": key, "cipher_strength": round(ciph)},
            "caps": caps}
