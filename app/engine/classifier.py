import logging
import numpy as np
from app.engine.embedder import encode_texts

logger = logging.getLogger(__name__)

SEVERITY_KEYWORDS = {
    "critical": [
        "remote code execution", "rce", "unauthenticated", "privilege escalation",
        "zero-day", "0-day", "root access", "arbitrary code", "pre-auth",
    ],
    "high": [
        "sql injection", "sqli", "authentication bypass", "ssrf",
        "deserialization", "path traversal", "directory traversal",
        "command injection", "xml external entity", "xxe",
    ],
    "medium": [
        "cross-site scripting", "xss", "csrf", "cross-site request forgery",
        "open redirect", "session fixation", "clickjacking",
        "insecure direct object", "idor",
    ],
    "low": [
        "information disclosure", "verbose error", "missing header",
        "cookie without", "http only", "secure flag", "version disclosure",
    ],
    "info": [
        "informational", "best practice", "deprecated", "tls",
        "certificate", "cipher suite",
    ],
}

SEVERITY_SCORES = {
    "critical": 5.0,
    "high": 4.0,
    "medium": 3.0,
    "low": 2.0,
    "info": 1.0,
}

OWASP_CATEGORIES = {
    "A01:2021-Broken Access Control": (
        "broken access control unauthorized access privilege escalation "
        "insecure direct object reference idor path traversal forced browsing"
    ),
    "A02:2021-Cryptographic Failures": (
        "cryptographic failure weak encryption plaintext sensitive data "
        "deprecated cipher ssl tls certificate weak hashing"
    ),
    "A03:2021-Injection": (
        "sql injection command injection ldap injection xpath injection "
        "os injection code injection expression language nosql injection"
    ),
    "A04:2021-Insecure Design": (
        "insecure design threat modeling missing security control "
        "business logic flaw insufficient input validation"
    ),
    "A05:2021-Security Misconfiguration": (
        "security misconfiguration default credentials unnecessary features "
        "missing security headers verbose error messages directory listing"
    ),
    "A06:2021-Vulnerable Components": (
        "vulnerable outdated component known vulnerability cve dependency "
        "library version unpatched software supply chain"
    ),
    "A07:2021-Auth Failures": (
        "authentication failure broken authentication credential stuffing "
        "brute force weak password session management session fixation"
    ),
    "A08:2021-Data Integrity Failures": (
        "software data integrity deserialization insecure deserialization "
        "ci cd pipeline unsigned update untrusted source"
    ),
    "A09:2021-Logging Failures": (
        "security logging monitoring failure insufficient logging "
        "audit log missing alert detection gap incident response"
    ),
    "A10:2021-SSRF": (
        "server side request forgery ssrf internal network fetch "
        "url manipulation cloud metadata endpoint"
    ),
}

_owasp_embeddings = None
_owasp_keys = None


def _get_owasp_embeddings():
    global _owasp_embeddings, _owasp_keys
    if _owasp_embeddings is None:
        _owasp_keys = list(OWASP_CATEGORIES.keys())
        descriptions = list(OWASP_CATEGORIES.values())
        _owasp_embeddings = encode_texts(descriptions)
    return _owasp_keys, _owasp_embeddings


def classify_severity(text: str) -> tuple[str, float]:
    lower = text.lower()
    for sev in ["critical", "high", "medium", "low", "info"]:
        keywords = SEVERITY_KEYWORDS[sev]
        matches = sum(1 for kw in keywords if kw in lower)
        if matches >= 1:
            confidence = min(0.5 + matches * 0.15, 0.98)
            return sev, round(confidence, 3)
    return "medium", 0.3


def classify_owasp(embedding: np.ndarray) -> tuple[str, float]:
    keys, owasp_vecs = _get_owasp_embeddings()
    if embedding.ndim == 1:
        embedding = embedding.reshape(1, -1)

    similarities = (embedding @ owasp_vecs.T).flatten()
    best_idx = int(np.argmax(similarities))
    return keys[best_idx], float(round(similarities[best_idx], 4))


def classify_owasp_batch(embeddings: np.ndarray) -> list[tuple[str, float]]:
    keys, owasp_vecs = _get_owasp_embeddings()
    similarities = embeddings @ owasp_vecs.T
    best_indices = np.argmax(similarities, axis=1)
    results = []
    for i, idx in enumerate(best_indices):
        results.append((keys[idx], float(round(similarities[i, idx], 4))))
    return results
