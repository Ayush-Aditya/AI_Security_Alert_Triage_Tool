import logging
import re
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
        # weak crypto
        "md5", "sha1", "weak hash", "weak cipher",
        # credential exposure
        "plaintext password", "plaintext credential",
    ],
    "medium": [
        "cross-site scripting", "xss", "csrf", "cross-site request forgery",
        "open redirect", "session fixation", "clickjacking",
        "insecure direct object", "idor",
        "expired certificate", "expired ssl certificate",
    ],
    "low": [
        "information disclosure", "verbose error", "missing header",
        "missing security header", "cookie without", "http only",
        "secure flag", "version disclosure",
    ],
    "info": [
        "informational", "best practice", "deprecated",
    ],
}

SEVERITY_SCORES = {
    "critical": 5.0,
    "high": 4.0,
    "medium": 3.0,
    "low": 2.0,
    "info": 1.0,
}

_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

# Pre-compile word-boundary regex per keyword to avoid substring false-positives
# (e.g. "rce" must not match "source"). Phrases work because re.escape preserves
# spaces/hyphens and \b only anchors at the outer word characters.
_KEYWORD_REGEX = {
    sev: [re.compile(r"\b" + re.escape(kw) + r"\b") for kw in kws]
    for sev, kws in SEVERITY_KEYWORDS.items()
}

# Additional flexible regex patterns per severity for multi-word phrases that
# may contain intervening tokens (e.g. "hardcoded AWS secret key").
_CRED_TARGETS = r"(?:secret|key|credential|password|api[_-]?key|token)"
_SEVERITY_PATTERNS = {
    "high": [
        # hardcoded <anything up to 3 words> <credential-type>
        re.compile(rf"\bhardcoded\b\s+(?:\w+\s+){{0,3}}\b{_CRED_TARGETS}\b"),
        # exposed / leaked credential phrases
        re.compile(rf"\b(?:exposed|leaked)\b\s+(?:\w+\s+){{0,3}}\b{_CRED_TARGETS}\b"),
    ],
}

OWASP_CATEGORIES = {
    "A01:2021-Broken Access Control": (
        "broken access control unauthorized access privilege escalation "
        "insecure direct object reference idor path traversal forced browsing"
    ),
    "A02:2021-Cryptographic Failures": (
        "cryptographic failure weak encryption plaintext sensitive data "
        "deprecated cipher ssl tls certificate weak hashing md5 sha1 "
        "hardcoded secret hardcoded key hardcoded credential exposed key"
    ),
    "A03:2021-Injection": (
        "sql injection command injection ldap injection xpath injection "
        "os injection code injection expression language nosql injection "
        "cross-site scripting xss reflected xss stored xss dom-based xss "
        "html injection script injection"
    ),
    "A04:2021-Insecure Design": (
        "insecure design threat modeling missing security control "
        "business logic flaw insufficient input validation race condition"
    ),
    "A05:2021-Security Misconfiguration": (
        "security misconfiguration default credentials unnecessary features "
        "missing security headers verbose error messages directory listing "
        "debug mode enabled stack trace exposed"
    ),
    "A06:2021-Vulnerable Components": (
        "vulnerable outdated component known vulnerability cve dependency "
        "library version unpatched software supply chain end-of-life"
    ),
    "A07:2021-Auth Failures": (
        "authentication failure broken authentication credential stuffing "
        "brute force weak password session management session fixation "
        "multi-factor authentication mfa bypass"
    ),
    "A08:2021-Data Integrity Failures": (
        "software data integrity deserialization insecure deserialization "
        "ci cd pipeline unsigned update untrusted source signed artifact"
    ),
    "A09:2021-Logging Failures": (
        "security logging monitoring failure insufficient logging "
        "audit log missing alert detection gap incident response"
    ),
    "A10:2021-SSRF": (
        "server side request forgery ssrf internal network fetch "
        "url manipulation cloud metadata endpoint outbound request"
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
    """
    Score every severity bucket by counting word-boundary keyword matches and
    return the bucket with the most matches. Ties are broken by severity rank
    (higher wins) on the principle that security alerts should err toward
    the more cautious classification.
    """
    lower = text.lower()
    scores: dict[str, int] = {}
    for sev, patterns in _KEYWORD_REGEX.items():
        matches = sum(1 for p in patterns if p.search(lower))
        # add any flexible multi-token patterns for this severity
        for extra in _SEVERITY_PATTERNS.get(sev, ()):
            if extra.search(lower):
                matches += 1
        if matches > 0:
            scores[sev] = matches

    if not scores:
        return "medium", 0.3

    sev, matches = max(scores.items(), key=lambda kv: (kv[1], _SEV_RANK[kv[0]]))
    confidence = min(0.5 + matches * 0.15, 0.98)
    return sev, round(confidence, 3)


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
