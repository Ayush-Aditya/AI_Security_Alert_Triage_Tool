"""
Generates a reproducible benchmark dataset with ground-truth labels.
Outputs:
  - data/benchmark_alerts.json  (2000 alerts with GT labels)
  - data/dataset_summary.json   (statistics for Chapter 3 table)

Usage:  python scripts/generate_benchmark.py
"""
import random
import json
import os
import sys
from collections import Counter

random.seed(42)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)

SCANNER_TYPE = {
    "semgrep": "SAST", "sonarqube": "SAST", "checkmarx": "SAST",
    "fortify": "SAST", "veracode": "SAST", "bandit": "SAST",
    "trivy": "SCA",  "snyk": "SCA",  "dependabot": "SCA",
    "zap": "DAST", "burp-suite": "DAST",
}
SAST_SCANNERS = [k for k, v in SCANNER_TYPE.items() if v == "SAST"]
SCA_SCANNERS  = [k for k, v in SCANNER_TYPE.items() if v == "SCA"]
DAST_SCANNERS = [k for k, v in SCANNER_TYPE.items() if v == "DAST"]

COMPONENTS = [
    "user-service", "auth-gateway", "payment-api", "order-service",
    "notification-service", "file-upload", "search-api", "admin-panel",
    "reporting-service", "inventory-api", "webhook-handler", "api-gateway",
    "customer-portal", "billing-module", "data-export", "messaging-service",
    "analytics-engine", "config-service", "audit-logger", "cdn-proxy",
]
PARAMS = [
    "user_id", "email", "redirect_url", "file_path", "query", "token",
    "callback", "amount", "role", "session_id", "api_key", "config",
    "template", "filter", "sort_by", "page", "limit", "webhook_url",
    "username", "password", "otp_code", "order_id", "product_id",
]
DEPS = [
    "log4j-core", "jackson-databind", "spring-framework", "commons-collections",
    "lodash", "express", "django", "flask", "requests", "urllib3",
    "pillow", "pyyaml", "xmlsec", "jose4j", "bouncy-castle", "netty",
    "guava", "hibernate-core", "tomcat-embed", "snakeyaml",
]
VERSIONS = ["1.2.3", "2.0.1", "3.4.0", "0.9.8", "4.1.2", "2.3.1", "1.0.0", "5.2.0", "3.1.0", "2.14.1"]

CATEGORY_CWES = {
    "A01:2021-Broken Access Control":    ["CWE-22","CWE-284","CWE-285","CWE-352","CWE-425","CWE-639"],
    "A02:2021-Cryptographic Failures":   ["CWE-319","CWE-321","CWE-326","CWE-327","CWE-328","CWE-330"],
    "A03:2021-Injection":                ["CWE-77","CWE-78","CWE-79","CWE-89","CWE-90","CWE-94","CWE-917"],
    "A04:2021-Insecure Design":          ["CWE-209","CWE-256","CWE-362","CWE-501","CWE-522"],
    "A05:2021-Security Misconfiguration":["CWE-2","CWE-16","CWE-215","CWE-548","CWE-611"],
    "A06:2021-Vulnerable Components":    ["CWE-937","CWE-1035","CWE-1104"],
    "A07:2021-Auth Failures":            ["CWE-255","CWE-259","CWE-287","CWE-288","CWE-384"],
    "A08:2021-Data Integrity Failures":  ["CWE-502","CWE-353","CWE-494","CWE-829"],
    "A09:2021-Logging Failures":         ["CWE-117","CWE-223","CWE-532","CWE-778"],
    "A10:2021-SSRF":                     ["CWE-918","CWE-441"],
}

CATEGORY_SEVERITY_WEIGHTS = {
    "A01:2021-Broken Access Control":     {"critical": 5, "high": 30, "medium": 45, "low": 15, "info": 5},
    "A02:2021-Cryptographic Failures":    {"critical": 10, "high": 25, "medium": 40, "low": 20, "info": 5},
    "A03:2021-Injection":                 {"critical": 15, "high": 40, "medium": 30, "low": 10, "info": 5},
    "A04:2021-Insecure Design":           {"critical": 2, "high": 15, "medium": 55, "low": 20, "info": 8},
    "A05:2021-Security Misconfiguration": {"critical": 2, "high": 10, "medium": 40, "low": 35, "info": 13},
    "A06:2021-Vulnerable Components":     {"critical": 15, "high": 35, "medium": 35, "low": 10, "info": 5},
    "A07:2021-Auth Failures":             {"critical": 8, "high": 30, "medium": 40, "low": 15, "info": 7},
    "A08:2021-Data Integrity Failures":   {"critical": 10, "high": 30, "medium": 40, "low": 15, "info": 5},
    "A09:2021-Logging Failures":          {"critical": 2, "high": 10, "medium": 35, "low": 35, "info": 18},
    "A10:2021-SSRF":                      {"critical": 10, "high": 35, "medium": 35, "low": 15, "info": 5},
}

ALERT_TEMPLATES = {
    "A03:2021-Injection": [
        ("SQL Injection", "CWE-89", [
            "SQL injection vulnerability detected in {component} via unsanitized user input in parameter '{param}'",
            "Potential SQL injection in {component}: query built with string concatenation using '{param}'",
            "Blind SQL injection found in {component}, parameter '{param}' reflects database errors",
            "Second-order SQL injection in {component}: stored '{param}' value used in later query without sanitization",
            "Union-based SQL injection in {component} through '{param}' allows data exfiltration",
            "Time-based blind SQL injection detected in {component} parameter '{param}'",
            "SQL injection in {component}: user-controlled '{param}' passed directly to raw SQL query",
            "Parameterized query not used in {component} for '{param}' — SQL injection risk",
        ]),
        ("XSS", "CWE-79", [
            "Reflected XSS in {component} search endpoint via '{param}' parameter",
            "Stored XSS vulnerability in {component}: user input '{param}' rendered without encoding",
            "DOM-based XSS in {component} through '{param}' — innerHTML assignment without sanitization",
            "Cross-site scripting in {component}: '{param}' value echoed in HTML response unescaped",
            "XSS via SVG upload in {component}: malicious script tag in uploaded '{param}' file",
        ]),
        ("Command Injection", "CWE-78", [
            "OS command injection in {component}: '{param}' value concatenated into shell exec call",
            "Command injection risk in {component} — user-supplied '{param}' passed to subprocess.call()",
            "Remote command execution in {component} via unsanitized '{param}' in system() call",
        ]),
        ("LDAP Injection", "CWE-90", [
            "LDAP injection in {component} through unescaped '{param}' in directory search filter",
            "LDAP query injection in {component}: '{param}' concatenated into LDAP filter string",
        ]),
        ("Code Injection", "CWE-94", [
            "Expression language injection in {component} via template parameter '{param}'",
            "Server-side template injection in {component}: '{param}' evaluated in Jinja2 context",
            "Code injection in {component}: eval() called on user-controlled '{param}'",
        ]),
        ("NoSQL Injection", "CWE-89", [
            "NoSQL injection risk in {component} — user-controlled '{param}' passed to MongoDB query builder",
            "MongoDB injection in {component}: '{param}' used in $where clause without validation",
        ]),
    ],
    "A01:2021-Broken Access Control": [
        ("IDOR", "CWE-639", [
            "Insecure direct object reference in {component}: user can access records by modifying '{param}' ID",
            "IDOR vulnerability in {component}: horizontal privilege escalation via '{param}' parameter",
            "Broken object-level authorization in {component} — any user can access other users' '{param}'",
        ]),
        ("Path Traversal", "CWE-22", [
            "Path traversal in {component} via '{param}' — can read files outside webroot",
            "Directory traversal in {component}: '../' sequences in '{param}' not filtered",
            "Local file inclusion in {component} through '{param}' parameter allows arbitrary file read",
        ]),
        ("Missing Authorization", "CWE-285", [
            "Missing authorization check on {component} endpoint — any authenticated user can invoke",
            "Privilege escalation possible in {component}: role parameter '{param}' is client-controlled",
            "Broken access control in {component}: admin API accessible to regular users",
        ]),
        ("Forced Browsing", "CWE-425", [
            "Forced browsing: {component} admin panel accessible without authentication",
            "Unprotected admin endpoint in {component} discoverable via URL enumeration",
        ]),
        ("CSRF", "CWE-352", [
            "CORS misconfiguration in {component} allows cross-origin requests from any domain",
            "CSRF vulnerability in {component}: state-changing '{param}' endpoint lacks anti-CSRF token",
            "Cross-site request forgery in {component}: no SameSite cookie attribute set",
        ]),
    ],
    "A07:2021-Auth Failures": [
        ("Weak Password Policy", "CWE-255", [
            "Weak password policy in {component}: minimum length set to {num} characters",
            "No password complexity requirements enforced in {component} registration",
            "Password policy in {component} allows common dictionary passwords",
        ]),
        ("Session Fixation", "CWE-384", [
            "Session token in {component} not regenerated after login — session fixation risk",
            "Session fixation vulnerability in {component}: session ID persists across authentication boundary",
        ]),
        ("Credential Stuffing", "CWE-287", [
            "Credential stuffing vector: {component} login has no rate limiting on '{param}'",
            "Brute force possible on {component}: no account lockout after failed attempts",
            "No CAPTCHA on {component} login — automated credential testing possible",
        ]),
        ("Broken MFA", "CWE-288", [
            "Broken MFA implementation in {component} — OTP code '{param}' never expires",
            "MFA bypass in {component}: backup codes not invalidated after use",
        ]),
        ("Plaintext Credentials", "CWE-259", [
            "Plaintext password storage found in {component} user table",
            "Authentication bypass in {component}: default admin credentials still active",
            "Hardcoded credentials in {component} source code: username/password pair exposed",
        ]),
    ],
    "A02:2021-Cryptographic Failures": [
        ("Weak Cipher", "CWE-327", [
            "Weak cipher suite (DES) used in {component} for encrypting '{param}' field",
            "Deprecated cipher algorithm RC4 in use by {component} for data encryption",
            "Insecure encryption: {component} uses ECB mode for AES — patterns preserved",
        ]),
        ("Weak Hash", "CWE-328", [
            "MD5 hash used for password storage in {component} — upgrade to bcrypt/argon2",
            "SHA1 used for integrity verification in {component} — collision attacks feasible",
            "Weak hashing algorithm in {component}: unsalted MD5 for credential storage",
        ]),
        ("Cleartext Transmission", "CWE-319", [
            "Sensitive data transmitted over HTTP in {component} — TLS not enforced",
            "Cleartext transmission of credentials in {component} login endpoint",
            "API key transmitted in URL query string of {component} without HTTPS",
        ]),
        ("Hardcoded Key", "CWE-321", [
            "Hardcoded encryption key found in {component} source code",
            "Hardcoded API secret key in {component} configuration file",
            "Cryptographic key embedded in {component} binary — cannot be rotated",
        ]),
        ("Insecure Random", "CWE-330", [
            "Insecure random number generator used in {component} for session token creation",
            "Predictable random values in {component}: Math.random() used for security token",
        ]),
        ("Unencrypted PII", "CWE-326", [
            "PII field '{param}' stored unencrypted in {component} database",
            "Sensitive customer data in {component} stored without encryption at rest",
        ]),
    ],
    "A05:2021-Security Misconfiguration": [
        ("Verbose Errors", "CWE-215", [
            "Verbose error messages in {component} expose stack traces to end users",
            "Detailed exception information leaked in {component} API error responses",
            "Debug mode enabled in {component} production deployment — full traceback visible",
        ]),
        ("Default Credentials", "CWE-16", [
            "Default credentials active on {component} admin interface",
            "Factory-default password on {component} management console not changed",
        ]),
        ("Directory Listing", "CWE-548", [
            "Directory listing enabled on {component} web server — exposes internal files",
            "Apache directory index active on {component}: file structure exposed",
        ]),
        ("Missing Headers", "CWE-16", [
            "Missing security headers in {component}: no Content-Security-Policy set",
            "X-Powered-By header in {component} reveals framework version information",
            "Missing X-Frame-Options header in {component} — clickjacking possible",
            "HSTS not configured on {component} — downgrade attacks possible",
        ]),
        ("XXE", "CWE-611", [
            "XML External Entity (XXE) injection in {component} XML parser",
            "XXE in {component}: DTD processing enabled on '{param}' upload endpoint",
        ]),
    ],
    "A06:2021-Vulnerable Components": [
        ("Known CVE", "CWE-1035", [
            "Critical CVE-{year}-{cve} in {component} dependency {dep} (version {ver})",
            "High-severity vulnerability in {dep} {ver} used by {component}: CVE-{year}-{cve}",
            "Known vulnerability CVE-{year}-{cve} affects {dep} {ver} in {component}",
        ]),
        ("Outdated Library", "CWE-1104", [
            "Outdated library {dep} {ver} in {component} has {num} known vulnerabilities",
            "End-of-life framework version in {component}: {dep} {ver} no longer maintained",
            "Deprecated version of {dep} in {component}: {ver} — upgrade recommended",
        ]),
        ("Supply Chain", "CWE-937", [
            "Supply chain risk: {dep} in {component} pulled from untrusted registry",
            "Unverified package source for {dep} in {component} dependency tree",
            "Unpatched log4j dependency in {component}: {dep} version {ver}",
        ]),
    ],
    "A10:2021-SSRF": [
        ("SSRF", "CWE-918", [
            "Server-side request forgery in {component}: user-supplied URL '{param}' fetched without validation",
            "SSRF via '{param}' in {component} — internal network 10.x reachable",
            "Cloud metadata endpoint accessible through {component} URL parameter '{param}'",
            "SSRF in {component} PDF generator: '{param}' allows fetching arbitrary URLs",
            "Blind SSRF in {component}: response timing differs for internal vs. external '{param}' targets",
            "SSRF in {component}: '{param}' URL parameter follows redirects to internal services",
        ]),
        ("Unintended Proxy", "CWE-441", [
            "Open redirect in {component} used as SSRF proxy via '{param}' parameter",
            "Unintended proxy behavior in {component}: '{param}' forwards requests to internal hosts",
        ]),
    ],
    "A04:2021-Insecure Design": [
        ("Business Logic Flaw", "CWE-501", [
            "Business logic flaw in {component}: {param} quantity validation missing allows negative values",
            "Insecure design: {component} trusts client-side '{param}' calculation for pricing",
            "Business logic bypass in {component}: discount code '{param}' can be reused unlimited times",
        ]),
        ("Race Condition", "CWE-362", [
            "Race condition in {component} — concurrent requests can double-spend '{param}' balance",
            "TOCTOU race condition in {component}: '{param}' checked then used without locking",
        ]),
        ("Missing Rate Limit", "CWE-522", [
            "Missing rate limiting on {component} password reset flow",
            "No CAPTCHA on {component} registration — automated account creation possible",
            "Rate limit absent on {component} OTP verification — brute force feasible",
        ]),
    ],
    "A08:2021-Data Integrity Failures": [
        ("Insecure Deserialization", "CWE-502", [
            "Insecure deserialization in {component}: Java ObjectInputStream accepts untrusted '{param}'",
            "Deserialization of untrusted YAML in {component} via '{param}' endpoint",
            "Pickle deserialization of user-controlled data in {component} '{param}' handler",
        ]),
        ("Unsigned Artifact", "CWE-494", [
            "CI/CD pipeline in {component} pulls unsigned artifacts from public registry",
            "Missing integrity verification for {component} auto-update mechanism",
            "Unsigned deployment package in {component} CI pipeline — tampering risk",
        ]),
        ("Untrusted Source", "CWE-829", [
            "Third-party script loaded without SRI hash in {component} frontend",
            "CDN resource in {component} loaded without subresource integrity check",
        ]),
    ],
    "A09:2021-Logging Failures": [
        ("Insufficient Logging", "CWE-778", [
            "Insufficient logging in {component}: failed authentication attempts not recorded",
            "Missing audit trail for {component} administrative actions",
            "No alerting configured for {component} — brute force attacks go undetected",
            "Security events in {component} not forwarded to centralized SIEM",
        ]),
        ("Log Injection", "CWE-117", [
            "Log injection vulnerability in {component} — user input '{param}' written unescaped to logs",
            "CRLF injection in {component} log output via '{param}' parameter",
        ]),
        ("Sensitive Data in Logs", "CWE-532", [
            "Sensitive data ('{param}') written to {component} application logs in plaintext",
            "PII leakage: {component} logs contain unmasked '{param}' values",
            "Authentication tokens logged in plaintext by {component} debug logger",
        ]),
    ],
}

CATEGORY_SCANNER_WEIGHTS = {
    "A01:2021-Broken Access Control":     {"SAST": 40, "DAST": 50, "SCA": 10},
    "A02:2021-Cryptographic Failures":    {"SAST": 60, "DAST": 20, "SCA": 20},
    "A03:2021-Injection":                 {"SAST": 50, "DAST": 40, "SCA": 10},
    "A04:2021-Insecure Design":           {"SAST": 70, "DAST": 20, "SCA": 10},
    "A05:2021-Security Misconfiguration": {"SAST": 40, "DAST": 45, "SCA": 15},
    "A06:2021-Vulnerable Components":     {"SAST": 10, "DAST": 5,  "SCA": 85},
    "A07:2021-Auth Failures":             {"SAST": 45, "DAST": 40, "SCA": 15},
    "A08:2021-Data Integrity Failures":   {"SAST": 35, "DAST": 10, "SCA": 55},
    "A09:2021-Logging Failures":          {"SAST": 65, "DAST": 20, "SCA": 15},
    "A10:2021-SSRF":                      {"SAST": 35, "DAST": 55, "SCA": 10},
}

CATEGORY_COUNTS = {
    "A01:2021-Broken Access Control": 300, "A02:2021-Cryptographic Failures": 220,
    "A03:2021-Injection": 320, "A04:2021-Insecure Design": 140,
    "A05:2021-Security Misconfiguration": 200, "A06:2021-Vulnerable Components": 200,
    "A07:2021-Auth Failures": 220, "A08:2021-Data Integrity Failures": 120,
    "A09:2021-Logging Failures": 120, "A10:2021-SSRF": 160,
}


def _pick_scanner(category):
    weights = CATEGORY_SCANNER_WEIGHTS[category]
    stype = random.choices(list(weights.keys()), weights=list(weights.values()), k=1)[0]
    scanners = {"SAST": SAST_SCANNERS, "SCA": SCA_SCANNERS, "DAST": DAST_SCANNERS}
    return random.choice(scanners[stype]), stype


def _pick_severity(category):
    sw = CATEGORY_SEVERITY_WEIGHTS[category]
    return random.choices(list(sw.keys()), weights=list(sw.values()), k=1)[0]


def generate_benchmark(total=2000):
    alerts = []
    alert_id = 1
    cluster_counter = 0

    for category, count in CATEGORY_COUNTS.items():
        pattern_groups = ALERT_TEMPLATES[category]
        n_patterns = len(pattern_groups)
        per_pattern = count // n_patterns
        remainder = count % n_patterns

        for pg_idx, (vuln_pattern, default_cwe, templates) in enumerate(pattern_groups):
            n_alerts = per_pattern + (1 if pg_idx < remainder else 0)
            if n_alerts == 0:
                continue

            n_clusters_for_group = max(1, n_alerts // random.randint(5, 8))
            cluster_assignments = []
            for _ in range(n_clusters_for_group):
                cluster_counter += 1
                cluster_assignments.append(f"gt-{cluster_counter:04d}")

            for i in range(n_alerts):
                cluster_id = cluster_assignments[i % len(cluster_assignments)]
                component = COMPONENTS[hash(cluster_id) % len(COMPONENTS)]
                tmpl = random.choice(templates)
                text = tmpl.format(
                    component=component, param=random.choice(PARAMS),
                    num=random.randint(3, 365), year=random.randint(2021, 2025),
                    cve=random.randint(10000, 50000), dep=random.choice(DEPS),
                    ver=random.choice(VERSIONS),
                )
                scanner, scanner_type = _pick_scanner(category)
                severity = _pick_severity(category)
                alerts.append({
                    "id": f"ALERT-{alert_id:04d}", "raw_text": text,
                    "source": scanner, "scanner_type": scanner_type,
                    "severity": severity, "cwe_id": default_cwe,
                    "owasp_category": category,
                    "ground_truth_cluster": cluster_id,
                    "vulnerability_pattern": vuln_pattern,
                })
                alert_id += 1

    random.shuffle(alerts)
    return alerts


def compute_summary(alerts):
    scanner_types = Counter(a["scanner_type"] for a in alerts)
    severities = Counter(a["severity"] for a in alerts)
    owasp_cats = Counter(a["owasp_category"] for a in alerts)
    gt_clusters = set(a["ground_truth_cluster"] for a in alerts)
    return {
        "total_alerts": len(alerts),
        "scanner_type_distribution": dict(sorted(scanner_types.items())),
        "severity_distribution": {k: severities.get(k, 0) for k in ["critical", "high", "medium", "low", "info"]},
        "owasp_category_distribution": dict(sorted(owasp_cats.items())),
        "total_ground_truth_clusters": len(gt_clusters),
        "avg_alerts_per_cluster": round(len(alerts) / len(gt_clusters), 2),
        "scanner_sources": sorted(set(a["source"] for a in alerts)),
        "cwe_coverage": len(set(a["cwe_id"] for a in alerts)),
        "vulnerability_patterns": sorted(set(a["vulnerability_pattern"] for a in alerts)),
    }


if __name__ == "__main__":
    print("Generating benchmark dataset (N=2000, seed=42) ...")
    alerts = generate_benchmark(2000)
    benchmark_path = os.path.join(DATA_DIR, "benchmark_alerts.json")
    with open(benchmark_path, "w", encoding="utf-8") as f:
        json.dump({"alerts": alerts}, f, indent=2)
    print(f"  -> {benchmark_path}  ({len(alerts)} alerts, {os.path.getsize(benchmark_path):,} bytes)")

    summary = compute_summary(alerts)
    summary_path = os.path.join(DATA_DIR, "dataset_summary.json")
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"  -> {summary_path}")
    print(f"\n  Total alerts:              {summary['total_alerts']}")
    print(f"  Ground-truth clusters:     {summary['total_ground_truth_clusters']}")
    print(f"  Avg alerts/cluster:        {summary['avg_alerts_per_cluster']}")
    print(f"  Scanner types:             {summary['scanner_type_distribution']}")
    print(f"  Severity distribution:     {summary['severity_distribution']}")
    print(f"  CWE coverage:              {summary['cwe_coverage']} unique CWEs")
    print("\n  OWASP category distribution:")
    for cat, cnt in sorted(summary["owasp_category_distribution"].items()):
        print(f"    {cat}: {cnt}")
    print("\nDone.")
