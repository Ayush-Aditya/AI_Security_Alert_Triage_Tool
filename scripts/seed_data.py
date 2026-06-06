"""
Generates synthetic security alert data for development and demo purposes.
Produces ~800 alerts across the OWASP Top 10 categories with realistic
variation in phrasing, severity, and source tooling.
"""
import random
import json
import sys

SOURCES = [
    "sonarqube", "snyk", "checkmarx", "burp-suite", "zap",
    "semgrep", "trivy", "dependabot", "fortify", "veracode",
]

ALERT_TEMPLATES = {
    "A03:2021-Injection": [
        "SQL injection vulnerability detected in {component} via unsanitized user input in parameter '{param}'",
        "Potential SQL injection in {component}: query built with string concatenation using '{param}'",
        "Blind SQL injection found in {component}, parameter '{param}' reflects database errors",
        "NoSQL injection risk in {component} — user-controlled '{param}' passed to MongoDB query builder",
        "OS command injection in {component}: '{param}' value concatenated into shell exec call",
        "LDAP injection in {component} through unescaped '{param}' in directory search filter",
        "Expression language injection in {component} via template parameter '{param}'",
        "HQL injection in {component} — Hibernate query uses unsanitized '{param}'",
    ],
    "A01:2021-Broken Access Control": [
        "Insecure direct object reference in {component}: user can access records by modifying '{param}' ID",
        "Missing authorization check on {component} endpoint — any authenticated user can invoke",
        "Privilege escalation possible in {component}: role parameter '{param}' is client-controlled",
        "Path traversal in {component} via '{param}' — can read files outside webroot",
        "Forced browsing: {component} admin panel accessible without authentication",
        "CORS misconfiguration in {component} allows cross-origin requests from any domain",
        "JWT token in {component} not validated server-side, '{param}' claim is trusted blindly",
    ],
    "A07:2021-Auth Failures": [
        "Weak password policy in {component}: minimum length set to {num} characters",
        "Session token in {component} not regenerated after login — session fixation risk",
        "Credential stuffing vector: {component} login has no rate limiting on '{param}'",
        "Plaintext password storage found in {component} user table",
        "Authentication bypass in {component}: default admin credentials still active",
        "Session cookie in {component} missing Secure and HttpOnly flags",
        "Broken MFA implementation in {component} — OTP code '{param}' never expires",
    ],
    "A02:2021-Cryptographic Failures": [
        "Sensitive data transmitted over HTTP in {component} — TLS not enforced",
        "Weak cipher suite (DES) used in {component} for encrypting '{param}' field",
        "MD5 hash used for password storage in {component} — upgrade to bcrypt/argon2",
        "Hardcoded encryption key found in {component} source code",
        "SSL certificate in {component} expired {num} days ago",
        "Insecure random number generator used in {component} for session token creation",
        "PII field '{param}' stored unencrypted in {component} database",
    ],
    "A05:2021-Security Misconfiguration": [
        "Verbose error messages in {component} expose stack traces to end users",
        "Default credentials active on {component} admin interface",
        "Directory listing enabled on {component} web server — exposes internal files",
        "Missing security headers in {component}: no Content-Security-Policy set",
        "Debug mode enabled in {component} production deployment",
        "Unnecessary HTTP methods (TRACE, OPTIONS) enabled on {component}",
        "X-Powered-By header in {component} reveals framework version information",
    ],
    "A06:2021-Vulnerable Components": [
        "Critical CVE-{year}-{cve} in {component} dependency {dep} (version {ver})",
        "Outdated library {dep} {ver} in {component} has {num} known vulnerabilities",
        "Supply chain risk: {dep} in {component} pulled from untrusted registry",
        "End-of-life framework version in {component}: {dep} {ver} no longer maintained",
        "Known deserialization gadget chain available in {component} via {dep} {ver}",
        "Unpatched log4j dependency in {component}: {dep} version {ver}",
    ],
    "A10:2021-SSRF": [
        "Server-side request forgery in {component}: user-supplied URL '{param}' fetched without validation",
        "SSRF via '{param}' in {component} — internal network 10.x reachable",
        "Cloud metadata endpoint accessible through {component} URL parameter '{param}'",
        "SSRF in {component} PDF generator: '{param}' allows fetching arbitrary URLs",
        "Blind SSRF in {component}: response timing differs for internal vs. external '{param}' targets",
    ],
    "A04:2021-Insecure Design": [
        "Business logic flaw in {component}: {param} quantity validation missing allows negative values",
        "Race condition in {component} — concurrent requests can double-spend '{param}' balance",
        "Missing rate limiting on {component} password reset flow",
        "No CAPTCHA on {component} registration — automated account creation possible",
        "Insecure design: {component} trusts client-side '{param}' calculation for pricing",
    ],
    "A08:2021-Data Integrity Failures": [
        "Insecure deserialization in {component}: Java ObjectInputStream accepts untrusted '{param}'",
        "CI/CD pipeline in {component} pulls unsigned artifacts from public registry",
        "Missing integrity verification for {component} auto-update mechanism",
        "Deserialization of untrusted YAML in {component} via '{param}' endpoint",
        "Unsigned deployment package in {component} CI pipeline — tampering risk",
    ],
    "A09:2021-Logging Failures": [
        "Insufficient logging in {component}: failed authentication attempts not recorded",
        "Sensitive data ('{param}') written to {component} application logs in plaintext",
        "Missing audit trail for {component} administrative actions",
        "Log injection vulnerability in {component} — user input '{param}' written unescaped to logs",
        "No alerting configured for {component} — brute force attacks go undetected",
    ],
}

COMPONENTS = [
    "user-service", "auth-gateway", "payment-api", "order-service",
    "notification-service", "file-upload", "search-api", "admin-panel",
    "reporting-service", "inventory-api", "webhook-handler", "api-gateway",
    "customer-portal", "billing-module", "data-export",
]

PARAMS = [
    "user_id", "email", "redirect_url", "file_path", "query", "token",
    "callback", "amount", "role", "session_id", "api_key", "config",
    "template", "filter", "sort_by", "page", "limit", "webhook_url",
]

DEPS = [
    "log4j-core", "jackson-databind", "spring-framework", "commons-collections",
    "lodash", "express", "django", "flask", "requests", "urllib3",
    "pillow", "pyyaml", "xmlsec", "jose4j", "bouncy-castle",
]

VERSIONS = ["1.2.3", "2.0.1", "3.4.0", "0.9.8", "4.1.2", "2.3.1", "1.0.0", "5.2.0"]


def generate_alert_text(category, template):
    return template.format(
        component=random.choice(COMPONENTS),
        param=random.choice(PARAMS),
        num=random.randint(3, 365),
        year=random.randint(2021, 2025),
        cve=random.randint(10000, 50000),
        dep=random.choice(DEPS),
        ver=random.choice(VERSIONS),
    )


def generate_alerts(count=800):
    categories = list(ALERT_TEMPLATES.keys())
    weights = [15, 12, 12, 10, 12, 10, 8, 7, 7, 7]

    alerts = []
    for _ in range(count):
        cat = random.choices(categories, weights=weights, k=1)[0]
        template = random.choice(ALERT_TEMPLATES[cat])
        text = generate_alert_text(cat, template)
        source = random.choice(SOURCES)
        alerts.append({"raw_text": text, "source": source})

    return alerts


if __name__ == "__main__":
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 800
    data = generate_alerts(count)
    print(json.dumps({"alerts": data}, indent=2))
