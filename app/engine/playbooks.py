OWASP_PLAYBOOKS = [
    {
        "owasp_category": "A01:2021-Broken Access Control",
        "title": "Broken Access Control Remediation",
        "description": (
            "Access control enforces policy such that users cannot act outside their "
            "intended permissions. Failures typically lead to unauthorized information "
            "disclosure, modification, or destruction of data."
        ),
        "steps": [
            "Implement deny-by-default access control policies at the server side.",
            "Enforce record-level ownership checks rather than trusting user-supplied IDs.",
            "Disable directory listing and remove sensitive metadata from web roots.",
            "Log access control failures and alert administrators on repeated violations.",
            "Rate-limit API and controller access to minimize automated attack impact.",
            "Invalidate session tokens on the server after logout.",
            "Use short-lived JWTs for stateless auth and validate on every request.",
        ],
        "references": [
            "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html",
        ],
    },
    {
        "owasp_category": "A02:2021-Cryptographic Failures",
        "title": "Cryptographic Failures Remediation",
        "description": (
            "Failures related to cryptography which often lead to exposure of sensitive "
            "data. This includes use of weak algorithms, improper key management, and "
            "transmission of data in cleartext."
        ),
        "steps": [
            "Classify data processed or stored by the application and identify sensitive fields.",
            "Encrypt all sensitive data at rest using AES-256 or equivalent.",
            "Enforce TLS 1.2+ for all data in transit; disable older protocols.",
            "Avoid deprecated algorithms (MD5, SHA1, DES, RC4).",
            "Use authenticated encryption (GCM mode) instead of unauthenticated ciphers.",
            "Rotate encryption keys periodically and store them in a dedicated secrets manager.",
            "Disable caching for responses that contain sensitive data.",
        ],
        "references": [
            "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html",
        ],
    },
    {
        "owasp_category": "A03:2021-Injection",
        "title": "Injection Remediation",
        "description": (
            "Injection flaws occur when untrusted data is sent to an interpreter as part "
            "of a command or query. Hostile data can trick the interpreter into executing "
            "unintended commands or accessing data without authorization."
        ),
        "steps": [
            "Use parameterized queries or prepared statements for all database access.",
            "Apply server-side input validation using allow-lists for expected formats.",
            "Escape special characters for any residual dynamic queries.",
            "Use LIMIT and other SQL controls to prevent mass data disclosure on injection.",
            "Employ an ORM, but remain aware of raw query escape hatches.",
            "Run static analysis (SAST) rules targeting injection sinks in CI.",
        ],
        "references": [
            "https://owasp.org/Top10/A03_2021-Injection/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html",
        ],
    },
    {
        "owasp_category": "A04:2021-Insecure Design",
        "title": "Insecure Design Remediation",
        "description": (
            "Insecure design refers to missing or ineffective security controls at the "
            "design phase. It cannot be fixed by a perfect implementation because the "
            "required controls were never created."
        ),
        "steps": [
            "Establish and use a secure development lifecycle with threat modeling.",
            "Create reference architectures with security patterns for common flows.",
            "Integrate abuse-case and misuse-case testing into the requirements phase.",
            "Limit resource consumption by user or service to prevent abuse.",
            "Separate tenant data rigorously in multi-tenant architectures.",
            "Perform design reviews with security champions before implementation starts.",
        ],
        "references": [
            "https://owasp.org/Top10/A04_2021-Insecure_Design/",
        ],
    },
    {
        "owasp_category": "A05:2021-Security Misconfiguration",
        "title": "Security Misconfiguration Remediation",
        "description": (
            "Security misconfiguration is the most commonly seen vulnerability class. "
            "This is a result of insecure default configurations, incomplete or ad-hoc "
            "configurations, or overly permissive cloud storage."
        ),
        "steps": [
            "Implement a repeatable hardening process for deploying locked-down environments.",
            "Strip unused features, frameworks, and components from production.",
            "Review and update configurations as part of the patch management process.",
            "Use segmented application architecture for effective separation between components.",
            "Send security directives to clients via headers (CSP, X-Content-Type-Options, etc.).",
            "Automate verification of configuration effectiveness across all environments.",
        ],
        "references": [
            "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Configuration_Cheat_Sheet.html",
        ],
    },
    {
        "owasp_category": "A06:2021-Vulnerable Components",
        "title": "Vulnerable and Outdated Components Remediation",
        "description": (
            "Applications using components with known vulnerabilities may undermine "
            "defenses and enable a range of attacks. Components run with the same "
            "privileges as the application itself."
        ),
        "steps": [
            "Maintain an inventory of all client-side and server-side component versions.",
            "Continuously monitor sources like CVE and NVD for vulnerabilities.",
            "Subscribe to email alerts for security vulnerabilities in used components.",
            "Only obtain components from official sources over secure links.",
            "Remove unused dependencies, features, components, and documentation.",
            "Pin dependency versions and use lock files to ensure reproducible builds.",
            "Integrate SCA tooling (Dependabot, Snyk, OWASP Dependency-Check) into CI.",
        ],
        "references": [
            "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
        ],
    },
    {
        "owasp_category": "A07:2021-Auth Failures",
        "title": "Identification and Authentication Failures Remediation",
        "description": (
            "Confirmation of the user's identity, authentication, and session management "
            "is critical. There are authentication weaknesses if the application permits "
            "brute force, allows weak passwords, or exposes session identifiers."
        ),
        "steps": [
            "Implement multi-factor authentication to prevent credential stuffing and brute force.",
            "Enforce password complexity and check against the breached-password list.",
            "Harden account registration and credential recovery flows against enumeration.",
            "Limit or increasingly delay failed login attempts; log all failures.",
            "Use a server-side, high-entropy session manager that generates new IDs after login.",
            "Set session idle and absolute timeouts appropriate to the application risk.",
        ],
        "references": [
            "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
        ],
    },
    {
        "owasp_category": "A08:2021-Data Integrity Failures",
        "title": "Software and Data Integrity Failures Remediation",
        "description": (
            "Software and data integrity failures relate to code and infrastructure that "
            "does not protect against integrity violations, including insecure "
            "deserialization and CI/CD pipeline compromises."
        ),
        "steps": [
            "Use digital signatures to verify software or data is from the expected source.",
            "Ensure libraries and dependencies are consumed from trusted repositories.",
            "Implement an SBOM process to track and verify component provenance.",
            "Review CI/CD pipeline configurations for proper segregation and access control.",
            "Avoid sending serialized objects to untrusted clients.",
            "Enforce integrity checks (checksums, signatures) on any serialized data accepted.",
        ],
        "references": [
            "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
        ],
    },
    {
        "owasp_category": "A09:2021-Logging Failures",
        "title": "Security Logging and Monitoring Failures Remediation",
        "description": (
            "Without logging and monitoring, breaches cannot be detected. Insufficient "
            "logging, detection, monitoring, and active response allow attackers to "
            "further attack systems and maintain persistence."
        ),
        "steps": [
            "Log all login, access control, and server-side validation failures with sufficient context.",
            "Ensure logs are generated in a format easily consumed by centralized log management.",
            "Encode log data correctly to prevent injection into logging frameworks.",
            "Establish effective monitoring and alerting so suspicious activities are detected promptly.",
            "Establish or adopt an incident response and recovery plan.",
            "Protect log integrity through append-only storage or similar controls.",
        ],
        "references": [
            "https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html",
        ],
    },
    {
        "owasp_category": "A10:2021-SSRF",
        "title": "Server-Side Request Forgery (SSRF) Remediation",
        "description": (
            "SSRF flaws occur when a web application fetches a remote resource without "
            "validating the user-supplied URL. It allows an attacker to coerce the "
            "application to send crafted requests to unexpected destinations."
        ),
        "steps": [
            "Sanitize and validate all client-supplied input data, especially URLs.",
            "Enforce URL schema, port, and destination allow-lists on the server side.",
            "Disable HTTP redirects in outbound request libraries.",
            "Block access to internal metadata endpoints (169.254.169.254) via network rules.",
            "Segment remote resource access into separate networks with their own firewall rules.",
            "Use deny-by-default firewall policies for outbound traffic from the application.",
        ],
        "references": [
            "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
        ],
    },
]


def get_playbook(owasp_category: str) -> dict | None:
    for pb in OWASP_PLAYBOOKS:
        if pb["owasp_category"] == owasp_category:
            return pb
    return None


def get_all_playbooks() -> list[dict]:
    return OWASP_PLAYBOOKS


def get_playbook_categories() -> list[str]:
    return [pb["owasp_category"] for pb in OWASP_PLAYBOOKS]
