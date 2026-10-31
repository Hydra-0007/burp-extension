package com.owasphelper.model;

/**
 * The kinds of risk this extension reports, each mapped to its category in both OWASP Top 10 editions.
 * Checks pick a constant here; the code shown to the user ("A02:2025" or "A05:2021") depends on the
 * edition chosen in the dashboard. The background and remediation text fits both editions.
 */
public enum OwaspCategory {
    BROKEN_ACCESS_CONTROL(
            "A01:2025", "Broken Access Control",
            "A01:2021", "Broken Access Control",
            "<p>Access control enforces that users can only act within their intended permissions. "
                    + "Failures let attackers reach other users' data or functions, escalate privileges, "
                    + "or bypass authorization checks (for example via IDOR or permissive CORS).</p>",
            "<p>Enforce access control server-side with a default-deny model, verify object ownership on every "
                    + "request, and restrict cross-origin access to an explicit allow-list of trusted origins.</p>"),

    SECURITY_MISCONFIGURATION(
            "A02:2025", "Security Misconfiguration",
            "A05:2021", "Security Misconfiguration",
            "<p>Security misconfiguration covers insecure defaults, incomplete hardening, unnecessary features "
                    + "such as directory listings, and missing security headers anywhere in the stack.</p>",
            "<p>Apply a repeatable hardening process, remove unused features and default content, and set "
                    + "defensive security headers.</p>"),

    SUPPLY_CHAIN_FAILURES(
            "A03:2025", "Software Supply Chain Failures",
            "A06:2021", "Vulnerable and Outdated Components",
            "<p>Applications often run servers, frameworks and libraries with known vulnerabilities. Version "
                    + "banners and framework fingerprints help attackers match the target to public exploits.</p>",
            "<p>Maintain a component inventory, patch promptly, remove version banners that aid fingerprinting, "
                    + "and monitor advisories for the technologies in use.</p>"),

    CRYPTOGRAPHIC_FAILURES(
            "A04:2025", "Cryptographic Failures",
            "A02:2021", "Cryptographic Failures",
            "<p>Cryptographic failures (formerly Sensitive Data Exposure) involve weak or missing protection of "
                    + "data in transit and at rest, allowing interception or disclosure of sensitive information.</p>",
            "<p>Enforce TLS everywhere with HSTS, protect cookies with the Secure, HttpOnly and SameSite attributes, "
                    + "and use strong, current algorithms and key management.</p>"),

    INJECTION(
            "A05:2025", "Injection",
            "A03:2021", "Injection",
            "<p>Injection occurs when untrusted input is interpreted as code or commands by an interpreter "
                    + "(SQL, OS, LDAP and others), or reflected into a response without encoding, leading to data "
                    + "theft, tampering or code execution.</p>",
            "<p>Use parameterised queries / prepared statements, apply context-aware output encoding, and validate "
                    + "input against strict allow-lists.</p>"),

    AUTHENTICATION_FAILURES(
            "A07:2025", "Authentication Failures",
            "A07:2021", "Identification and Authentication Failures",
            "<p>Authentication failures include weak session management and the exposure of session identifiers "
                    + "or credentials, for example by placing them in URLs.</p>",
            "<p>Use secure, server-managed sessions transported in hardened cookies, and never carry session tokens "
                    + "or credentials in the URL or query string.</p>"),

    /** Verbose errors: OWASP 2025 created a category for them; in 2021 they counted as misconfiguration. */
    EXCEPTIONAL_CONDITIONS(
            "A10:2025", "Mishandling of Exceptional Conditions",
            "A05:2021", "Security Misconfiguration",
            "<p>Applications that don't handle errors safely show stack traces or detailed error messages. These "
                    + "reveal internal paths, frameworks and logic, and often point to code that mishandles "
                    + "unexpected input.</p>",
            "<p>Return generic error pages in production, log full details server-side only, and make sure a "
                    + "failure leaves the application in a safe state.</p>");

    private final String code2025;
    private final String title2025;
    private final String code2021;
    private final String title2021;
    private final String background;
    private final String remediationBackground;

    OwaspCategory(String code2025, String title2025, String code2021, String title2021,
                  String background, String remediationBackground) {
        this.code2025 = code2025;
        this.title2025 = title2025;
        this.code2021 = code2021;
        this.title2021 = title2021;
        this.background = background;
        this.remediationBackground = remediationBackground;
    }

    /** e.g. "A02:2025". */
    public String code(OwaspEdition edition) {
        return edition == OwaspEdition.OWASP_2021 ? code2021 : code2025;
    }

    /** e.g. "Security Misconfiguration". */
    public String title(OwaspEdition edition) {
        return edition == OwaspEdition.OWASP_2021 ? title2021 : title2025;
    }

    /** e.g. "A02:2025 - Security Misconfiguration". */
    public String label(OwaspEdition edition) {
        return code(edition) + " - " + title(edition);
    }

    /** Prefixes an issue name with the OWASP code, e.g. "[A02:2025] Missing CSP header". */
    public String issueName(OwaspEdition edition, String specific) {
        return "[" + code(edition) + "] " + specific;
    }

    public String background() {
        return background;
    }

    public String remediationBackground() {
        return remediationBackground;
    }
}
