package com.owasphelper.model;

/**
 * OWASP Top 10 (2021) categories used by this extension, with human-readable
 * background and remediation text that is attached to every reported issue.
 */
public enum OwaspCategory {
    A01("A01:2021", "Broken Access Control",
            "<p>Access control enforces that users can only act within their intended permissions. "
                    + "Failures let attackers reach other users' data or functions, escalate privileges, "
                    + "or bypass authorization checks (for example via IDOR or permissive CORS).</p>",
            "<p>Enforce access control server-side with a default-deny model, verify object ownership on every "
                    + "request, and restrict cross-origin access to an explicit allow-list of trusted origins.</p>"),

    A02("A02:2021", "Cryptographic Failures",
            "<p>Cryptographic failures (formerly Sensitive Data Exposure) involve weak or missing protection of "
                    + "data in transit and at rest, allowing interception or disclosure of sensitive information.</p>",
            "<p>Enforce TLS everywhere with HSTS, protect cookies with the Secure, HttpOnly and SameSite attributes, "
                    + "and use strong, current algorithms and key management.</p>"),

    A03("A03:2021", "Injection",
            "<p>Injection occurs when untrusted input is interpreted as code or commands by an interpreter "
                    + "(SQL, OS, LDAP and others), or reflected into a response without encoding, leading to data "
                    + "theft, tampering or code execution.</p>",
            "<p>Use parameterised queries / prepared statements, apply context-aware output encoding, and validate "
                    + "input against strict allow-lists.</p>"),

    A05("A05:2021", "Security Misconfiguration",
            "<p>Security misconfiguration covers insecure defaults, incomplete hardening, verbose error messages "
                    + "and missing security headers anywhere in the stack.</p>",
            "<p>Apply a repeatable hardening process, remove unused features, set defensive security headers, and "
                    + "return generic error pages in production.</p>"),

    A06("A06:2021", "Vulnerable and Outdated Components",
            "<p>Vulnerable and outdated components are servers, frameworks or libraries with known vulnerabilities, "
                    + "frequently revealed through version disclosure in headers or banners.</p>",
            "<p>Maintain a component inventory, patch promptly, remove version banners that aid fingerprinting, and "
                    + "monitor advisories for the technologies in use.</p>"),

    A07("A07:2021", "Identification and Authentication Failures",
            "<p>Identification and authentication failures include weak session management and the exposure of "
                    + "session identifiers or credentials, for example by placing them in URLs.</p>",
            "<p>Use secure, server-managed sessions transported in hardened cookies, and never carry session tokens "
                    + "or credentials in the URL or query string.</p>");

    private final String code;
    private final String title;
    private final String background;
    private final String remediationBackground;

    OwaspCategory(String code, String title, String background, String remediationBackground) {
        this.code = code;
        this.title = title;
        this.background = background;
        this.remediationBackground = remediationBackground;
    }

    public String code() {
        return code;
    }

    public String title() {
        return title;
    }

    public String background() {
        return background;
    }

    public String remediationBackground() {
        return remediationBackground;
    }

    /** e.g. "A05:2021 - Security Misconfiguration". */
    public String label() {
        return code + " - " + title;
    }

    /** Prefixes an issue name with the OWASP code, e.g. "[A05:2021] Missing CSP header". */
    public String issueName(String specific) {
        return "[" + code + "] " + specific;
    }
}
