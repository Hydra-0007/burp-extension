package com.owasphelper.scan.checks;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.owasphelper.model.OwaspCategory;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.scan.Check;
import com.owasphelper.scan.CheckContext;
import com.owasphelper.util.Html;
import com.owasphelper.util.Http;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Supply chain (outdated components): identifies server-side technology disclosed through well-known cookie names. */
public final class TechnologyFingerprintCookieCheck implements Check {

    /** A framework's default cookie name, matched case-insensitively against the whole cookie name. */
    private record Fingerprint(Pattern cookieName, String tech, AuditIssueConfidence confidence) {
    }

    private static final List<Fingerprint> FINGERPRINTS = List.of(
            exact("PHPSESSID", "PHP"),
            exact("JSESSIONID", "Java (JSP/Servlet)"),
            exact("ASP.NET_SessionId", "ASP.NET"),
            // IIS appends random letters to the Classic ASP session cookie, e.g. ASPSESSIONIDQASDCTQS.
            pattern("ASPSESSIONID[A-Z]*", "Classic ASP", AuditIssueConfidence.FIRM),
            exact("CFID", "Adobe ColdFusion"),
            exact("CFTOKEN", "Adobe ColdFusion"),
            exact("laravel_session", "Laravel (PHP)"),
            exact("ci_session", "CodeIgniter (PHP)"),
            exact("symfony", "Symfony (PHP)"),
            // Django's session cookie is the generic "sessionid"; its default CSRF cookie is distinctive.
            pattern("csrftoken", "Django (Python)", AuditIssueConfidence.TENTATIVE),
            // Rails names its session cookie after the application: _<app_name>_session.
            pattern("_[a-z0-9_]+_session", "Ruby on Rails", AuditIssueConfidence.TENTATIVE));

    private static Fingerprint exact(String cookieName, String tech) {
        return new Fingerprint(Pattern.compile(Pattern.quote(cookieName), Pattern.CASE_INSENSITIVE), tech,
                AuditIssueConfidence.FIRM);
    }

    private static Fingerprint pattern(String regex, String tech, AuditIssueConfidence confidence) {
        return new Fingerprint(Pattern.compile(regex, Pattern.CASE_INSENSITIVE), tech, confidence);
    }

    @Override
    public String id() {
        return "tech-fingerprint-cookie";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();

        for (String setCookie : Http.headerValues(ctx.responseHeaders, "Set-Cookie")) {
            if (setCookie == null || setCookie.isBlank()) {
                continue;
            }
            String nameValue = setCookie.split(";", 2)[0].trim();
            int eq = nameValue.indexOf('=');
            String cookieName = eq >= 0 ? nameValue.substring(0, eq).trim() : nameValue;
            Fingerprint fp = match(cookieName);
            if (fp == null) {
                continue;
            }

            findings.add(OwaspFinding.of(OwaspCategory.SUPPLY_CHAIN_FAILURES,
                    "Technology disclosed via cookie name: " + cookieName)
                    .severity(AuditIssueSeverity.INFORMATION)
                    .confidence(fp.confidence())
                    .detail("<p>The cookie <code>" + Html.escape(cookieName) + "</code> indicates the application "
                            + "uses <b>" + Html.escape(fp.tech()) + "</b>. Technology fingerprints help an attacker "
                            + "focus on version-specific vulnerabilities.</p>")
                    .remediation("<p>Rename framework default session cookies to a neutral value to reduce "
                            + "fingerprinting, and keep the underlying component fully patched.</p>")
                    .responseMarkers(Http.markersForIgnoreCase(ctx.responseString, cookieName + "=", 3))
                    .build());
        }

        return findings;
    }

    private static Fingerprint match(String cookieName) {
        for (Fingerprint fp : FINGERPRINTS) {
            if (fp.cookieName().matcher(cookieName).matches()) {
                return fp;
            }
        }
        return null;
    }
}
