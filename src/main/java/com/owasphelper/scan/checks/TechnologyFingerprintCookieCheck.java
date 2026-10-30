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
import java.util.Locale;
import java.util.Map;

/** A06: identifies server-side technology disclosed through well-known cookie names. */
public final class TechnologyFingerprintCookieCheck implements Check {

    private static final Map<String, String> TECH_BY_COOKIE = Map.ofEntries(
            Map.entry("phpsessid", "PHP"),
            Map.entry("jsessionid", "Java (JSP/Servlet)"),
            Map.entry("asp.net_sessionid", "ASP.NET"),
            Map.entry("aspsessionid", "Classic ASP"),
            Map.entry("cfid", "Adobe ColdFusion"),
            Map.entry("cftoken", "Adobe ColdFusion"),
            Map.entry("laravel_session", "Laravel (PHP)"),
            Map.entry("ci_session", "CodeIgniter (PHP)"),
            Map.entry("symfony", "Symfony (PHP)"),
            Map.entry("django_session", "Django (Python)"),
            Map.entry("_rails_session", "Ruby on Rails"));

    @Override
    public String id() {
        return "A06-tech-fingerprint-cookie";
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
            String tech = TECH_BY_COOKIE.get(cookieName.toLowerCase(Locale.ROOT));
            if (tech == null) {
                continue;
            }

            findings.add(OwaspFinding.of(OwaspCategory.A06,
                    "Technology disclosed via cookie name: " + cookieName)
                    .severity(AuditIssueSeverity.INFORMATION)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>The cookie <code>" + Html.escape(cookieName) + "</code> indicates the application "
                            + "uses <b>" + Html.escape(tech) + "</b>. Technology fingerprints help an attacker focus "
                            + "on version-specific vulnerabilities (OWASP A06).</p>")
                    .remediation("<p>Rename framework default session cookies to a neutral value to reduce "
                            + "fingerprinting, and keep the underlying component fully patched.</p>")
                    .responseMarkers(Http.markersForIgnoreCase(ctx.responseString, cookieName + "=", 3))
                    .build());
        }

        return findings;
    }
}
