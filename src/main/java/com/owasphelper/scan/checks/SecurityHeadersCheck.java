package com.owasphelper.scan.checks;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.owasphelper.model.OwaspCategory;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.scan.Check;
import com.owasphelper.scan.CheckContext;
import com.owasphelper.util.Http;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/** Security misconfiguration: flags missing defensive HTTP response headers on HTML documents. */
public final class SecurityHeadersCheck implements Check {

    // A page may set CSP with a <meta http-equiv> tag or the referrer policy with <meta name="referrer">,
    // both of which browsers honour, so don't report those as missing when the tag is present.
    private static final Pattern CSP_META = Pattern.compile(
            "<meta\\b[^>]*http-equiv\\s*=\\s*[\"']?content-security-policy", Pattern.CASE_INSENSITIVE);
    private static final Pattern REFERRER_META = Pattern.compile(
            "<meta\\b[^>]*name\\s*=\\s*[\"']?referrer", Pattern.CASE_INSENSITIVE);

    @Override
    public String id() {
        return "security-headers";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();

        // Only meaningful for rendered HTML documents; skip redirects.
        if (!ctx.isHtml || (ctx.statusCode >= 300 && ctx.statusCode < 400)) {
            return findings;
        }

        String csp = Http.headerValue(ctx.responseHeaders, "Content-Security-Policy");
        if (isBlank(csp) && !CSP_META.matcher(ctx.body).find()) {
            findings.add(OwaspFinding.of(OwaspCategory.SECURITY_MISCONFIGURATION, "Missing Content-Security-Policy header")
                    .severity(AuditIssueSeverity.LOW)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>The response does not set a <code>Content-Security-Policy</code> (CSP) header. "
                            + "CSP is a strong defence-in-depth control against cross-site scripting (XSS) and "
                            + "data-injection attacks.</p>")
                    .remediation("<p>Define a restrictive policy such as <code>default-src 'self'</code> and tighten "
                            + "it per application needs. Avoid <code>unsafe-inline</code> and <code>unsafe-eval</code>.</p>")
                    .build());
        } else if (!isBlank(csp)) {
            // CSP is present but may be weak. Report the specific weaknesses once, so a policy that exists but
            // doesn't actually stop inline script isn't mistaken for solid protection.
            List<String> weaknesses = cspWeaknesses(csp);
            if (!weaknesses.isEmpty()) {
                StringBuilder detail = new StringBuilder("<p>The response sets a "
                        + "<code>Content-Security-Policy</code>, but it has weaknesses that reduce its protection "
                        + "against cross-site scripting (XSS):</p><ul>");
                for (String w : weaknesses) {
                    detail.append("<li>").append(w).append("</li>");
                }
                detail.append("</ul>");
                findings.add(OwaspFinding.of(OwaspCategory.SECURITY_MISCONFIGURATION, "Weak Content-Security-Policy")
                        .severity(AuditIssueSeverity.LOW)
                        .confidence(AuditIssueConfidence.FIRM)
                        .detail(detail.toString())
                        .remediation("<p>Remove <code>unsafe-inline</code> and <code>unsafe-eval</code> (use nonces "
                                + "or hashes for any inline script) and avoid wildcard (<code>*</code>) script "
                                + "sources. Consider <code>object-src 'none'</code> and <code>base-uri 'self'</code> "
                                + "as extra hardening.</p>")
                        .responseMarkers(Http.markersForIgnoreCase(ctx.responseString,
                                "Content-Security-Policy", 1))
                        .build());
            }
        }

        String xcto = Http.headerValue(ctx.responseHeaders, "X-Content-Type-Options");
        if (xcto == null || !xcto.toLowerCase(Locale.ROOT).contains("nosniff")) {
            findings.add(OwaspFinding.of(OwaspCategory.SECURITY_MISCONFIGURATION, "Missing X-Content-Type-Options: nosniff")
                    .severity(AuditIssueSeverity.LOW)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>The response does not set <code>X-Content-Type-Options: nosniff</code>. Without it, "
                            + "some browsers may MIME-sniff the response and treat it as a different content type, "
                            + "which can enable XSS.</p>")
                    .remediation("<p>Add <code>X-Content-Type-Options: nosniff</code> to all responses.</p>")
                    .responseMarkers(Http.markersForIgnoreCase(ctx.responseString, "X-Content-Type-Options", 3))
                    .build());
        }

        String xfo = Http.headerValue(ctx.responseHeaders, "X-Frame-Options");
        boolean cspFrameAncestors = csp != null && csp.toLowerCase(Locale.ROOT).contains("frame-ancestors");
        if (isBlank(xfo) && !cspFrameAncestors) {
            findings.add(OwaspFinding.of(OwaspCategory.SECURITY_MISCONFIGURATION,
                    "Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)")
                    .severity(AuditIssueSeverity.LOW)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>The response sets neither <code>X-Frame-Options</code> nor a CSP "
                            + "<code>frame-ancestors</code> directive, so the page may be framed by other origins and "
                            + "is potentially vulnerable to clickjacking.</p>")
                    .remediation("<p>Set <code>X-Frame-Options: DENY</code> (or <code>SAMEORIGIN</code>) and/or a CSP "
                            + "<code>frame-ancestors 'self'</code> directive.</p>")
                    .build());
        }

        if (isBlank(Http.headerValue(ctx.responseHeaders, "Referrer-Policy")) && !REFERRER_META.matcher(ctx.body).find()) {
            findings.add(OwaspFinding.of(OwaspCategory.SECURITY_MISCONFIGURATION, "Missing Referrer-Policy header")
                    .severity(AuditIssueSeverity.INFORMATION)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>No <code>Referrer-Policy</code> header is set. Full referrer URLs may leak sensitive "
                            + "path or query data to third parties.</p>")
                    .remediation("<p>Set a privacy-preserving policy such as "
                            + "<code>strict-origin-when-cross-origin</code> or <code>no-referrer</code>.</p>")
                    .build());
        }

        if (isBlank(Http.headerValue(ctx.responseHeaders, "Permissions-Policy"))) {
            findings.add(OwaspFinding.of(OwaspCategory.SECURITY_MISCONFIGURATION, "Missing Permissions-Policy header")
                    .severity(AuditIssueSeverity.INFORMATION)
                    .confidence(AuditIssueConfidence.TENTATIVE)
                    .detail("<p>No <code>Permissions-Policy</code> header is set. This header lets you disable powerful "
                            + "browser features (camera, microphone, geolocation and others) the site does not use.</p>")
                    .remediation("<p>Set a <code>Permissions-Policy</code> that disables unused features, for example "
                            + "<code>geolocation=(), camera=(), microphone=()</code>.</p>")
                    .build());
        }

        return findings;
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }

    /**
     * The weaknesses in a present CSP, in plain HTML phrases, or an empty list for a solid policy. Focuses on
     * what actually defeats XSS protection in the script-governing directive (script-src, falling back to
     * default-src): {@code unsafe-inline} and {@code unsafe-eval} let injected script run, a bare wildcard
     * source lets script load from any origin, and the absence of either directive leaves script unrestricted.
     * Hardening nits that don't let script run on an otherwise strong policy (for example a missing
     * {@code base-uri}) are deliberately left out to avoid noise.
     */
    private static List<String> cspWeaknesses(String csp) {
        String lower = csp.toLowerCase(Locale.ROOT);
        List<String> weaknesses = new ArrayList<>();
        String scriptDirective = hasDirective(lower, "script-src") ? "script-src"
                : hasDirective(lower, "default-src") ? "default-src" : null;
        if (scriptDirective == null) {
            weaknesses.add("No <code>script-src</code> or <code>default-src</code> directive, so script sources "
                    + "are not restricted.");
            return weaknesses;
        }
        String scriptValue = directiveValue(lower, scriptDirective);
        if (scriptValue.contains("'unsafe-inline'")) {
            weaknesses.add("<code>" + scriptDirective + "</code> allows <code>'unsafe-inline'</code>, so injected "
                    + "inline script still runs.");
        }
        if (scriptValue.contains("'unsafe-eval'")) {
            weaknesses.add("<code>" + scriptDirective + "</code> allows <code>'unsafe-eval'</code>.");
        }
        if (containsWildcardSource(scriptValue)) {
            weaknesses.add("<code>" + scriptDirective + "</code> allows a wildcard (<code>*</code>) source, so "
                    + "script can be loaded from any origin.");
        }
        return weaknesses;
    }

    private static boolean hasDirective(String lowerCsp, String directive) {
        for (String part : lowerCsp.split(";")) {
            if (part.trim().equals(directive) || part.trim().startsWith(directive + " ")) {
                return true;
            }
        }
        return false;
    }

    private static String directiveValue(String lowerCsp, String directive) {
        for (String part : lowerCsp.split(";")) {
            String p = part.trim();
            if (p.equals(directive)) {
                return "";
            }
            if (p.startsWith(directive + " ")) {
                return p.substring(directive.length() + 1).trim();
            }
        }
        return "";
    }

    /** True when a directive's source list contains a bare {@code *} (not {@code *.example.com}). */
    private static boolean containsWildcardSource(String value) {
        for (String source : value.split("\\s+")) {
            if (source.equals("*")) {
                return true;
            }
        }
        return false;
    }
}
