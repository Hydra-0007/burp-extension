package com.owasphelper.scan.checks;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.owasphelper.model.OwaspCategory;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.scan.Check;
import com.owasphelper.scan.CheckContext;
import com.owasphelper.util.Html;
import com.owasphelper.util.Http;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Broken access control (unvalidated redirect): flags a redirect whose {@code Location} is taken from a
 * request parameter — the classic open-redirect shape. This is a passive <b>lead</b>: captured traffic only
 * shows the application redirecting to its own URLs, so it cannot prove the endpoint would also follow an
 * off-site URL. The tester confirms by changing the value to an external origin (for example
 * {@code https://example.org}) and checking whether the redirect follows it.
 */
public final class OpenRedirectCheck implements Check {

    /** Parameter names that commonly carry a redirect target. Matched case-insensitively on the whole name. */
    private static final Set<String> REDIRECT_PARAMS = Set.of(
            "redirect", "redirect_uri", "redirecturl", "redirect_url", "redir", "url", "next", "return",
            "returnurl", "return_url", "returnto", "return_to", "dest", "destination", "continue", "goto",
            "callback", "forward", "target", "rurl", "checkout_url");

    @Override
    public String id() {
        return "open-redirect";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();
        if (ctx.request == null || ctx.response == null) {
            return findings;
        }
        if (ctx.statusCode < 300 || ctx.statusCode >= 400) {
            return findings; // only a redirect carries a Location worth attributing to a parameter
        }
        String location = Http.headerValue(ctx.responseHeaders, "Location");
        if (location == null || location.isBlank()) {
            return findings;
        }

        for (ParsedHttpParameter p : ctx.request.parameters()) {
            HttpParameterType type = p.type();
            if (type != HttpParameterType.URL && type != HttpParameterType.BODY) {
                continue;
            }
            String name = p.name() == null ? "" : p.name().toLowerCase(Locale.ROOT);
            String value = p.value() == null ? "" : p.value();
            if (!REDIRECT_PARAMS.contains(name) || value.length() < 2) {
                continue;
            }
            String decoded = urlDecode(value);
            if (!looksLikeRedirectTarget(decoded) || !locationDerivesFrom(location, value, decoded)) {
                continue;
            }
            findings.add(finding(ctx, p.name(), location));
            break; // one lead per endpoint is enough; the row is listed per URL path
        }
        return findings;
    }

    /** True when the Location header appears to be built from the parameter's value. */
    private static boolean locationDerivesFrom(String location, String rawValue, String decodedValue) {
        String loc = location.trim();
        return loc.contains(rawValue) || loc.contains(decodedValue);
    }

    /**
     * True when the value is an <b>external-capable</b> redirect target: an absolute URL, a scheme-relative
     * {@code //host} URL, or one carrying a scheme. A bare relative path ({@code /dashboard}) is deliberately
     * excluded: it can only redirect within the site, so it is not an open-redirect lead and would be noise.
     */
    private static boolean looksLikeRedirectTarget(String value) {
        String v = value.trim();
        String lower = v.toLowerCase(Locale.ROOT);
        return lower.startsWith("http://") || lower.startsWith("https://") || v.startsWith("//")
                || lower.contains("://");
    }

    private static OwaspFinding finding(CheckContext ctx, String paramName, String location) {
        String safeName = Html.escape(paramName);
        return OwaspFinding.of(OwaspCategory.BROKEN_ACCESS_CONTROL, "Possible open redirect via " + paramName)
                .severity(AuditIssueSeverity.LOW)
                .confidence(AuditIssueConfidence.TENTATIVE)
                .detail("<p>The response redirects (<code>" + ctx.statusCode + "</code>) to a target that appears "
                        + "to come from the request parameter <code>" + safeName + "</code>. If the server does "
                        + "not validate it against an allow-list, an attacker can craft a link to this endpoint "
                        + "that bounces the victim to an external site (phishing, OAuth token theft).</p>"
                        + "<p>This is a passive lead: captured traffic only shows the site's own redirect targets. "
                        + "<b>Confirm</b> by resending the request with <code>" + safeName
                        + "=https://example.org</code> (or <code>//example.org</code>) and checking whether the "
                        + "<code>Location</code> follows it off-site.</p>")
                .remediation("<p>Validate the redirect target server-side against an allow-list of permitted "
                        + "paths or hosts, or redirect only to relative paths. Do not reflect an attacker-supplied "
                        + "absolute URL into <code>Location</code>.</p>")
                .responseMarkers(Http.markersForIgnoreCase(ctx.responseString, "Location", 1))
                .endpointSpecific()
                .build();
    }

    private static String urlDecode(String v) {
        try {
            return URLDecoder.decode(v, StandardCharsets.UTF_8);
        } catch (RuntimeException e) {
            return v;
        }
    }
}
