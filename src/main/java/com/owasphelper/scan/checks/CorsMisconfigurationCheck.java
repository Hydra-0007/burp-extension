package com.owasphelper.scan.checks;

import burp.api.montoya.core.Marker;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.owasphelper.model.OwaspCategory;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.scan.Check;
import com.owasphelper.scan.CheckContext;
import com.owasphelper.util.Html;
import com.owasphelper.util.Http;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;

/**
 * Broken access control: detects permissive or reflected CORS configurations.
 *
 * <p>Passive traffic only shows the origins the application itself sends, so an echoed
 * {@code Origin} cannot be told apart from a correct allow-list. Those findings are tentative
 * and ask the tester to confirm with an untrusted origin.</p>
 */
public final class CorsMisconfigurationCheck implements Check {

    @Override
    public String id() {
        return "cors";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();

        String acao = Http.headerValue(ctx.responseHeaders, "Access-Control-Allow-Origin");
        if (acao == null) {
            return findings;
        }
        acao = acao.trim();

        String acac = Http.headerValue(ctx.responseHeaders, "Access-Control-Allow-Credentials");
        boolean creds = acac != null && acac.trim().equalsIgnoreCase("true");
        String origin = Http.headerValue(ctx.requestHeaders, "Origin");
        List<Marker> markers = Http.markersForIgnoreCase(ctx.responseString, "Access-Control-Allow-Origin", 3);

        if (acao.equals("*")) {
            if (creds) {
                // Browsers refuse to share a credentialed response whose allowed origin is "*", so the
                // exposure is the same as a plain wildcard: only uncredentialed responses can be read.
                findings.add(OwaspFinding.of(OwaspCategory.BROKEN_ACCESS_CONTROL, "CORS wildcard origin combined with credentials")
                        .severity(AuditIssueSeverity.LOW)
                        .confidence(AuditIssueConfidence.CERTAIN)
                        .detail("<p>The response sets <code>Access-Control-Allow-Origin: *</code> together with "
                                + "<code>Access-Control-Allow-Credentials: true</code>. Browsers refuse to share a "
                                + "credentialed response when the allowed origin is <code>*</code>, so this does not "
                                + "expose authenticated data. Any website can still read the response when it is "
                                + "requested without credentials, as with any wildcard policy.</p>"
                                + "<p>The combination is invalid, which suggests a hand-written CORS policy. Review it "
                                + "for other mistakes, such as echoing the request <code>Origin</code>.</p>")
                        .remediation("<p>Use <code>*</code> only for public resources that never need credentials. If "
                                + "credentials are required, return a specific origin from an explicit allow-list.</p>")
                        .responseMarkers(markers)
                        .build());
            } else {
                findings.add(OwaspFinding.of(OwaspCategory.BROKEN_ACCESS_CONTROL, "CORS allows any origin (wildcard)")
                        .severity(AuditIssueSeverity.LOW)
                        .confidence(AuditIssueConfidence.CERTAIN)
                        .detail("<p>The response sets <code>Access-Control-Allow-Origin: *</code>, allowing any "
                                + "website to read this resource cross-origin. This is only safe for genuinely public, "
                                + "non-sensitive data.</p>")
                        .remediation("<p>Restrict the allowed origins to an explicit allow-list if the resource is not "
                                + "intended to be fully public.</p>")
                        .responseMarkers(markers)
                        .build());
            }
        } else if (acao.equalsIgnoreCase("null")) {
            findings.add(OwaspFinding.of(OwaspCategory.BROKEN_ACCESS_CONTROL, "CORS allows the \"null\" origin")
                    .severity(creds ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>The response allows the <code>null</code> origin via "
                            + "<code>Access-Control-Allow-Origin: null</code>" + (creds ? " with credentials" : "")
                            + ". Attackers can obtain a <code>null</code> origin (for example from a sandboxed iframe) "
                            + "to bypass the policy.</p>")
                    .remediation("<p>Do not allow the <code>null</code> origin. Use an explicit allow-list of trusted "
                            + "origins.</p>")
                    .responseMarkers(markers)
                    .build());
        } else if (origin != null && !origin.isBlank() && acao.equalsIgnoreCase(origin.trim())
                && !isSameOrigin(origin, ctx.url)) {
            // A correct allow-list also echoes the allowed origin, and passive traffic only carries the
            // application's own origins. Report a lead to confirm, not a confirmed vulnerability.
            String safeOrigin = Html.escape(origin.trim());
            String observed = "<p>The response echoes the request <code>Origin</code> (<code>" + safeOrigin
                    + "</code>) in <code>Access-Control-Allow-Origin</code>"
                    + (creds ? " and sets <code>Access-Control-Allow-Credentials: true</code>" : "") + ".</p>";
            String impact = creds
                    ? "If the server echoes any origin, any website can read authenticated responses, which is a "
                    + "serious flaw."
                    : "If the server echoes any origin, any website can read this resource.";
            String howToConfirm = "To confirm, resend the request (for example in Repeater) with "
                    + "<code>Origin: https://attacker.example</code>"
                    + (creds
                    ? ". If that origin is echoed back with credentials, treat this as High severity."
                    : " and check whether that origin is echoed back.");
            findings.add(OwaspFinding.of(OwaspCategory.BROKEN_ACCESS_CONTROL,
                    "CORS reflects the request Origin" + (creds ? " with credentials" : ""))
                    .severity(creds ? AuditIssueSeverity.LOW : AuditIssueSeverity.INFORMATION)
                    .confidence(AuditIssueConfidence.TENTATIVE)
                    .detail(observed
                            + "<p>This is correct if that origin is on the server's allow-list. " + impact
                            + " Passive traffic cannot tell the two apart. " + howToConfirm + "</p>")
                    .remediation("<p>Validate the <code>Origin</code> against a server-side allow-list instead of "
                            + "reflecting it, and only send credentials to explicitly trusted origins.</p>")
                    .responseMarkers(markers)
                    .build());
        }

        return findings;
    }

    /** True when {@code origin} (e.g. {@code https://ex.com:8443}) is the request URL's own origin. */
    private static boolean isSameOrigin(String origin, String url) {
        URI o = originOf(origin.trim());
        URI u = originOf(url);
        return o != null && u != null
                && o.getScheme().equalsIgnoreCase(u.getScheme())
                && o.getHost().equalsIgnoreCase(u.getHost())
                && effectivePort(o) == effectivePort(u);
    }

    /** Parses only the scheme://host[:port] prefix, so unusual characters in the path or query don't matter. */
    private static URI originOf(String url) {
        if (url == null) {
            return null;
        }
        int schemeEnd = url.indexOf("://");
        if (schemeEnd <= 0) {
            return null;
        }
        int end = url.length();
        for (char c : new char[]{'/', '?', '#'}) {
            int i = url.indexOf(c, schemeEnd + 3);
            if (i >= 0 && i < end) {
                end = i;
            }
        }
        try {
            URI uri = new URI(url.substring(0, end));
            return uri.getScheme() != null && uri.getHost() != null ? uri : null;
        } catch (URISyntaxException e) {
            return null;
        }
    }

    private static int effectivePort(URI uri) {
        if (uri.getPort() >= 0) {
            return uri.getPort();
        }
        return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }
}
