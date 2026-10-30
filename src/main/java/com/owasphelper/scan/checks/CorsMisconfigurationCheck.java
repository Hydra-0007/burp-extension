package com.owasphelper.scan.checks;

import burp.api.montoya.core.Marker;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.owasphelper.model.OwaspCategory;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.scan.Check;
import com.owasphelper.scan.CheckContext;
import com.owasphelper.util.Http;

import java.util.ArrayList;
import java.util.List;

/** A01: detects permissive or reflected CORS configurations. */
public final class CorsMisconfigurationCheck implements Check {

    @Override
    public String id() {
        return "A01-cors";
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
                findings.add(OwaspFinding.of(OwaspCategory.A01, "CORS wildcard origin combined with credentials")
                        .severity(AuditIssueSeverity.HIGH)
                        .confidence(AuditIssueConfidence.CERTAIN)
                        .detail("<p>The response sets <code>Access-Control-Allow-Origin: *</code> together with "
                                + "<code>Access-Control-Allow-Credentials: true</code>. This is a contradictory and "
                                + "insecure configuration that indicates a broken CORS policy.</p>")
                        .remediation("<p>Never combine a wildcard origin with credentials. Echo only an explicit "
                                + "allow-list of trusted origins when credentials are required.</p>")
                        .responseMarkers(markers)
                        .build());
            } else {
                findings.add(OwaspFinding.of(OwaspCategory.A01, "CORS allows any origin (wildcard)")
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
            findings.add(OwaspFinding.of(OwaspCategory.A01, "CORS allows the \"null\" origin")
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
        } else if (origin != null && !origin.isBlank() && acao.equalsIgnoreCase(origin.trim())) {
            findings.add(OwaspFinding.of(OwaspCategory.A01,
                    "CORS reflects the request Origin" + (creds ? " with credentials" : ""))
                    .severity(creds ? AuditIssueSeverity.HIGH : AuditIssueSeverity.LOW)
                    .confidence(creds ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE)
                    .detail("<p>The response reflects the request <code>Origin</code> header back in "
                            + "<code>Access-Control-Allow-Origin</code>"
                            + (creds
                            ? " and sets <code>Access-Control-Allow-Credentials: true</code>. Any origin can then "
                            + "read authenticated responses, which can lead to account compromise."
                            : ". If reflection is unconditional, untrusted origins may read this resource.")
                            + "</p>")
                    .remediation("<p>Validate the <code>Origin</code> against a server-side allow-list instead of "
                            + "reflecting it, and only send credentials to explicitly trusted origins.</p>")
                    .responseMarkers(markers)
                    .build());
        }

        return findings;
    }
}
