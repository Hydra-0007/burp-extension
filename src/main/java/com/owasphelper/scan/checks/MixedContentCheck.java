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
import java.util.regex.Pattern;

/** Cryptographic failures: flags HTTPS pages that load sub-resources over cleartext HTTP (mixed content). */
public final class MixedContentCheck implements Check {

    // Matches src="http://..." on scripts, images, iframes, media — genuine sub-resources.
    private static final Pattern HTTP_SUBRESOURCE =
            Pattern.compile("src\\s*=\\s*[\"']?http://", Pattern.CASE_INSENSITIVE);

    @Override
    public String id() {
        return "mixed-content";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();
        if (!ctx.https || !ctx.isHtml || ctx.body.isEmpty()) {
            return findings;
        }

        if (HTTP_SUBRESOURCE.matcher(ctx.body).find()) {
            findings.add(OwaspFinding.of(OwaspCategory.CRYPTOGRAPHIC_FAILURES, "Mixed content: sub-resource loaded over HTTP")
                    .severity(AuditIssueSeverity.MEDIUM)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>This HTTPS page references at least one sub-resource over cleartext "
                            + "<code>http://</code> (for example a script, image or iframe <code>src</code>). "
                            + "Mixed content can be intercepted or modified in transit, undermining the TLS "
                            + "protection of the page.</p>")
                    .remediation("<p>Load all sub-resources over HTTPS (use protocol-relative or absolute "
                            + "<code>https://</code> URLs) and consider a CSP "
                            + "<code>upgrade-insecure-requests</code> directive.</p>")
                    .responseMarkers(Http.markersForIgnoreCase(ctx.responseString, "http://", 10))
                    .endpointSpecific()
                    .build());
        }

        return findings;
    }
}
