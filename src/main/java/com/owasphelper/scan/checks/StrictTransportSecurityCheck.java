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

/** A02: checks that HTTPS responses enforce HTTP Strict Transport Security. */
public final class StrictTransportSecurityCheck implements Check {

    private static final long MIN_RECOMMENDED_MAX_AGE = 86_400L;

    @Override
    public String id() {
        return "A02-hsts";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();
        if (!ctx.https) {
            return findings;
        }

        String hsts = Http.headerValue(ctx.responseHeaders, "Strict-Transport-Security");
        if (hsts == null || hsts.isBlank()) {
            findings.add(OwaspFinding.of(OwaspCategory.A02, "HTTP Strict Transport Security (HSTS) not enforced")
                    .severity(AuditIssueSeverity.LOW)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>This HTTPS response does not set a <code>Strict-Transport-Security</code> header, so "
                            + "browsers are not instructed to use HTTPS exclusively. This leaves users exposed to "
                            + "SSL-stripping man-in-the-middle attacks.</p>")
                    .remediation("<p>Add <code>Strict-Transport-Security: max-age=31536000; includeSubDomains</code> "
                            + "(consider <code>preload</code>) to all HTTPS responses.</p>")
                    .build());
            return findings;
        }

        long maxAge = parseMaxAge(hsts);
        if (maxAge >= 0 && maxAge < MIN_RECOMMENDED_MAX_AGE) {
            findings.add(OwaspFinding.of(OwaspCategory.A02, "HSTS max-age is too low")
                    .severity(AuditIssueSeverity.INFORMATION)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>The <code>Strict-Transport-Security</code> header is set but <code>max-age</code> is "
                            + "only " + maxAge + " seconds, which is shorter than recommended.</p>")
                    .remediation("<p>Increase <code>max-age</code> to at least 31536000 (one year).</p>")
                    .responseMarkers(Http.markersForIgnoreCase(ctx.responseString, "Strict-Transport-Security", 3))
                    .build());
        }

        return findings;
    }

    private static long parseMaxAge(String hsts) {
        try {
            for (String part : hsts.split(";")) {
                String p = part.trim().toLowerCase(Locale.ROOT);
                if (p.startsWith("max-age")) {
                    String[] kv = p.split("=", 2);
                    if (kv.length == 2) {
                        return Long.parseLong(kv[1].trim().replace("\"", ""));
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // malformed header -> treat as unknown
        }
        return -1;
    }
}
