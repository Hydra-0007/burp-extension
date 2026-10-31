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

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Cryptographic failures: checks that HTTPS responses enforce HTTP Strict Transport Security. */
public final class StrictTransportSecurityCheck implements Check {

    private static final long MIN_RECOMMENDED_MAX_AGE = 86_400L;

    /** {@link #parseMaxAge} result when the header has no usable max-age, which browsers ignore. */
    private static final long NO_VALID_MAX_AGE = -1L;

    private static final String NOT_ENFORCED = "HTTP Strict Transport Security (HSTS) not enforced";
    private static final String NOT_ENFORCED_IMPACT =
            "This leaves users exposed to SSL-stripping man-in-the-middle attacks.";

    @Override
    public String id() {
        return "hsts";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();
        if (!ctx.https) {
            return findings;
        }

        String hsts = Http.headerValue(ctx.responseHeaders, "Strict-Transport-Security");
        if (hsts == null || hsts.isBlank()) {
            findings.add(notEnforced("<p>This HTTPS response does not set a <code>Strict-Transport-Security</code> "
                    + "header, so browsers are not instructed to use HTTPS exclusively. " + NOT_ENFORCED_IMPACT
                    + "</p>", List.of()));
            return findings;
        }

        List<Marker> markers = Http.markersForIgnoreCase(ctx.responseString, "Strict-Transport-Security", 3);
        long maxAge = parseMaxAge(hsts);
        // RFC 6797: max-age is required, so browsers ignore a header without a valid one, and
        // max-age=0 tells them to stop treating the host as HSTS. Both mean HSTS is not in force.
        if (maxAge == NO_VALID_MAX_AGE) {
            findings.add(notEnforced("<p>This HTTPS response sets <code>Strict-Transport-Security: "
                    + Html.escape(hsts) + "</code>, which has no valid <code>max-age</code> directive. "
                    + "<code>max-age</code> is required, so browsers ignore the header. " + NOT_ENFORCED_IMPACT
                    + "</p>", markers));
        } else if (maxAge == 0) {
            findings.add(notEnforced("<p>This HTTPS response sets <code>max-age=0</code> in "
                    + "<code>Strict-Transport-Security</code>, which tells browsers to stop enforcing HTTPS for "
                    + "this host. " + NOT_ENFORCED_IMPACT + "</p>", markers));
        } else if (maxAge < MIN_RECOMMENDED_MAX_AGE) {
            findings.add(OwaspFinding.of(OwaspCategory.CRYPTOGRAPHIC_FAILURES, "HSTS max-age is too low")
                    .severity(AuditIssueSeverity.INFORMATION)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>The <code>Strict-Transport-Security</code> header is set but <code>max-age</code> is "
                            + "only " + maxAge + " seconds, which is shorter than recommended.</p>")
                    .remediation("<p>Increase <code>max-age</code> to at least 31536000 (one year).</p>")
                    .responseMarkers(markers)
                    .build());
        }

        return findings;
    }

    private static OwaspFinding notEnforced(String detail, List<Marker> markers) {
        return OwaspFinding.of(OwaspCategory.CRYPTOGRAPHIC_FAILURES, NOT_ENFORCED)
                .severity(AuditIssueSeverity.LOW)
                .confidence(AuditIssueConfidence.FIRM)
                .detail(detail)
                .remediation("<p>Add <code>Strict-Transport-Security: max-age=31536000; includeSubDomains</code> "
                        + "(consider <code>preload</code>) to all HTTPS responses.</p>")
                .responseMarkers(markers)
                .build();
    }

    /** The max-age in seconds, or {@link #NO_VALID_MAX_AGE} if it is missing or not a number. */
    private static long parseMaxAge(String hsts) {
        for (String part : hsts.split(";")) {
            String[] kv = part.split("=", 2);
            if (!kv[0].trim().toLowerCase(Locale.ROOT).equals("max-age")) {
                continue;
            }
            if (kv.length < 2) {
                return NO_VALID_MAX_AGE;
            }
            String value = kv[1].trim();
            if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
                value = value.substring(1, value.length() - 1); // quoted-string form is allowed
            }
            if (value.isEmpty() || !value.chars().allMatch(c -> c >= '0' && c <= '9')) {
                return NO_VALID_MAX_AGE;
            }
            try {
                return Long.parseLong(value);
            } catch (NumberFormatException e) {
                return Long.MAX_VALUE; // all digits, so only an overflow lands here: a huge max-age
            }
        }
        return NO_VALID_MAX_AGE;
    }
}
