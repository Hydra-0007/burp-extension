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

/** Supply chain (outdated components): flags response headers that disclose software names and versions. */
public final class InformationDisclosureCheck implements Check {

    // X-Runtime is deliberately absent: Rails/Rack put the request duration there (e.g. "0.012345"),
    // not a version, so the digit test below would report a timing value as a version leak.
    private static final String[] VERSION_HEADERS = {
            "Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"
    };

    @Override
    public String id() {
        return "version-disclosure";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();

        for (String header : VERSION_HEADERS) {
            String value = Http.headerValue(ctx.responseHeaders, header);
            if (value == null || value.isBlank()) {
                continue;
            }
            boolean dedicatedVersionHeader = header.toLowerCase(Locale.ROOT).contains("version");
            boolean hasDigit = value.chars().anyMatch(Character::isDigit);
            // Suppress noise: a bare "Server: nginx" with no version is less interesting.
            if (!dedicatedVersionHeader && !hasDigit) {
                continue;
            }

            findings.add(OwaspFinding.of(OwaspCategory.SUPPLY_CHAIN_FAILURES,
                    "Software/version disclosure in " + header + " header")
                    .severity(AuditIssueSeverity.LOW)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>The <code>" + Html.escape(header) + "</code> response header discloses software "
                            + "details: <code>" + Html.escape(value) + "</code>. Version information helps attackers "
                            + "match the target against known vulnerabilities.</p>")
                    .remediation("<p>Suppress or genericise the <code>" + Html.escape(header) + "</code> header so it "
                            + "does not reveal product names or versions.</p>")
                    .responseMarkers(Http.markersForIgnoreCase(ctx.responseString, header + ":", 3))
                    .build());
        }

        return findings;
    }
}
