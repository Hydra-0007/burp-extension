package com.owasphelper.scan.checks;

import burp.api.montoya.core.Marker;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.owasphelper.model.OwaspCategory;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.scan.Check;
import com.owasphelper.scan.CheckContext;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Cryptographic failures: flags password input fields served over cleartext HTTP. */
public final class PasswordOverHttpCheck implements Check {

    private static final Pattern PASSWORD_INPUT = Pattern.compile(
            "<input[^>]*type\\s*=\\s*['\"]?password", Pattern.CASE_INSENSITIVE);

    @Override
    public String id() {
        return "password-over-http";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();
        if (ctx.https || !ctx.isHtml || ctx.body.isEmpty()) {
            return findings;
        }

        if (PASSWORD_INPUT.matcher(ctx.body).find()) {
            findings.add(OwaspFinding.of(OwaspCategory.CRYPTOGRAPHIC_FAILURES, "Password field served over cleartext HTTP")
                    .severity(AuditIssueSeverity.MEDIUM)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>This page is served over plain HTTP and contains a password input field. Credentials "
                            + "entered here can be intercepted in transit.</p>")
                    .remediation("<p>Serve all pages that collect credentials exclusively over HTTPS, redirect HTTP to "
                            + "HTTPS, and enable HSTS.</p>")
                    .responseMarkers(passwordInputMarkers(ctx.responseString))
                    .endpointSpecific()
                    .build());
        }

        return findings;
    }

    /** Highlights what the detection regex matched, so unquoted and single-quoted types are marked too. */
    private static List<Marker> passwordInputMarkers(String response) {
        List<Marker> markers = new ArrayList<>();
        Matcher m = PASSWORD_INPUT.matcher(response);
        while (markers.size() < 5 && m.find()) {
            markers.add(Marker.marker(m.start(), m.end()));
        }
        return markers;
    }
}
