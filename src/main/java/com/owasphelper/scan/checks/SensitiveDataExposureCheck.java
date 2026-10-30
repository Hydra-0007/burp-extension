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
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** A02: scans response bodies for high-confidence secret patterns. */
public final class SensitiveDataExposureCheck implements Check {

    private record Secret(Pattern pattern, String label, AuditIssueSeverity severity, boolean redact) {
    }

    private static final List<Secret> SECRETS = List.of(
            new Secret(Pattern.compile("-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
                    "private key block", AuditIssueSeverity.HIGH, false),
            new Secret(Pattern.compile("\\bAKIA[0-9A-Z]{16}\\b"),
                    "AWS access key ID", AuditIssueSeverity.HIGH, true),
            new Secret(Pattern.compile("\\bAIza[0-9A-Za-z_\\-]{35}\\b"),
                    "Google API key", AuditIssueSeverity.HIGH, true),
            new Secret(Pattern.compile("\\bxox[baprs]-[0-9A-Za-z-]{10,48}\\b"),
                    "Slack token", AuditIssueSeverity.HIGH, true),
            new Secret(Pattern.compile("\\beyJ[A-Za-z0-9_\\-]{8,}\\.eyJ[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{8,}\\b"),
                    "JSON Web Token (JWT)", AuditIssueSeverity.LOW, true));

    @Override
    public String id() {
        return "A02-sensitive-data";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();
        if (ctx.body.isEmpty()) {
            return findings;
        }

        for (Secret secret : SECRETS) {
            Matcher m = secret.pattern().matcher(ctx.body);
            if (!m.find()) {
                continue;
            }
            String match = m.group();
            String shown = secret.redact() ? redact(match) : match;

            findings.add(OwaspFinding.of(OwaspCategory.A02, "Possible " + secret.label() + " exposed in response")
                    .severity(secret.severity())
                    .confidence(secret.severity() == AuditIssueSeverity.LOW
                            ? AuditIssueConfidence.TENTATIVE : AuditIssueConfidence.FIRM)
                    .detail("<p>The response body contains data matching a <b>" + Html.escape(secret.label())
                            + "</b> pattern (<code>" + Html.escape(shown) + "</code>). Exposing secrets in responses "
                            + "can lead to account or infrastructure compromise (OWASP A02).</p>")
                    .remediation("<p>Remove secrets from client-facing responses, rotate any exposed credential "
                            + "immediately, and store secrets server-side in a secrets manager.</p>")
                    .responseMarkers(Http.markersFor(ctx.responseString, match, 5))
                    .endpointSpecific()
                    .build());
        }

        return findings;
    }

    private static String redact(String secret) {
        if (secret.length() <= 8) {
            return "****";
        }
        return secret.substring(0, 4) + "****" + secret.substring(secret.length() - 2);
    }
}
