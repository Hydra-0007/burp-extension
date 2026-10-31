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

/** Cryptographic failures: scans response bodies for high-confidence secret patterns. */
public final class SensitiveDataExposureCheck implements Check {

    private static final String DEFAULT_IMPACT =
            "Exposing secrets in responses can lead to account or infrastructure compromise.";
    private static final String DEFAULT_REMEDIATION = "<p>Remove secrets from client-facing responses, rotate "
            + "any exposed credential immediately, and store secrets server-side in a secrets manager.</p>";

    /**
     * @param impact      HTML sentence(s) explaining why a match matters
     * @param remediation remediation HTML for this kind of secret
     */
    private record Secret(Pattern pattern, String label, AuditIssueSeverity severity, boolean redact,
                          String impact, String remediation) {

        Secret(Pattern pattern, String label, AuditIssueSeverity severity, boolean redact) {
            this(pattern, label, severity, redact, DEFAULT_IMPACT, DEFAULT_REMEDIATION);
        }
    }

    private static final List<Secret> SECRETS = List.of(
            new Secret(Pattern.compile("-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
                    "private key block", AuditIssueSeverity.HIGH, false),
            new Secret(Pattern.compile("\\bAKIA[0-9A-Z]{16}\\b"),
                    "AWS access key ID", AuditIssueSeverity.HIGH, true),
            // Firebase and Maps web apps ship Google API keys to the browser on purpose. What matters is
            // whether the key is restricted, which the response cannot show, so this is a lead to check.
            new Secret(Pattern.compile("\\bAIza[0-9A-Za-z_\\-]{35}\\b"),
                    "Google API key", AuditIssueSeverity.LOW, true,
                    "Google API keys are often public by design: Firebase and Google Maps web apps have to ship "
                            + "them to the browser. The risk depends on the key's API restrictions, which the "
                            + "response does not show. An unrestricted key works for every API enabled in its "
                            + "Google Cloud project, including billable ones such as the Gemini API.",
                    "<p>In the Google Cloud console (APIs &amp; Services &gt; Credentials), restrict the key to the "
                            + "APIs it needs and to your site's HTTP referrers or app identifiers. Use separate keys "
                            + "kept on the server for paid or privileged APIs, and never allow the Gemini API on a "
                            + "key that is sent to browsers.</p>"),
            new Secret(Pattern.compile("\\bxox[baprs]-[0-9A-Za-z-]{10,48}\\b"),
                    "Slack token", AuditIssueSeverity.HIGH, true),
            new Secret(Pattern.compile("\\beyJ[A-Za-z0-9_\\-]{8,}\\.eyJ[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{8,}\\b"),
                    "JSON Web Token (JWT)", AuditIssueSeverity.LOW, true));

    @Override
    public String id() {
        return "sensitive-data";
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

            findings.add(OwaspFinding.of(OwaspCategory.CRYPTOGRAPHIC_FAILURES, "Possible " + secret.label() + " exposed in response")
                    .severity(secret.severity())
                    .confidence(secret.severity() == AuditIssueSeverity.LOW
                            ? AuditIssueConfidence.TENTATIVE : AuditIssueConfidence.FIRM)
                    .detail("<p>The response body contains data matching a <b>" + Html.escape(secret.label())
                            + "</b> pattern (<code>" + Html.escape(shown) + "</code>). " + secret.impact() + "</p>")
                    .remediation(secret.remediation())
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
