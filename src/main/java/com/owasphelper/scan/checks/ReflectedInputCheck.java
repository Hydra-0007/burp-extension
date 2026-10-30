package com.owasphelper.scan.checks;

import burp.api.montoya.core.Marker;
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
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * A03: flags request parameter values that are reflected unmodified in the response body.
 * Passive hunting aid for XSS/injection surface — reported as INFORMATION / TENTATIVE for
 * manual confirmation.
 */
public final class ReflectedInputCheck implements Check {

    private static final int MIN_VALUE_LENGTH = 10;
    private static final int MAX_FINDINGS = 5;

    @Override
    public String id() {
        return "A03-reflected-input";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();
        if (!(ctx.isHtml || ctx.isJavaScript) || ctx.body.isEmpty() || ctx.request == null) {
            return findings;
        }

        Set<String> seenValues = new HashSet<>();
        int reported = 0;

        for (ParsedHttpParameter p : ctx.request.parameters()) {
            if (reported >= MAX_FINDINGS) {
                break;
            }
            HttpParameterType type = p.type();
            if (type != HttpParameterType.URL && type != HttpParameterType.BODY && type != HttpParameterType.JSON) {
                continue;
            }

            String value = p.value();
            if (value == null || value.length() < MIN_VALUE_LENGTH) {
                continue;
            }
            String decoded = urlDecode(value);
            if (decoded.length() < MIN_VALUE_LENGTH || isAllDigits(decoded)) {
                continue;
            }
            if (!seenValues.add(decoded)) {
                continue;
            }

            String needle = null;
            if (ctx.body.contains(value)) {
                needle = value;
            } else if (ctx.body.contains(decoded)) {
                needle = decoded;
            }
            if (needle == null) {
                continue;
            }

            reported++;
            List<Marker> requestMarkers = new ArrayList<>();
            try {
                requestMarkers.add(Marker.marker(p.valueOffsets()));
            } catch (RuntimeException ignored) {
                // offsets unavailable -> skip request highlight
            }

            findings.add(OwaspFinding.of(OwaspCategory.A03,
                    "Request parameter value reflected in response: " + p.name())
                    .severity(AuditIssueSeverity.INFORMATION)
                    .confidence(AuditIssueConfidence.TENTATIVE)
                    .detail("<p>The value of the <code>" + Html.escape(p.name()) + "</code> parameter is reflected "
                            + "unmodified in the response body. Reflected input is the primary surface for cross-site "
                            + "scripting (XSS) and other injection issues (OWASP A03) and should be manually verified "
                            + "for correct, context-aware output encoding.</p>")
                    .remediation("<p>Apply context-aware output encoding when echoing user input and validate input "
                            + "server-side. This is a passive observation and requires manual confirmation.</p>")
                    .responseMarkers(Http.markersFor(ctx.responseString, needle, 10))
                    .requestMarkers(requestMarkers)
                    .endpointSpecific()
                    .build());
        }

        return findings;
    }

    private static boolean isAllDigits(String v) {
        return v.chars().allMatch(Character::isDigit);
    }

    private static String urlDecode(String v) {
        try {
            return URLDecoder.decode(v, StandardCharsets.UTF_8);
        } catch (RuntimeException e) {
            return v;
        }
    }
}
