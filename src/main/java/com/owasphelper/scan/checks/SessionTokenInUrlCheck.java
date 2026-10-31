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

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Authentication failures: flags session identifiers or credentials carried in the URL query string. */
public final class SessionTokenInUrlCheck implements Check {

    private static final Set<String> STRONG_NAMES = Set.of(
            "jsessionid", "phpsessid", "sessionid", "session_id", "sessid",
            "asp.net_sessionid", "aspsessionid", "cfid", "cftoken");

    private static final Set<String> TOKEN_NAMES = Set.of(
            "token", "access_token", "auth", "authorization", "jwt",
            "apikey", "api_key", "sid", "sessiontoken", "session");

    private static final int MIN_TOKEN_LENGTH = 16;

    @Override
    public String id() {
        return "token-in-url";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();
        if (ctx.request == null) {
            return findings;
        }

        for (ParsedHttpParameter p : ctx.request.parameters(HttpParameterType.URL)) {
            String name = p.name() == null ? "" : p.name().toLowerCase(Locale.ROOT);
            String value = p.value() == null ? "" : p.value();

            boolean strong = STRONG_NAMES.contains(name);
            boolean tokenish = TOKEN_NAMES.contains(name) && value.length() >= MIN_TOKEN_LENGTH;
            if (!strong && !tokenish) {
                continue;
            }

            List<Marker> requestMarkers = new ArrayList<>();
            try {
                requestMarkers.add(Marker.marker(p.nameOffsets()));
            } catch (RuntimeException ignored) {
                // offsets unavailable -> skip request highlight
            }

            findings.add(OwaspFinding.of(OwaspCategory.AUTHENTICATION_FAILURES, "Session token or credential in URL: " + p.name())
                    .severity(AuditIssueSeverity.MEDIUM)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>The URL contains a sensitive parameter <code>" + Html.escape(p.name()) + "</code> that "
                            + "appears to carry a session identifier or credential. Values in the URL are stored in "
                            + "browser history, server and proxy logs, and leak via the <code>Referer</code> "
                            + "header.</p>")
                    .remediation("<p>Transport session tokens in cookies (with <code>Secure</code>, "
                            + "<code>HttpOnly</code> and <code>SameSite</code>) or request headers, never in the "
                            + "URL/query string.</p>")
                    .requestMarkers(requestMarkers)
                    .build());
        }

        return findings;
    }
}
