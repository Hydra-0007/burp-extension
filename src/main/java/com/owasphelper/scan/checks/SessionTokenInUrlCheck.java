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

import java.util.ArrayList;
import java.util.HashSet;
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

        Set<String> reported = new HashSet<>();

        // 1. Query-string parameters, from Burp's parsed view.
        for (ParsedHttpParameter p : ctx.request.parameters(HttpParameterType.URL)) {
            String rawName = p.name() == null ? "" : p.name();
            String value = p.value() == null ? "" : p.value();
            if (!isSensitive(rawName.toLowerCase(Locale.ROOT), value)
                    || !reported.add(rawName.toLowerCase(Locale.ROOT))) {
                continue;
            }
            List<Marker> requestMarkers = new ArrayList<>();
            try {
                requestMarkers.add(Marker.marker(p.nameOffsets()));
            } catch (RuntimeException ignored) {
                // offsets unavailable -> skip request highlight
            }
            findings.add(finding(rawName, requestMarkers));
        }

        // 2. Matrix / path parameters such as ";jsessionid=...", which Burp does not expose as URL
        //    parameters, so they are read straight from the URL path here.
        for (String[] pair : pathParameters(ctx.url)) {
            String rawName = pair[0];
            String value = pair[1];
            if (!isSensitive(rawName.toLowerCase(Locale.ROOT), value)
                    || !reported.add(rawName.toLowerCase(Locale.ROOT))) {
                continue;
            }
            findings.add(finding(rawName, Http.markersForIgnoreCase(ctx.requestString, rawName + "=", 1)));
        }

        return findings;
    }

    private static boolean isSensitive(String lowerName, String value) {
        boolean strong = STRONG_NAMES.contains(lowerName);
        boolean tokenish = TOKEN_NAMES.contains(lowerName) && value.length() >= MIN_TOKEN_LENGTH;
        return strong || tokenish;
    }

    private static OwaspFinding finding(String name, List<Marker> requestMarkers) {
        return OwaspFinding.of(OwaspCategory.AUTHENTICATION_FAILURES, "Session token or credential in URL: " + name)
                .severity(AuditIssueSeverity.MEDIUM)
                .confidence(AuditIssueConfidence.FIRM)
                .detail("<p>The URL contains a sensitive parameter <code>" + Html.escape(name) + "</code> that "
                        + "appears to carry a session identifier or credential. Values in the URL are stored in "
                        + "browser history, server and proxy logs, and leak via the <code>Referer</code> "
                        + "header.</p>")
                .remediation("<p>Transport session tokens in cookies (with <code>Secure</code>, "
                        + "<code>HttpOnly</code> and <code>SameSite</code>) or request headers, never in the "
                        + "URL/query string.</p>")
                .requestMarkers(requestMarkers)
                .build();
    }

    /**
     * Matrix/path parameters ("name=value" segments) in the URL path, i.e. the part before any '?' or '#'.
     * Catches session identifiers carried as path parameters such as {@code /app;jsessionid=...}.
     */
    private static List<String[]> pathParameters(String url) {
        List<String[]> params = new ArrayList<>();
        if (url == null || url.isEmpty()) {
            return params;
        }
        int cut = url.length();
        for (char c : new char[]{'?', '#'}) {
            int i = url.indexOf(c);
            if (i >= 0 && i < cut) {
                cut = i;
            }
        }
        String path = url.substring(0, cut);
        int schemeEnd = path.indexOf("://");
        int pathStart = schemeEnd >= 0 ? path.indexOf('/', schemeEnd + 3) : 0;
        if (pathStart < 0) {
            return params;
        }
        for (String segment : path.substring(pathStart).split("[;/]")) {
            int eq = segment.indexOf('=');
            if (eq > 0) {
                params.add(new String[]{segment.substring(0, eq), segment.substring(eq + 1)});
            }
        }
        return params;
    }
}
