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

/** Cryptographic failures and security misconfiguration: inspects Set-Cookie attributes (Secure, HttpOnly, SameSite). */
public final class CookieSecurityCheck implements Check {

    @Override
    public String id() {
        return "cookie-security";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();

        for (String setCookie : Http.headerValues(ctx.responseHeaders, "Set-Cookie")) {
            if (setCookie == null || setCookie.isBlank()) {
                continue;
            }
            String[] parts = setCookie.split(";");
            String nameValue = parts[0].trim();
            int eq = nameValue.indexOf('=');
            String cookieName = eq >= 0 ? nameValue.substring(0, eq).trim() : nameValue;
            String cookieValue = eq >= 0 ? nameValue.substring(eq + 1).trim() : "";
            if (cookieName.isEmpty()) {
                continue;
            }

            boolean secure = false;
            boolean httpOnly = false;
            boolean sameSite = false;
            boolean cleared = cookieValue.isEmpty();
            for (int i = 1; i < parts.length; i++) {
                String attr = parts[i].trim().toLowerCase(Locale.ROOT);
                if (attr.equals("secure")) {
                    secure = true;
                } else if (attr.equals("httponly")) {
                    httpOnly = true;
                } else if (attr.startsWith("samesite")) {
                    sameSite = true;
                } else if (attr.equals("max-age=0") || attr.startsWith("max-age=-")) {
                    cleared = true; // Max-Age=0 (or negative) deletes the cookie
                } else if (attr.startsWith("expires=") && attr.contains("1970")) {
                    cleared = true; // epoch Expires deletes the cookie
                }
            }

            // A cookie being deleted on logout (empty value, Max-Age=0, or an epoch-1970 Expires) holds no
            // session data, so its missing flags are not a real risk. Skip it to cut noise.
            if (cleared) {
                continue;
            }

            boolean csrfToken = isCsrfTokenCookie(cookieName);
            boolean sessionish = !csrfToken && looksLikeSession(cookieName);
            List<Marker> markers = Http.markersForIgnoreCase(ctx.responseString, cookieName + "=", 3);
            String safeName = Html.escape(cookieName);

            if (ctx.https && !secure) {
                findings.add(OwaspFinding.of(OwaspCategory.CRYPTOGRAPHIC_FAILURES, "Cookie without Secure flag: " + cookieName)
                        .severity(sessionish ? AuditIssueSeverity.MEDIUM : AuditIssueSeverity.LOW)
                        .confidence(AuditIssueConfidence.FIRM)
                        .detail("<p>The cookie <code>" + safeName + "</code> is set over HTTPS without the "
                                + "<code>Secure</code> attribute, so it can be transmitted over unencrypted HTTP and "
                                + "intercepted.</p>")
                        .remediation("<p>Add the <code>Secure</code> attribute so the cookie is only sent over HTTPS.</p>")
                        .responseMarkers(markers)
                        .build());
            }

            // CSRF token cookies (XSRF-TOKEN in Angular, Laravel and Spring; csrftoken in Django) must be
            // readable by page script, and HttpOnly would add nothing: script that could read the token
            // could already send forged requests itself.
            if (!httpOnly && !csrfToken) {
                findings.add(OwaspFinding.of(OwaspCategory.SECURITY_MISCONFIGURATION, "Cookie without HttpOnly flag: " + cookieName)
                        .severity(sessionish ? AuditIssueSeverity.MEDIUM : AuditIssueSeverity.LOW)
                        .confidence(AuditIssueConfidence.FIRM)
                        .detail("<p>The cookie <code>" + safeName + "</code> does not set <code>HttpOnly</code>, so it "
                                + "is accessible to client-side JavaScript and can be stolen via XSS.</p>")
                        .remediation("<p>Add the <code>HttpOnly</code> attribute unless the cookie must be read by "
                                + "JavaScript.</p>")
                        .responseMarkers(markers)
                        .build());
            }

            if (!sameSite) {
                findings.add(OwaspFinding.of(OwaspCategory.SECURITY_MISCONFIGURATION, "Cookie without SameSite attribute: " + cookieName)
                        .severity(AuditIssueSeverity.LOW)
                        .confidence(AuditIssueConfidence.FIRM)
                        .detail("<p>The cookie <code>" + safeName + "</code> does not set a <code>SameSite</code> "
                                + "attribute, which weakens protection against cross-site request forgery (CSRF).</p>")
                        .remediation("<p>Set <code>SameSite=Lax</code> or <code>SameSite=Strict</code> as "
                                + "appropriate for the cookie's purpose.</p>")
                        .responseMarkers(markers)
                        .build());
            }
        }

        return findings;
    }

    private static boolean looksLikeSession(String name) {
        for (String token : tokenize(name)) {
            switch (token) {
                case "sid":
                case "ssid":
                case "sessid":
                case "sess":
                case "auth":
                case "jwt":
                case "token":
                    return true;
                default:
                    if (token.startsWith("session") || token.startsWith("jsession")
                            || token.startsWith("phpsessid") || token.startsWith("authtoken")
                            || token.startsWith("accesstoken")) {
                        return true;
                    }
            }
        }
        return false;
    }

    private static boolean isCsrfTokenCookie(String name) {
        for (String token : tokenize(name)) {
            if (token.contains("csrf") || token.contains("xsrf")) {
                return true;
            }
        }
        return false;
    }

    /**
     * Splits a cookie name into lower-case tokens on non-alphanumerics and camelCase boundaries, so
     * {@code sessionId} and {@code X-Auth-Token} yield session tokens while {@code inside_banner} (which
     * merely contains "sid") and {@code author_pref} (which contains "auth") do not.
     */
    private static List<String> tokenize(String name) {
        StringBuilder spaced = new StringBuilder(name.length() + 8);
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (i > 0 && Character.isUpperCase(c)
                    && (Character.isLowerCase(name.charAt(i - 1)) || Character.isDigit(name.charAt(i - 1)))) {
                spaced.append(' ');
            }
            spaced.append(c);
        }
        List<String> tokens = new ArrayList<>();
        for (String t : spaced.toString().toLowerCase(Locale.ROOT).split("[^a-z0-9]+")) {
            if (!t.isEmpty()) {
                tokens.add(t);
            }
        }
        return tokens;
    }
}
