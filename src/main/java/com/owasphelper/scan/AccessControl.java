package com.owasphelper.scan;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.owasphelper.model.OwaspCategory;
import com.owasphelper.model.OwaspFinding;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The two-user access-control check: re-send a request that was authenticated as one user as a second user
 * (or with no session), and compare the responses. If the second user, or an unauthenticated client,
 * receives the same response as the first user, the server isn't enforcing access control.
 *
 * <p>This class is pure logic with no Burp API calls that send traffic: it rewrites a request's auth
 * headers ({@link #asSecondUser}, {@link #asNoAuth}), judges a pair of responses ({@link #assess}), and
 * turns a judgement into a finding. The dashboard does the sending (scope-gated and confirmed), so the
 * decision logic here can be tested without Burp.</p>
 *
 * <p>Only requests that were themselves authenticated are worth testing ({@link #hasAuth}); re-sending an
 * anonymous request proves nothing, because its page is public to everyone. Responses are never copied into
 * a finding's text, so no site content leaks into the advisory or a report.</p>
 */
public final class AccessControl {

    /** Bodies are compared up to this length, so a huge response can't make the comparison slow. */
    private static final int MAX_COMPARE_CHARS = 100_000;
    /** Shortest body that a match is trusted on, so two empty or tiny 200s don't read as "the same data". */
    private static final int MIN_BODY_CHARS = 16;
    /** For a "possible" lead: how close the two bodies' lengths must be (0.95 = within 5%). */
    private static final double POSSIBLE_LENGTH_RATIO = 0.95;

    private static final Pattern WHITESPACE = Pattern.compile("\\s+");

    /** Phrases that mark an access-denied or login-required page, so a 200 error page still reads as blocked. */
    private static final Pattern DENIAL = Pattern.compile(
            "access denied|not authori[sz]ed|unauthori[sz]ed|forbidden|permission denied|not permitted"
                    + "|you (?:do not|don't) have (?:permission|access)|must (?:log ?in|sign ?in)"
                    + "|please (?:log ?in|sign ?in)|authentication required|login required|not logged in"
                    + "|session (?:expired|timed out)|invalid (?:session|token|credentials)",
            Pattern.CASE_INSENSITIVE);

    /** A redirect Location that points at a login/auth page, so a 302 to sign-in reads as blocked. */
    private static final Pattern LOGIN_LOCATION = Pattern.compile(
            "login|log-in|signin|sign-in|sign_in|/auth|/sso|/account/login|session", Pattern.CASE_INSENSITIVE);

    private AccessControl() {
    }

    /** The second user's session: a {@code Cookie} header value, an {@code Authorization} header value, or both. */
    public record SecondUser(String cookie, String authorization) {

        public boolean isEmpty() {
            return blank(cookie) && blank(authorization);
        }

        private static boolean blank(String s) {
            return s == null || s.isBlank();
        }
    }

    /** What the comparison of the first user's response with a re-sent one shows. */
    public enum Result {
        /** The re-sent response is the same as the first user's: access control is not enforced. */
        CONFIRMED,
        /** The responses are close but not identical: worth checking by hand. */
        POSSIBLE,
        /** The re-sent request was blocked, errored, or returned clearly different content: no lead. */
        NONE
    }

    /** Whether the second user's session still works, from a request sent with and without it. */
    public enum SessionStatus {
        /** The session reached the application (logged in). */
        ACTIVE,
        /** The server returned a login or denied response, so the session is wrong or expired. */
        INVALID,
        /** Can't tell, for example because the test page is public to everyone. */
        UNKNOWN
    }

    /** True when the request carries a session to swap or drop: a {@code Cookie} or {@code Authorization} header. */
    public static boolean hasAuth(HttpRequest request) {
        try {
            return request != null && (request.hasHeader("Cookie") || request.hasHeader("Authorization"));
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** GET/HEAD/OPTIONS only: the methods safe to re-send for an access check without changing data. */
    public static boolean isReadOnlyMethod(String method) {
        if (method == null) {
            return false;
        }
        switch (method.toUpperCase(Locale.ROOT)) {
            case "GET":
            case "HEAD":
            case "OPTIONS":
                return true;
            default:
                return false;
        }
    }

    /**
     * The request re-cast as the second user: their {@code Cookie} and/or {@code Authorization} replace the
     * originals, and <b>any auth header the second user did not supply is removed</b>. Otherwise the first
     * user's own credential would ride along, so the server would still see the first user and every request
     * would look like broken access control (a false positive). If the second user needs a header we drop,
     * their session will simply read as not-active in the session test, which is the correct signal.
     */
    public static HttpRequest asSecondUser(HttpRequest request, SecondUser user) {
        HttpRequest r = request;
        if (user.cookie() != null && !user.cookie().isBlank()) {
            r = r.withUpdatedHeader("Cookie", user.cookie().trim());
        } else {
            r = r.withRemovedHeader("Cookie");
        }
        if (user.authorization() != null && !user.authorization().isBlank()) {
            r = r.withUpdatedHeader("Authorization", user.authorization().trim());
        } else {
            r = r.withRemovedHeader("Authorization");
        }
        return r;
    }

    /** The request with its {@code Cookie} and {@code Authorization} headers removed, so it runs unauthenticated. */
    public static HttpRequest asNoAuth(HttpRequest request) {
        return request.withRemovedHeader("Cookie").withRemovedHeader("Authorization");
    }

    /**
     * Compares the first user's response ({@code original}) with the one a re-sent request produced
     * ({@code candidate}). {@link Result#CONFIRMED} means the candidate received the same data;
     * {@link Result#POSSIBLE} means it is close enough to check by hand; {@link Result#NONE} means it was
     * blocked, errored, or clearly different.
     */
    public static Result assess(HttpResponse original, HttpResponse candidate) {
        if (original == null || candidate == null) {
            return Result.NONE;
        }
        if (isBlocked(candidate, original)) {
            return Result.NONE; // refused, bounced to login, or an access-denied page
        }
        if (!is2xx(original.statusCode()) || !is2xx(candidate.statusCode())) {
            return Result.NONE; // only a successful re-response can show the data was served
        }
        String a = normalize(body(original));
        String b = normalize(body(candidate));
        if (a.length() < MIN_BODY_CHARS) {
            return Result.NONE; // too little content to judge
        }
        if (a.equals(b)) {
            return Result.CONFIRMED;
        }
        return lengthRatio(a, b) >= POSSIBLE_LENGTH_RATIO ? Result.POSSIBLE : Result.NONE;
    }

    /**
     * True when the endpoint is <b>public</b>: a client with no session received the first user's data
     * ({@code noSession} is a success with the same body as {@code original}). A page like this served to the
     * second user is not broken access control, because anyone can already read it, so the caller must not
     * raise a second-user finding for it. Uses the strict {@link Result#CONFIRMED} match (identical bodies bar
     * whitespace), so a mere similar-size page does not suppress a real lead.
     */
    public static boolean servedWithoutSession(HttpResponse original, HttpResponse noSession) {
        return noSession != null && assess(original, noSession) == Result.CONFIRMED;
    }

    /**
     * True when a response looks like the server refused the request: status {@code 401}/{@code 403}, a
     * redirect to a login page, or a denial/login message in the body that {@code baseline} doesn't also
     * carry (so a page that always links to "sign in" isn't mistaken for a denial). {@code baseline} may be
     * null.
     */
    public static boolean isBlocked(HttpResponse candidate, HttpResponse baseline) {
        if (candidate == null) {
            return false;
        }
        int status = candidate.statusCode();
        if (status == 401 || status == 403) {
            return true;
        }
        if (status >= 300 && status < 400 && redirectsToLogin(candidate)) {
            return true;
        }
        String baselineBody = baseline == null ? "" : body(baseline);
        return DENIAL.matcher(body(candidate)).find() && !DENIAL.matcher(baselineBody).find();
    }

    /**
     * Judges whether the second user's session still works, from the same request sent once WITH the session
     * ({@code withSession}) and once with NO session ({@code noSession}).
     *
     * <ul>
     *   <li>{@link SessionStatus#INVALID} — the with-session response is a login/denied page, so the cookie
     *       is wrong or expired;</li>
     *   <li>{@link SessionStatus#ACTIVE} — the with-session response succeeds and differs from the
     *       anonymous one (or the anonymous one was blocked), so the session reached the app;</li>
     *   <li>{@link SessionStatus#UNKNOWN} — can't tell, for example a public page that looks the same with
     *       or without the session.</li>
     * </ul>
     */
    public static SessionStatus checkSession(HttpResponse withSession, HttpResponse noSession) {
        if (withSession == null) {
            return SessionStatus.UNKNOWN;
        }
        if (isBlocked(withSession, noSession)) {
            return SessionStatus.INVALID;
        }
        if (!is2xx(withSession.statusCode())) {
            return SessionStatus.UNKNOWN; // an odd status (error, redirect elsewhere): can't conclude
        }
        if (noSession != null && isBlocked(noSession, null)) {
            return SessionStatus.ACTIVE; // anonymous was refused, the session wasn't
        }
        if (noSession != null) {
            String withBody = normalize(body(withSession));
            String noBody = normalize(body(noSession));
            if (withBody.length() >= MIN_BODY_CHARS && !withBody.equals(noBody)) {
                return SessionStatus.ACTIVE; // the session changed the response, so it is logged in
            }
        }
        return SessionStatus.UNKNOWN;
    }

    /**
     * Builds the finding for an access-check result. {@code missingAuth} tells the second-user test
     * (broken access control) from the no-session test (missing authentication). The responses supply only
     * status codes and lengths for the detail; their bodies are never copied in, so no site content leaks.
     */
    public static OwaspFinding finding(boolean missingAuth, Result result, HttpResponse original,
                                       HttpResponse candidate) {
        boolean confirmed = result == Result.CONFIRMED;
        OwaspCategory category = missingAuth
                ? OwaspCategory.AUTHENTICATION_FAILURES : OwaspCategory.BROKEN_ACCESS_CONTROL;
        String name = "[access check] " + (missingAuth
                ? (confirmed ? "Missing authentication: endpoint served data with no session"
                             : "Possible missing authentication")
                : (confirmed ? "Broken access control: a second user received the same response"
                             : "Possible broken access control (second user)"));

        String who = missingAuth ? "an unauthenticated client (no session)" : "a second user's session";
        String verdict = confirmed
                ? "<p><b>The two responses are the same</b>, so " + who + " received the first user's data. "
                + "The server is not enforcing access control on this request. <b>Verify it yourself</b> before "
                + "reporting.</p>"
                : "<p>The two responses are a similar size but <b>not identical</b>. Re-send the request as " + who
                + " and compare the responses by hand (Burp Comparer helps) to decide whether protected data was "
                + "served.</p>";
        String facts = "<p>First user's response: HTTP " + original.statusCode() + ", "
                + bodyLength(original) + " bytes. Re-sent response: HTTP " + candidate.statusCode() + ", "
                + bodyLength(candidate) + " bytes.</p>"
                + "<p>The re-sent request and its response are attached as the evidence for this finding.</p>";
        String remediation = missingAuth
                ? "<p>Require a valid session on this endpoint and reject requests without one. Do not rely on the "
                + "client hiding the link.</p>"
                : "<p>Enforce access control on the server for every request: confirm the authenticated user owns "
                + "or may access the object before returning it, and reject the request otherwise.</p>";

        return OwaspFinding.of(category, name)
                .severity(confirmed ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM)
                .confidence(confirmed ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE)
                .detail(verdict + facts)
                .remediation(remediation)
                .endpointSpecific()
                .build();
    }

    // ---- helpers ----

    private static boolean redirectsToLogin(HttpResponse response) {
        try {
            for (HttpHeader h : response.headers()) {
                if (h != null && "location".equalsIgnoreCase(h.name()) && h.value() != null
                        && LOGIN_LOCATION.matcher(h.value()).find()) {
                    return true;
                }
            }
        } catch (RuntimeException e) {
            return false;
        }
        return false;
    }

    private static boolean is2xx(int status) {
        return status >= 200 && status < 300;
    }

    private static String body(HttpResponse response) {
        try {
            String b = response.bodyToString();
            if (b == null) {
                return "";
            }
            return b.length() > MAX_COMPARE_CHARS ? b.substring(0, MAX_COMPARE_CHARS) : b;
        } catch (RuntimeException e) {
            return "";
        }
    }

    private static int bodyLength(HttpResponse response) {
        try {
            return response.body() == null ? 0 : response.body().length();
        } catch (RuntimeException e) {
            return 0;
        }
    }

    /** Lower-cased? No: keeps case, collapses each run of whitespace to one space and trims. */
    static String normalize(String body) {
        return WHITESPACE.matcher(body).replaceAll(" ").strip();
    }

    static double lengthRatio(String a, String b) {
        int la = a.length();
        int lb = b.length();
        if (la == 0 || lb == 0) {
            return 0;
        }
        return (double) Math.min(la, lb) / Math.max(la, lb);
    }
}
