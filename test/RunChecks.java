import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Marker;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;

import com.owasphelper.ai.AttackSurface;
import com.owasphelper.model.OwaspEdition;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.scan.AccessControl;
import com.owasphelper.scan.CheckToggle;
import com.owasphelper.scan.Checks;
import com.owasphelper.scan.OwaspPassiveScanCheck;
import com.owasphelper.scan.checks.ActiveReflectedXssCheck;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Standalone functional harness (NOT part of the extension jar). It installs a fake
 * Montoya object factory and builds interface proxies so the real checks can run against
 * synthetic requests/responses outside Burp.
 */
public class RunChecks {

    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) {
        installFakeFactory();

        OwaspPassiveScanCheck scan = new OwaspPassiveScanCheck(Checks.all(), null, null, () -> OwaspEdition.OWASP_2025);

        // 1. HTML response with no security headers -> five A05 header findings.
        List<OwaspFinding> f1 = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html")), "<html><body>hi</body></html>"));
        check("missing security headers (5)", countName(f1, "Missing ") >= 5);
        check("no cookie findings on headerless response", countCat(f1, "A02") == 1 || countName(f1, "Cookie") == 0);

        // 2. HTTPS HTML response that sets every header -> no header/HSTS findings.
        List<OwaspFinding> f2 = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(
                        h("Content-Type", "text/html"),
                        h("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                        h("X-Content-Type-Options", "nosniff"),
                        h("Referrer-Policy", "no-referrer"),
                        h("Permissions-Policy", "geolocation=()"),
                        h("Strict-Transport-Security", "max-age=31536000; includeSubDomains")),
                        "<html>ok</html>"));
        check("hardened response -> zero findings", f2.isEmpty());

        // 3. HSTS missing on HTTPS.
        List<OwaspFinding> f3 = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html")), "<html>x</html>"));
        check("HSTS not enforced", countName(f3, "Strict Transport Security") >= 1);

        // 4. Insecure cookie over HTTPS.
        List<OwaspFinding> f4 = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "application/json"),
                        h("Set-Cookie", "sessionid=abc123; Path=/")), "{}"));
        check("cookie missing Secure", countName(f4, "Cookie without Secure flag: sessionid") == 1);
        check("cookie missing HttpOnly", countName(f4, "Cookie without HttpOnly flag: sessionid") == 1);
        check("cookie missing SameSite", countName(f4, "Cookie without SameSite attribute: sessionid") == 1);

        // 5. CORS wildcard + credentials.
        List<OwaspFinding> f5 = run(scan, req("GET", "https://api.ex.com/data", "api.ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "application/json"),
                        h("Access-Control-Allow-Origin", "*"),
                        h("Access-Control-Allow-Credentials", "true")), "{}"));
        check("CORS wildcard+credentials flagged", countName(f5, "wildcard origin combined with credentials") == 1);

        // 5b. CORS reflected origin + credentials.
        List<OwaspFinding> f5b = run(scan, req("GET", "https://api.ex.com/data", "api.ex.com", true,
                        List.of(h("Origin", "https://evil.com"))),
                resp(200, List.of(h("Content-Type", "application/json"),
                        h("Access-Control-Allow-Origin", "https://evil.com"),
                        h("Access-Control-Allow-Credentials", "true")), "{}"));
        check("CORS reflected origin+credentials", countName(f5b, "reflects the request Origin") >= 1);

        // 6. SQL error in body.
        List<OwaspFinding> f6 = run(scan, req("GET", "https://ex.com/search?q=1", "ex.com", true, List.of()),
                resp(500, List.of(h("Content-Type", "text/html")),
                        "<html>You have an error in your SQL syntax; near 'x'</html>"));
        check("SQL error disclosed", countName(f6, "Database error message disclosed") == 1);

        // 7. Version disclosure header.
        List<OwaspFinding> f7 = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "application/json"),
                        h("Server", "nginx/1.25.3"),
                        h("X-Powered-By", "PHP/8.1.2")), "{}"));
        check("Server version disclosure", countName(f7, "Software/version disclosure in Server header") == 1);
        check("X-Powered-By disclosure", countName(f7, "Software/version disclosure in X-Powered-By header") == 1);

        // 8. Reflected parameter value in HTML.
        List<OwaspFinding> f8 = run(scan,
                req("GET", "https://ex.com/s?term=reflectme12345", "ex.com", true, List.of(),
                        param(HttpParameterType.URL, "term", "reflectme12345")),
                resp(200, List.of(h("Content-Type", "text/html")),
                        "<html>results for reflectme12345</html>"));
        check("reflected input detected", countName(f8, "reflected in response: term") == 1);

        // 9. Password field over cleartext HTTP.
        List<OwaspFinding> f9 = run(scan, req("GET", "http://ex.com/login", "ex.com", false, List.of()),
                resp(200, List.of(h("Content-Type", "text/html")),
                        "<form><input type=\"password\" name=\"pw\"></form>"));
        check("password over HTTP", countName(f9, "Password field served over cleartext HTTP") == 1);

        // 10. Session token in URL.
        List<OwaspFinding> f10 = run(scan,
                req("GET", "https://ex.com/app;jsessionid=0123456789ABCDEF", "ex.com", true, List.of(),
                        param(HttpParameterType.URL, "jsessionid", "0123456789ABCDEF")),
                resp(200, List.of(h("Content-Type", "text/html")), "<html>app</html>"));
        check("session token in URL", countName(f10, "Session token or credential in URL: jsessionid") == 1);

        // 11. Mixed content on an HTTPS page.
        List<OwaspFinding> f11 = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html")),
                        "<html><head><script src=\"http://cdn.example.com/a.js\"></script></head></html>"));
        check("mixed content detected", countName(f11, "Mixed content") == 1);

        // 12. Directory listing.
        List<OwaspFinding> f12 = run(scan, req("GET", "https://ex.com/uploads/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html")),
                        "<html><head><title>Index of /uploads</title></head>"
                                + "<body><h1>Index of /uploads</h1><a href=\"../\">Parent Directory</a></body></html>"));
        check("directory listing detected", countName(f12, "Directory listing enabled") == 1);

        // 13. Technology fingerprint via cookie name.
        List<OwaspFinding> f13 = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html"), h("Set-Cookie", "PHPSESSID=abc; Path=/")),
                        "<html>x</html>"));
        check("tech fingerprint via cookie", countName(f13, "Technology disclosed via cookie name: PHPSESSID") == 1);

        // 14. Sensitive data (AWS key) in body.
        List<OwaspFinding> f14 = run(scan, req("GET", "https://ex.com/config", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "application/json")),
                        "{\"key\":\"AKIAIOSFODNN7EXAMPLE\"}"));
        check("AWS key exposure detected", countName(f14, "AWS access key ID") == 1);

        // 15-18. Active reflected-XSS check across reflection contexts.
        check("active XSS: raw reflection -> issue", activeIssueCount("RAW") == 1);
        check("active XSS: encoded reflection -> no issue", activeIssueCount("ENCODED") == 0);
        check("active XSS: non-HTML reflection -> no issue", activeIssueCount("JSON") == 0);
        check("active XSS: no reflection -> no issue", activeIssueCount("NONE") == 0);

        // 15b. Attribute-context classification: break out only when the delimiting quote survives raw.
        check("active XSS: double-quoted attr breakout -> issue", activeIssueCount("ATTR_DQ_BREAKOUT") == 1);
        check("active XSS: single-quoted attr breakout -> issue", activeIssueCount("ATTR_SQ_BREAKOUT") == 1);
        check("active XSS: single-quoted attr, quote encoded -> no issue", activeIssueCount("ATTR_SQ_SAFE") == 0);
        check("active XSS: double-quoted attr, quote encoded -> no issue", activeIssueCount("ATTR_DQ_SAFE") == 0);

        // 19. Logout cookie (empty value + Max-Age=0) is not flagged for missing flags.
        List<OwaspFinding> f19 = run(scan, req("GET", "https://ex.com/logout", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html"),
                        h("Set-Cookie", "sessionid=; Path=/; Max-Age=0")), "<html>bye</html>"));
        check("logout cookie not flagged", countName(f19, "Cookie without") == 0);

        // 20. data-src is not mixed content (lazy-load attribute, not fetched at render time).
        List<OwaspFinding> f20 = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html")),
                        "<img data-src=\"http://cdn.example.com/a.jpg\">"));
        check("data-src not flagged as mixed content", countName(f20, "Mixed content") == 0);

        // 20b. a genuine src over http is still mixed content.
        List<OwaspFinding> f20b = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html")),
                        "<img src=\"http://cdn.example.com/a.jpg\">"));
        check("genuine http src still flagged", countName(f20b, "Mixed content") == 1);

        // 21. CSP set via <meta http-equiv> suppresses the missing-CSP finding.
        List<OwaspFinding> f21 = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html"), h("X-Content-Type-Options", "nosniff")),
                        "<html><head><meta http-equiv=\"Content-Security-Policy\" "
                                + "content=\"default-src 'self'\"></head></html>"));
        check("CSP meta suppresses missing-CSP", countName(f21, "Missing Content-Security-Policy") == 0);

        // 22. Cookie whose name only contains "sid"/"auth" as a substring is not rated as a session cookie.
        List<OwaspFinding> f22 = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html"),
                        h("Set-Cookie", "inside_banner=1; Path=/")), "<html>x</html>"));
        OwaspFinding noiseSecure = firstNamed(f22, "Cookie without Secure flag: inside_banner");
        check("non-session cookie rated Low", noiseSecure != null && noiseSecure.severity().name().equals("LOW"));

        List<OwaspFinding> f22b = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html"),
                        h("Set-Cookie", "sessionid=1; Path=/")), "<html>x</html>"));
        OwaspFinding sessSecure = firstNamed(f22b, "Cookie without Secure flag: sessionid");
        check("session cookie rated Medium", sessSecure != null && sessSecure.severity().name().equals("MEDIUM"));

        // 23. A product name with an incidental digit (AmazonS3) is not reported as version disclosure.
        List<OwaspFinding> f23 = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "application/json"), h("Server", "AmazonS3")), "{}"));
        check("product name with digit not flagged as version",
                countName(f23, "Software/version disclosure in Server header") == 0);

        // 24. Session token carried as a path/matrix parameter (;jsessionid=...), not a query parameter.
        List<OwaspFinding> f24 = run(scan,
                req("GET", "https://ex.com/app;jsessionid=0123456789ABCDEF", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html")), "<html>app</html>"));
        check("session token in URL path", countName(f24, "Session token or credential in URL: jsessionid") == 1);

        // 25. Per-check toggle: a disabled check is skipped, the others still run.
        HttpRequest cReq = req("GET", "https://ex.com/", "ex.com", true, List.of());
        HttpResponse cResp = resp(200, List.of(h("Content-Type", "text/html"),
                h("Set-Cookie", "sessionid=abc; Path=/")), "<html>x</html>");
        List<OwaspFinding> allOn = runToggled(cReq, cResp, id -> true);
        List<OwaspFinding> cookieOff = runToggled(cReq, cResp, id -> !id.equals("cookie-security"));
        check("cookie check runs when enabled", countName(allOn, "Cookie without") >= 1);
        check("disabled check is skipped", countName(cookieOff, "Cookie without") == 0);
        check("other checks still run when one is disabled", countName(cookieOff, "Missing ") >= 1);

        newChecksTests();
        accessControlChecks();
        scopeChecks();

        System.out.println();
        System.out.println("RESULTS: " + passed + " passed, " + failed + " failed");
        if (failed > 0) {
            System.exit(1);
        }
    }

    // ---- debug pages, weak CSP and open redirect ----

    private static void newChecksTests() {
        OwaspPassiveScanCheck scan = new OwaspPassiveScanCheck(Checks.all(), null, null,
                () -> OwaspEdition.OWASP_2025);
        List<HttpHeader> html = List.of(h("Content-Type", "text/html"));

        // Debug pages: Werkzeug (High), phpinfo, Django; and a plain mention of a framework is not flagged.
        List<OwaspFinding> werk = run(scan, req("GET", "https://ex.com/x", "ex.com", true, List.of()),
                resp(500, html, "<html><body>Werkzeug Debugger<div>The debugger caught an exception</div>"
                        + "<div class=pin-container>Console Locked</div></body></html>"));
        check("debug: Werkzeug debugger flagged", countName(werk, "Werkzeug interactive debugger") == 1);
        check("debug: Werkzeug is High", werk.stream().anyMatch(f -> f.name().contains("Werkzeug")
                && f.severity().name().equals("HIGH")));

        List<OwaspFinding> php = run(scan, req("GET", "https://ex.com/info.php", "ex.com", true, List.of()),
                resp(200, html, "<html><head><title>phpinfo()</title></head><body>PHP Version 8.2.1 "
                        + "Configuration</body></html>"));
        check("debug: phpinfo flagged", countName(php, "phpinfo() output exposed") == 1);

        List<OwaspFinding> dj = run(scan, req("GET", "https://ex.com/boom", "ex.com", true, List.of()),
                resp(500, html, "<html><body>You're seeing this error because you have DEBUG = True in your "
                        + "Django settings</body></html>"));
        check("debug: Django debug page flagged", countName(dj, "Django debug page") == 1);

        List<OwaspFinding> plain = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html"),
                        h("Content-Security-Policy", "default-src 'self'"),
                        h("X-Content-Type-Options", "nosniff"), h("Referrer-Policy", "no-referrer"),
                        h("Permissions-Policy", "geolocation=()"),
                        h("Strict-Transport-Security", "max-age=31536000")),
                        "<html>We use the Werkzeug library in our stack.</html>"));
        check("debug: plain framework mention not flagged", countName(plain, "debugger") == 0
                && countName(plain, "Werkzeug") == 0);

        // Spring Actuator JSON.
        List<OwaspFinding> act = run(scan, req("GET", "https://ex.com/actuator", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "application/vnd.spring-boot.actuator.v3+json")),
                        "{\"_links\":{\"self\":{\"href\":\"/actuator\"},\"env\":{\"href\":\"/actuator/env\"}}}"));
        check("debug: Spring Actuator flagged", countName(act, "Spring Boot Actuator") == 1);

        // Weak CSP: unsafe-inline in script-src is reported; a solid policy is not.
        List<OwaspFinding> weakCsp = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html"),
                        h("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'"),
                        h("X-Content-Type-Options", "nosniff"), h("Referrer-Policy", "no-referrer"),
                        h("Permissions-Policy", "geolocation=()"),
                        h("Strict-Transport-Security", "max-age=31536000")),
                        "<html>ok</html>"));
        check("csp: unsafe-inline flagged weak", countName(weakCsp, "Weak Content-Security-Policy") == 1);
        check("csp: present CSP is not 'missing'", countName(weakCsp, "Missing Content-Security-Policy") == 0);

        List<OwaspFinding> wildCsp = run(scan, req("GET", "https://ex.com/", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "text/html"),
                        h("Content-Security-Policy", "script-src *"),
                        h("X-Content-Type-Options", "nosniff"), h("Referrer-Policy", "no-referrer"),
                        h("Permissions-Policy", "geolocation=()"),
                        h("Strict-Transport-Security", "max-age=31536000")),
                        "<html>ok</html>"));
        check("csp: wildcard script-src flagged weak", countName(wildCsp, "Weak Content-Security-Policy") == 1);

        // Open redirect: an external-capable target taken from a redirect parameter is a lead; a same-site
        // relative target and a non-redirect parameter are not.
        List<OwaspFinding> orExt = run(scan,
                req("GET", "https://ex.com/go?next=https://evil.example/x", "ex.com", true, List.of(),
                        param(HttpParameterType.URL, "next", "https://evil.example/x")),
                resp(302, List.of(h("Location", "https://evil.example/x")), ""));
        check("redirect: external target via next flagged", countName(orExt, "open redirect via next") == 1);

        List<OwaspFinding> orRel = run(scan,
                req("GET", "https://ex.com/go?next=/dashboard", "ex.com", true, List.of(),
                        param(HttpParameterType.URL, "next", "/dashboard")),
                resp(302, List.of(h("Location", "/dashboard")), ""));
        check("redirect: same-site relative target not flagged", countName(orRel, "open redirect") == 0);

        List<OwaspFinding> orNonParam = run(scan,
                req("GET", "https://ex.com/go?q=hello", "ex.com", true, List.of(),
                        param(HttpParameterType.URL, "q", "hello")),
                resp(302, List.of(h("Location", "https://evil.example/x")), ""));
        check("redirect: non-redirect parameter not flagged", countName(orNonParam, "open redirect") == 0);

        List<OwaspFinding> orNo302 = run(scan,
                req("GET", "https://ex.com/go?next=https://evil.example/x", "ex.com", true, List.of(),
                        param(HttpParameterType.URL, "next", "https://evil.example/x")),
                resp(200, List.of(h("Content-Type", "text/html")), "<html>ok</html>"));
        check("redirect: no finding without a 3xx+Location", countName(orNo302, "open redirect") == 0);
    }

    // ---- two-user access-control check ----

    private static void accessControlChecks() {
        String alice = "{\"orderId\":1042,\"user\":\"alice\",\"total\":\"$149.99\",\"address\":\"12 Oak St\"}";

        // assess(): the three outcomes plus the "blocked" and "different" cases that produce nothing.
        check("access: identical 2xx -> CONFIRMED",
                AccessControl.assess(aResp(200, alice), aResp(200, alice)) == AccessControl.Result.CONFIRMED);
        check("access: 403 -> NONE",
                AccessControl.assess(aResp(200, alice), aResp(403, "no")) == AccessControl.Result.NONE);
        check("access: 'access denied' body -> NONE", AccessControl.assess(aResp(200, alice),
                aResp(200, "Access denied, please log in")) == AccessControl.Result.NONE);
        check("access: different content -> NONE", AccessControl.assess(aResp(200, alice),
                aResp(200, "{\"orderId\":7,\"user\":\"bob\"}")) == AccessControl.Result.NONE);
        check("access: near-identical length -> POSSIBLE", AccessControl.assess(
                aResp(200, alice + " tokenAAAAAAAAAA"), aResp(200, alice + " tokenBBBBBBBBBB"))
                == AccessControl.Result.POSSIBLE);
        check("access: tiny identical body -> NONE",
                AccessControl.assess(aResp(200, "ok"), aResp(200, "ok")) == AccessControl.Result.NONE);
        check("access: candidate 500 -> NONE",
                AccessControl.assess(aResp(200, alice), aResp(500, alice)) == AccessControl.Result.NONE);

        // isReadOnlyMethod()
        check("access: GET read-only", AccessControl.isReadOnlyMethod("get"));
        check("access: POST not read-only", !AccessControl.isReadOnlyMethod("POST"));
        check("access: null method not read-only", !AccessControl.isReadOnlyMethod(null));
        check("access: SecondUser empty", new AccessControl.SecondUser(" ", "").isEmpty());
        check("access: SecondUser non-empty", !new AccessControl.SecondUser("session=x", "").isEmpty());

        // finding(): category, severity, confidence, tag, and no response body leaking into the text.
        HttpResponse leaky = aResp(200, "{\"secret\":\"TOPSECRET-DATA-9\"}");
        OwaspFinding confirmed = AccessControl.finding(false, AccessControl.Result.CONFIRMED, leaky, leaky);
        check("access: bypass is A01 Broken Access Control",
                confirmed.category().name().equals("BROKEN_ACCESS_CONTROL"));
        check("access: confirmed HIGH/FIRM", confirmed.severity().name().equals("HIGH")
                && confirmed.confidence().name().equals("FIRM"));
        check("access: finding tagged [access check]", confirmed.name().startsWith("[access check]"));
        check("access: endpoint-specific", confirmed.endpointSpecific());
        check("access: body not leaked into detail", !confirmed.detail().contains("TOPSECRET-DATA-9"));
        OwaspFinding possible = AccessControl.finding(true, AccessControl.Result.POSSIBLE, leaky, leaky);
        check("access: missing-auth is A07 Authentication Failures",
                possible.category().name().equals("AUTHENTICATION_FAILURES"));
        check("access: possible MEDIUM/TENTATIVE", possible.severity().name().equals("MEDIUM")
                && possible.confidence().name().equals("TENTATIVE"));

        // isBlocked(): status and body-based refusal detection, with the baseline comparison.
        check("access: 403 is blocked", AccessControl.isBlocked(aResp(403, "no"), null));
        check("access: 'please sign in' body is blocked",
                AccessControl.isBlocked(aResp(200, "Please sign in to continue"), aResp(200, "welcome alice")));
        check("access: normal 200 is not blocked",
                !AccessControl.isBlocked(aResp(200, "welcome alice, order 1042"), null));
        check("access: denial shared with baseline is not blocked", !AccessControl.isBlocked(
                aResp(200, "menu: sign in | home"), aResp(200, "menu: sign in | home | profile")));

        // checkSession(): the Test-session verdicts.
        check("session: with-session refused -> INVALID", AccessControl.checkSession(
                aResp(401, ""), aResp(401, "")) == AccessControl.SessionStatus.INVALID);
        check("session: logged-in vs anon-blocked -> ACTIVE", AccessControl.checkSession(
                aResp(200, "welcome alice, your orders: 1042"), aResp(403, "forbidden"))
                == AccessControl.SessionStatus.ACTIVE);
        check("session: logged-in differs from anon -> ACTIVE", AccessControl.checkSession(
                aResp(200, "welcome alice, your orders: 1042"), aResp(200, "welcome guest, please sign in"))
                == AccessControl.SessionStatus.ACTIVE);
        check("session: same as anon (public) -> UNKNOWN", AccessControl.checkSession(
                aResp(200, "public landing page, same for everyone"),
                aResp(200, "public landing page, same for everyone")) == AccessControl.SessionStatus.UNKNOWN);
        check("session: no response -> UNKNOWN",
                AccessControl.checkSession(null, aResp(200, "x")) == AccessControl.SessionStatus.UNKNOWN);

        // servedWithoutSession(): is the endpoint public? Gates the second-user finding so a public page
        // (served the same with no session) is not reported as broken access control.
        String pricing = "public pricing page, identical for everyone who visits";
        check("public: identical with no session -> public", AccessControl.servedWithoutSession(
                aResp(200, pricing), aResp(200, pricing)));
        check("public: no-session blocked -> not public", !AccessControl.servedWithoutSession(
                aResp(200, "welcome alice, your orders: 1042"), aResp(403, "forbidden")));
        check("public: no-session different -> not public", !AccessControl.servedWithoutSession(
                aResp(200, "welcome alice, your orders: 1042"), aResp(200, "welcome guest, please sign in")));
        check("public: no no-session response -> not public",
                !AccessControl.servedWithoutSession(aResp(200, pricing), null));
    }

    /** A response with just the fields {@link AccessControl} reads: status and body. */
    private static HttpResponse aResp(int status, String body) {
        Map<String, Object> v = new HashMap<>();
        v.put("statusCode", (short) status);
        v.put("bodyToString", body);
        v.put("headers", List.of());
        return make(HttpResponse.class, v);
    }

    // ---- AI scope analysis: attack-surface summary (names and shapes only, no values) ----

    private static void scopeChecks() {
        check("scope: numeric id -> {id}",
                AttackSurface.normalizePath("https://ex.com/users/1042/orders").equals("/users/{id}/orders"));
        check("scope: uuid -> {id}", AttackSurface.normalizePath(
                "https://ex.com/u/550e8400-e29b-41d4-a716-446655440000").equals("/u/{id}"));
        check("scope: long hex -> {id}",
                AttackSurface.normalizePath("https://ex.com/f/deadbeefdeadbeef").equals("/f/{id}"));
        check("scope: words kept", AttackSurface.normalizePath("https://ex.com/api/login").equals("/api/login"));
        check("scope: query stripped from path",
                AttackSurface.normalizePath("https://ex.com/search?q=1").equals("/search"));
        check("scope: root path", AttackSurface.normalizePath("https://ex.com").equals("/"));

        // A summary must carry endpoint shapes and parameter NAMES, but never a value or a cookie.
        HttpRequestResponse a = rr(
                req("GET", "https://ex.com/users/1042/orders?search=secretval&recordid=9", "ex.com", true,
                        List.of(h("Cookie", "session=TOPSECRET"))),
                resp(200, List.of(h("Content-Type", "application/json"), h("Server", "nginx/1.25")), "{}"));
        String s = AttackSurface.summarize(List.of(a), 150);
        check("scope: path normalized in summary", s.contains("/users/{id}/orders"));
        check("scope: param names present", s.contains("search") && s.contains("recordid"));
        check("scope: needs-session marked", s.contains("[needs session]"));
        check("scope: tech captured", s.contains("nginx"));
        check("scope: host listed", s.contains("ex.com"));
        check("scope: query VALUE not leaked", !s.contains("secretval"));
        check("scope: cookie VALUE not leaked", !s.contains("TOPSECRET"));
        check("scope: empty traffic explained", AttackSurface.summarize(List.of(), 150).contains("No endpoints"));

        // Parameter value TYPES (not values) are annotated.
        HttpRequestResponse typed = rr(
                req("GET", "https://ex.com/p?uid=42&email=a@b.com&flag=true&token=eyJaa.eyJbb.cc", "ex.com", true,
                        List.of()),
                resp(200, List.of(h("Content-Type", "text/html")), "<html></html>"));
        String ts = AttackSurface.summarize(List.of(typed), 150);
        check("scope: numeric type", ts.contains("uid:numeric"));
        check("scope: email type", ts.contains("email:email"));
        check("scope: bool type", ts.contains("flag:bool"));
        check("scope: jwt type", ts.contains("token:jwt"));

        // Behaviour signals: CORS, GraphQL, API version, reflected input.
        HttpRequestResponse signals = rr(
                req("POST", "https://ex.com/api/v2/graphql?q=reflectme123", "ex.com", true, List.of()),
                resp(200, List.of(h("Content-Type", "application/json"), h("Access-Control-Allow-Origin", "*")),
                        "{\"echo\":\"reflectme123\"}"));
        String sg = AttackSurface.summarize(List.of(signals), 150);
        check("scope: CORS wildcard signal", sg.contains("cors:*"));
        check("scope: graphql signal", sg.contains("graphql"));
        check("scope: api-version signal", sg.contains("api-v2"));
        check("scope: reflected-input signal", sg.contains("reflects-input"));

        // The Surface: endpoint labels (drill-down), keys (diff), representatives, and functional areas.
        AttackSurface.Surface surface = AttackSurface.analyze(List.of(
                rr(req("GET", "https://ex.com/api/orders/5", "ex.com", true, List.of()),
                        resp(200, List.of(), "{}")),
                rr(req("GET", "https://ex.com/admin/users", "ex.com", true, List.of()),
                        resp(200, List.of(), "{}"))), 150);
        check("scope: endpoint label normalised", surface.endpointLabels().contains("GET /api/orders/{id}"));
        check("scope: two endpoint keys", surface.endpointKeys().size() == 2);
        check("scope: representative per endpoint", surface.representatives().containsKey("GET /api/orders/{id}"));
        check("scope: areas by first path segment", surface.areaSummaries().containsKey("/api")
                && surface.areaSummaries().containsKey("/admin"));
        check("scope: empty surface is empty", AttackSurface.analyze(List.of(), 150).isEmpty());
    }

    // ---- assertions ----

    private static void check(String label, boolean condition) {
        if (condition) {
            passed++;
            System.out.println("  PASS  " + label);
        } else {
            failed++;
            System.out.println("  FAIL  " + label);
        }
    }

    private static long countName(List<OwaspFinding> findings, String nameSubstring) {
        return findings.stream().filter(f -> f.name().contains(nameSubstring)).count();
    }

    private static OwaspFinding firstNamed(List<OwaspFinding> findings, String nameSubstring) {
        for (OwaspFinding f : findings) {
            if (f.name().contains(nameSubstring)) {
                return f;
            }
        }
        return null;
    }

    private static long countCat(List<OwaspFinding> findings, String code) {
        return findings.stream().filter(f -> f.category().code(OwaspEdition.OWASP_2021).startsWith(code)).count();
    }

    private static List<OwaspFinding> run(OwaspPassiveScanCheck scan, HttpRequest request, HttpResponse response) {
        List<OwaspFinding> collected = new ArrayList<>();
        OwaspPassiveScanCheck instrumented =
                new OwaspPassiveScanCheck(Checks.all(), (f, host, url, evidence) -> collected.add(f), null,
                        () -> OwaspEdition.OWASP_2025);
        instrumented.doCheck(rr(request, response));
        return collected;
    }

    /** Runs the checks with a per-check toggle, collecting the findings the listener receives. */
    private static List<OwaspFinding> runToggled(HttpRequest request, HttpResponse response, CheckToggle toggle) {
        List<OwaspFinding> collected = new ArrayList<>();
        OwaspPassiveScanCheck instrumented =
                new OwaspPassiveScanCheck(Checks.all(), (f, host, url, evidence) -> collected.add(f), null,
                        () -> OwaspEdition.OWASP_2025, toggle);
        instrumented.doCheck(rr(request, response));
        return collected;
    }

    // ---- active-check harness ----

    private static int activeIssueCount(String mode) {
        final String[] payloadHolder = new String[1];
        ClassLoader cl = RunChecks.class.getClassLoader();

        AuditInsertionPoint insertionPoint = (AuditInsertionPoint) Proxy.newProxyInstance(cl,
                new Class<?>[]{AuditInsertionPoint.class}, (p, m, a) -> {
                    switch (m.getName()) {
                        case "buildHttpRequestWithPayload":
                            payloadHolder[0] = String.valueOf(a[0]);
                            return req("GET", "https://ex.com/s", "ex.com", true, List.of());
                        case "name":
                            return "q";
                        case "baseValue":
                            return "x";
                        case "issueHighlights":
                            return List.of();
                        default:
                            return GenericHandler.defaultFor(m.getReturnType());
                    }
                });

        Http http = (Http) Proxy.newProxyInstance(cl, new Class<?>[]{Http.class}, (p, m, a) -> {
            if (m.getName().equals("sendRequest")) {
                String payload = payloadHolder[0];
                // payload is canary + "<\"'>"; recover the canary (minus the 4-char dangerous suffix).
                String canary = payload.length() >= 4 ? payload.substring(0, payload.length() - 4) : payload;
                String contentType = "text/html";
                String body;
                switch (mode) {
                    case "RAW":
                        body = "<div>" + payload + "</div>";
                        break;
                    case "ENCODED":
                        body = "<div>" + encode(payload) + "</div>";
                        break;
                    case "JSON":
                        body = "<div>" + payload + "</div>";
                        contentType = "application/json";
                        break;
                    case "ATTR_DQ_BREAKOUT":
                        // Double-quoted attribute, payload raw: the raw '"' closes the value -> exploitable.
                        body = "<input value=\"" + payload + "\">";
                        break;
                    case "ATTR_SQ_BREAKOUT":
                        // Single-quoted attribute, payload raw: the raw ''' closes the value -> exploitable.
                        body = "<input value='" + payload + "'>";
                        break;
                    case "ATTR_SQ_SAFE":
                        // Single-quoted attribute but the ''' is encoded: nothing closes the value -> safe.
                        body = "<input value='" + canary + "<\"&#39;>'>";
                        break;
                    case "ATTR_DQ_SAFE":
                        // Double-quoted attribute but the '"' is encoded: nothing closes the value -> safe.
                        body = "<input value=\"" + canary + "&lt;&quot;'&gt;\">";
                        break;
                    default:
                        body = "<div>nothing reflected</div>";
                        break;
                }
                HttpResponse response = resp(200, List.of(h("Content-Type", contentType)), body);
                return rr(req("GET", "https://ex.com/s", "ex.com", true, List.of()), response);
            }
            return GenericHandler.defaultFor(m.getReturnType());
        });

        HttpRequestResponse base = rr(
                req("GET", "https://ex.com/s?q=x", "ex.com", true, List.of(),
                        param(HttpParameterType.URL, "q", "x")),
                resp(200, List.of(h("Content-Type", "text/html")), "x"));

        AuditResult result = new ActiveReflectedXssCheck(null, null, () -> OwaspEdition.OWASP_2025).doCheck(base, insertionPoint, http);
        return result.auditIssues().size();
    }

    private static String encode(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    // ---- synthetic message builders ----

    private static HttpRequest req(String method, String url, String host, boolean secure,
                                   List<HttpHeader> headers, ParsedHttpParameter... params) {
        String raw = method + " " + path(url) + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n";
        Map<String, Object> v = new HashMap<>();
        v.put("url", url);
        v.put("method", method);
        v.put("headers", headers);
        v.put("parameters", Arrays.asList(params));
        v.put("httpService", service(host, secure));
        v.put("toString", raw);
        return make(HttpRequest.class, v);
    }

    private static HttpResponse resp(int status, List<HttpHeader> headers, String body) {
        StringBuilder sb = new StringBuilder("HTTP/1.1 ").append(status).append(" OK\r\n");
        for (HttpHeader hh : headers) {
            sb.append(hh.name()).append(": ").append(hh.value()).append("\r\n");
        }
        sb.append("\r\n").append(body);
        Map<String, Object> v = new HashMap<>();
        v.put("statusCode", (short) status);
        v.put("headers", headers);
        v.put("bodyToString", body);
        v.put("toString", sb.toString());
        return make(HttpResponse.class, v);
    }

    private static HttpRequestResponse rr(HttpRequest request, HttpResponse response) {
        Map<String, Object> v = new HashMap<>();
        v.put("request", request);
        v.put("response", response);
        v.put("httpService", request.httpService());
        return make(HttpRequestResponse.class, v);
    }

    private static HttpService service(String host, boolean secure) {
        Map<String, Object> v = new HashMap<>();
        v.put("host", host);
        v.put("port", secure ? 443 : 80);
        v.put("secure", secure);
        return make(HttpService.class, v);
    }

    private static HttpHeader h(String name, String value) {
        Map<String, Object> v = new HashMap<>();
        v.put("name", name);
        v.put("value", value);
        v.put("toString", name + ": " + value);
        return make(HttpHeader.class, v);
    }

    private static ParsedHttpParameter param(HttpParameterType type, String name, String value) {
        Map<String, Object> v = new HashMap<>();
        v.put("type", type);
        v.put("name", name);
        v.put("value", value);
        v.put("nameOffsets", rangeObj(0, name.length()));
        v.put("valueOffsets", rangeObj(0, value.length()));
        return make(ParsedHttpParameter.class, v);
    }

    private static String path(String url) {
        int idx = url.indexOf("://");
        int slash = idx >= 0 ? url.indexOf('/', idx + 3) : url.indexOf('/');
        return slash >= 0 ? url.substring(slash) : "/";
    }

    // ---- reflection proxy plumbing ----

    @SuppressWarnings("unchecked")
    private static <T> T make(Class<T> iface, Map<String, Object> values) {
        GenericHandler handler = new GenericHandler(values);
        T proxy = (T) Proxy.newProxyInstance(iface.getClassLoader(), new Class<?>[]{iface}, handler);
        handler.self = proxy;
        return proxy;
    }

    private static Range rangeObj(int start, int end) {
        Map<String, Object> v = new HashMap<>();
        v.put("startIndexInclusive", start);
        v.put("endIndexExclusive", end);
        return make(Range.class, v);
    }

    private static final class GenericHandler implements InvocationHandler {
        private final Map<String, Object> values;
        Object self;

        GenericHandler(Map<String, Object> values) {
            this.values = values;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) {
            String name = method.getName();

            if (name.equals("hashCode")) {
                return System.identityHashCode(proxy);
            }
            if (name.equals("equals")) {
                return proxy == (args != null ? args[0] : null);
            }
            if (name.startsWith("with")) {
                return self; // marker/annotation copies return the same proxy
            }
            if (name.equals("parameters") && args != null && args.length == 1) {
                List<ParsedHttpParameter> all = (List<ParsedHttpParameter>) values.getOrDefault("parameters", List.of());
                List<ParsedHttpParameter> filtered = new ArrayList<>();
                for (ParsedHttpParameter p : all) {
                    if (p.type() == args[0]) {
                        filtered.add(p);
                    }
                }
                return filtered;
            }
            if (values.containsKey(name)) {
                return values.get(name);
            }
            return defaultFor(method.getReturnType());
        }

        private static Object defaultFor(Class<?> type) {
            if (type == boolean.class) return false;
            if (type == int.class) return 0;
            if (type == short.class) return (short) 0;
            if (type == long.class) return 0L;
            if (type == byte.class) return (byte) 0;
            if (type == char.class) return (char) 0;
            if (type == double.class) return 0d;
            if (type == float.class) return 0f;
            if (type == List.class) return List.of();
            if (type == Optional.class) return Optional.empty();
            return null;
        }
    }

    // ---- fake Montoya object factory (only the methods the checks touch) ----

    private static void installFakeFactory() {
        MontoyaObjectFactory factory = (MontoyaObjectFactory) Proxy.newProxyInstance(
                MontoyaObjectFactory.class.getClassLoader(),
                new Class<?>[]{MontoyaObjectFactory.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "marker": {
                            Range range = (args[0] instanceof Range)
                                    ? (Range) args[0]
                                    : rangeObj((int) args[0], (int) args[1]);
                            Map<String, Object> v = new HashMap<>();
                            v.put("range", range);
                            return make(Marker.class, v);
                        }
                        case "range":
                            return rangeObj((int) args[0], (int) args[1]);
                        case "byteArray": {
                            Map<String, Object> v = new HashMap<>();
                            v.put("toString", String.valueOf(args[0]));
                            return make(ByteArray.class, v);
                        }
                        case "auditIssue": {
                            Map<String, Object> v = new HashMap<>();
                            v.put("name", args[0]);
                            v.put("detail", args[1]);
                            return make(AuditIssue.class, v);
                        }
                        case "auditResult": {
                            List<AuditIssue> issues;
                            if (args[0] instanceof List) {
                                issues = (List<AuditIssue>) args[0];
                            } else {
                                issues = Arrays.asList((AuditIssue[]) args[0]);
                            }
                            Map<String, Object> v = new HashMap<>();
                            v.put("auditIssues", issues);
                            return make(AuditResult.class, v);
                        }
                        default:
                            return GenericHandler.defaultFor(method.getReturnType());
                    }
                });
        try {
            ObjectFactoryLocator.FACTORY = factory;
        } catch (Throwable t) {
            throw new RuntimeException("Could not install fake factory", t);
        }
    }
}
