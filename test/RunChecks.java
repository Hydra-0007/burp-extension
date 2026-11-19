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

import com.owasphelper.model.OwaspEdition;
import com.owasphelper.model.OwaspFinding;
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

        System.out.println();
        System.out.println("RESULTS: " + passed + " passed, " + failed + " failed");
        if (failed > 0) {
            System.exit(1);
        }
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
