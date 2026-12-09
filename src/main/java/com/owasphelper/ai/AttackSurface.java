package com.owasphelper.ai;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Turns captured HTTP traffic into a compact, readable map of a site's attack surface for the AI scope
 * analysis. It records only the <b>shape</b> of the traffic — hosts, endpoints (with path ids normalised to
 * {@code {id}}), request methods, parameter <b>names</b> and their value <b>type</b> (never the value
 * itself), response statuses and content types, which endpoints need a session, and server/tech
 * fingerprints and a few behaviour signals (CORS, GraphQL, API version, reflected input). It never includes
 * a parameter value, a body, a header value, or any response content, so no secret or user data reaches the
 * model.
 *
 * <p>{@link #analyze} returns a {@link Surface} with the overall summary, the endpoint list (for drill-down),
 * a representative exchange per endpoint, the endpoint-key set (for the "what's new" diff), and per-area
 * summaries (for the optional deep, two-pass analysis). {@link #summarize} is the overall summary only.</p>
 *
 * <p>Pure logic with no network and no UI, so it can be unit-tested.</p>
 */
public final class AttackSurface {

    /** Overall character cap on the summary, so it fits a model's context even for a big site. */
    private static final int MAX_SUMMARY_CHARS = 8000;
    /** Per-area summary cap, for the deep (two-pass) analysis. */
    private static final int MAX_AREA_CHARS = 4000;
    /** Response body scanned for reflected request values, capped so a huge body can't slow the pass. */
    private static final int MAX_REFLECT_SCAN = 60_000;
    /** Most areas the deep analysis splits into; extra ones merge into "other". */
    private static final int MAX_AREAS = 12;

    private static final Pattern NUMERIC = Pattern.compile("\\d+");
    private static final Pattern LONG_HEX = Pattern.compile("[0-9a-fA-F]{8,}");
    private static final Pattern UUID = Pattern.compile(
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    private static final Pattern JWT = Pattern.compile("eyJ[A-Za-z0-9_\\-]+\\.eyJ[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+");
    private static final Pattern EMAIL = Pattern.compile("[^@\\s]+@[^@\\s]+\\.[^@\\s]+");
    private static final Pattern BASE64ISH = Pattern.compile("[A-Za-z0-9+/]{20,}={0,2}");
    private static final Pattern API_VERSION = Pattern.compile("^v\\d+$", Pattern.CASE_INSENSITIVE);
    private static final Pattern JSON_KEY = Pattern.compile("\"([A-Za-z0-9_\\-]{1,60})\"\\s*:");
    private static final Pattern MULTIPART_NAME =
            Pattern.compile("name\\s*=\\s*\"([^\"]{1,60})\"", Pattern.CASE_INSENSITIVE);

    private static final Pattern AUTH_PATH = Pattern.compile(
            "login|log-in|signin|sign-in|signout|logout|log-out|/auth|/sso|oauth|/token|register|signup"
                    + "|sign-up|password|passwd|reset|forgot|session|mfa|otp|2fa|verify",
            Pattern.CASE_INSENSITIVE);

    private static final String[] INTERESTING_PARAM_ROOTS = {
            "id", "uid", "user", "account", "acct", "customer", "order", "invoice", "doc", "document",
            "report", "file", "filename", "path", "dir", "folder", "url", "uri", "redirect", "next",
            "return", "callback", "dest", "continue", "role", "admin", "group", "perm", "priv", "token",
            "key", "ref", "owner", "org", "tenant", "page", "query", "search", "q", "sort", "filter"};

    private AttackSurface() {
    }

    /** The analysed attack surface: the overall summary plus the parts the UI and deep analysis need. */
    public record Surface(String summary, List<String> endpointLabels,
                          Map<String, HttpRequestResponse> representatives, Set<String> endpointKeys,
                          Map<String, String> areaSummaries) {

        public boolean isEmpty() {
            return endpointKeys.isEmpty();
        }
    }

    /** One endpoint (a method + normalised path) seen in the traffic, with the shapes observed on it. */
    private static final class Endpoint {
        final String method;
        final String path;
        final Map<String, String> paramTypes = new LinkedHashMap<>(); // name -> type ("" for plain string)
        final Set<Integer> statuses = new TreeSet<>();
        final Set<String> contentTypes = new TreeSet<>();
        final Set<String> signals = new TreeSet<>();
        boolean auth;
        boolean setsCookie;
        HttpRequestResponse representative;

        Endpoint(String method, String path) {
            this.method = method;
            this.path = path;
        }

        String key() {
            return method + " " + path;
        }
    }

    /** Builds only the overall summary (back-compat / simple callers). */
    public static String summarize(List<HttpRequestResponse> items, int maxEndpoints) {
        return analyze(items, maxEndpoints).summary();
    }

    /** Builds the full {@link Surface}. {@code maxEndpoints} caps how many endpoints are listed in the summary. */
    public static Surface analyze(List<HttpRequestResponse> items, int maxEndpoints) {
        Map<String, Endpoint> endpoints = new LinkedHashMap<>();
        Set<String> hosts = new TreeSet<>();
        Set<String> tech = new TreeSet<>();
        Set<String> authEndpoints = new TreeSet<>();
        Map<String, Set<String>> interesting = new LinkedHashMap<>();

        if (items != null) {
            for (HttpRequestResponse rr : items) {
                try {
                    fold(rr, endpoints, hosts, tech, authEndpoints, interesting);
                } catch (RuntimeException e) {
                    // a malformed exchange: skip it, keep summarising the rest
                }
            }
        }

        int shown = Math.min(endpoints.size(), Math.max(1, maxEndpoints));
        String summary = render(endpoints, hosts, tech, authEndpoints, interesting, shown);

        List<String> labels = new ArrayList<>();
        Map<String, HttpRequestResponse> representatives = new LinkedHashMap<>();
        Set<String> keys = new LinkedHashSet<>();
        for (Endpoint e : endpoints.values()) {
            labels.add(e.key());
            keys.add(e.key());
            if (e.representative != null) {
                representatives.put(e.key(), e.representative);
            }
        }
        return new Surface(summary, labels, representatives, keys, areaSummaries(endpoints, hosts, tech));
    }

    // ---- rendering ----

    private static String render(Map<String, Endpoint> endpoints, Set<String> hosts, Set<String> tech,
                                 Set<String> authEndpoints, Map<String, Set<String>> interesting, int shown) {
        StringBuilder b = new StringBuilder(2048);
        b.append("CAPTURED ATTACK SURFACE (shape only; no values, bodies or secrets included).\n");
        b.append("Hosts: ").append(hosts.isEmpty() ? "(unknown)" : String.join(", ", hosts)).append('\n');
        b.append("Technology hints: ").append(tech.isEmpty() ? "(none seen)" : String.join("; ", tech))
                .append('\n');
        if (!authEndpoints.isEmpty()) {
            b.append("Authentication endpoints: ").append(String.join(", ", authEndpoints)).append('\n');
        }
        b.append("Endpoints (").append(shown).append(" of ").append(endpoints.size()).append(" shown):\n");
        int i = 0;
        for (Endpoint e : endpoints.values()) {
            if (i++ >= shown) {
                break;
            }
            b.append(endpointLine(e)).append('\n');
        }
        if (!interesting.isEmpty()) {
            b.append("Interesting parameters to test:\n");
            for (Map.Entry<String, Set<String>> en : interesting.entrySet()) {
                b.append("- ").append(en.getKey()).append(" (on ")
                        .append(String.join(", ", limit(en.getValue(), 5))).append(")\n");
            }
        }
        if (endpoints.isEmpty()) {
            b.append("No endpoints were captured in scope. Browse the target through Burp (or crawl it) first.\n");
        }
        return cap(b.toString(), MAX_SUMMARY_CHARS);
    }

    private static String endpointLine(Endpoint e) {
        StringBuilder b = new StringBuilder(96);
        b.append("- ").append(e.method).append(' ').append(e.path);
        if (e.auth) {
            b.append("  [needs session]");
        }
        if (!e.paramTypes.isEmpty()) {
            b.append("  params: ").append(paramsText(e.paramTypes));
        }
        if (!e.statuses.isEmpty()) {
            b.append("  resp: ").append(e.statuses.iterator().next());
        }
        if (!e.contentTypes.isEmpty()) {
            b.append(' ').append(String.join("/", e.contentTypes));
        }
        if (e.setsCookie) {
            b.append("  sets-cookie");
        }
        if (!e.signals.isEmpty()) {
            b.append("  ").append(String.join(" ", e.signals));
        }
        return b.toString();
    }

    private static String paramsText(Map<String, String> paramTypes) {
        StringBuilder b = new StringBuilder();
        boolean first = true;
        for (Map.Entry<String, String> p : paramTypes.entrySet()) {
            if (!first) {
                b.append(',');
            }
            b.append(p.getKey());
            if (!p.getValue().isEmpty()) {
                b.append(':').append(p.getValue()); // the value's TYPE, never the value
            }
            first = false;
        }
        return b.toString();
    }

    // ---- areas (for the optional two-pass deep analysis) ----

    /**
     * Splits the endpoints into functional areas (by host and first path segment) and renders a focused
     * summary for each, so a big site can be analysed area-by-area and then synthesised. At most
     * {@link #MAX_AREAS} areas; the smallest extras merge into "other".
     */
    private static Map<String, String> areaSummaries(Map<String, Endpoint> endpoints, Set<String> hosts,
                                                      Set<String> tech) {
        Map<String, List<Endpoint>> byArea = new LinkedHashMap<>();
        for (Endpoint e : endpoints.values()) {
            byArea.computeIfAbsent(areaOf(e.path), k -> new ArrayList<>()).add(e);
        }
        Map<String, List<Endpoint>> capped = capAreas(byArea);
        Map<String, String> out = new LinkedHashMap<>();
        String header = "Hosts: " + (hosts.isEmpty() ? "(unknown)" : String.join(", ", hosts))
                + "\nTech: " + (tech.isEmpty() ? "(none)" : String.join("; ", tech)) + "\n";
        for (Map.Entry<String, List<Endpoint>> area : capped.entrySet()) {
            StringBuilder b = new StringBuilder(1024);
            b.append("AREA \"").append(area.getKey()).append("\" (shape only; no values).\n").append(header);
            b.append("Endpoints:\n");
            for (Endpoint e : area.getValue()) {
                b.append(endpointLine(e)).append('\n');
            }
            out.put(area.getKey(), cap(b.toString(), MAX_AREA_CHARS));
        }
        return out;
    }

    /** The area name for a path: its first non-empty segment, or "root". */
    private static String areaOf(String path) {
        for (String seg : path.split("/")) {
            if (!seg.isEmpty() && !seg.equals("{id}")) {
                return "/" + seg;
            }
        }
        return "/ (root)";
    }

    /** Keeps the largest {@link #MAX_AREAS}-1 areas and merges the rest into "/other". */
    private static Map<String, List<Endpoint>> capAreas(Map<String, List<Endpoint>> byArea) {
        if (byArea.size() <= MAX_AREAS) {
            return byArea;
        }
        List<Map.Entry<String, List<Endpoint>>> entries = new ArrayList<>(byArea.entrySet());
        entries.sort((x, y) -> Integer.compare(y.getValue().size(), x.getValue().size()));
        Map<String, List<Endpoint>> out = new LinkedHashMap<>();
        List<Endpoint> other = new ArrayList<>();
        for (int i = 0; i < entries.size(); i++) {
            if (i < MAX_AREAS - 1) {
                out.put(entries.get(i).getKey(), entries.get(i).getValue());
            } else {
                other.addAll(entries.get(i).getValue());
            }
        }
        if (!other.isEmpty()) {
            out.put("/other", other);
        }
        return out;
    }

    // ---- folding one exchange into the model ----

    private static void fold(HttpRequestResponse rr, Map<String, Endpoint> endpoints, Set<String> hosts,
                             Set<String> tech, Set<String> authEndpoints, Map<String, Set<String>> interesting) {
        HttpRequest request = rr == null ? null : rr.request();
        if (request == null) {
            return;
        }
        String url = safe(request.url());
        if (url.isEmpty()) {
            return;
        }
        String host = hostOf(url);
        if (!host.isEmpty()) {
            hosts.add(scheme(url) + host);
        }
        String rawMethod = safe(request.method()).toUpperCase(Locale.ROOT);
        final String method = rawMethod.isEmpty() ? "GET" : rawMethod;
        final String path = normalizePath(url);
        Endpoint ep = endpoints.computeIfAbsent(method + " " + path, k -> new Endpoint(method, path));
        if (ep.representative == null) {
            ep.representative = rr;
        }

        Map<String, String> params = new LinkedHashMap<>();
        collectQueryParams(url, params);
        collectBodyParams(request, params);
        for (Map.Entry<String, String> p : params.entrySet()) {
            ep.paramTypes.putIfAbsent(p.getKey(), p.getValue());
        }

        boolean auth = headerPresent(request.headers(), "Cookie") || headerPresent(request.headers(), "Authorization");
        ep.auth |= auth;
        addPathSignals(path, ep.signals);

        if (AUTH_PATH.matcher(path).find()) {
            authEndpoints.add(method + " " + path);
        }
        for (String name : params.keySet()) {
            if (isInteresting(name)) {
                interesting.computeIfAbsent(name, k -> new LinkedHashSet<>()).add(method + " " + path);
            }
        }

        HttpResponse response = rr.response();
        if (response != null) {
            ep.statuses.add((int) response.statusCode());
            String ct = contentType(response.headers());
            if (!ct.isEmpty()) {
                ep.contentTypes.add(ct);
            }
            if (headerPresent(response.headers(), "Set-Cookie")) {
                ep.setsCookie = true;
            }
            addResponseSignals(response, ep.signals);
            addTech(response.headers(), tech);
            // Reflection: distinctive request values are checked against the response body, then discarded.
            if (reflects(distinctiveValues(url, request), response)) {
                ep.signals.add("reflects-input");
            }
        }
    }

    // ---- path / parameter extraction (names + value TYPE only) ----

    /** The URL's path with id-looking segments collapsed to {@code {id}}, e.g. {@code /users/{id}/orders}. */
    public static String normalizePath(String url) {
        String path = pathOf(url);
        if (path.isEmpty()) {
            return "/";
        }
        String[] segments = path.split("/", -1);
        StringBuilder out = new StringBuilder(path.length());
        for (int i = 0; i < segments.length; i++) {
            if (i > 0) {
                out.append('/');
            }
            out.append(idLike(segments[i]) ? "{id}" : segments[i]);
        }
        String result = out.toString();
        return result.isEmpty() ? "/" : result;
    }

    private static boolean idLike(String segment) {
        if (segment.isEmpty()) {
            return false;
        }
        return UUID.matcher(segment).matches() || NUMERIC.matcher(segment).matches()
                || LONG_HEX.matcher(segment).matches();
    }

    private static void collectQueryParams(String url, Map<String, String> into) {
        int q = url.indexOf('?');
        if (q < 0) {
            return;
        }
        int end = url.indexOf('#', q);
        String query = end < 0 ? url.substring(q + 1) : url.substring(q + 1, end);
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            String name = (eq >= 0 ? pair.substring(0, eq) : pair).trim();
            String value = eq >= 0 ? pair.substring(eq + 1) : "";
            if (!name.isEmpty()) {
                into.putIfAbsent(name, typeOf(value));
            }
        }
    }

    private static void collectBodyParams(HttpRequest request, Map<String, String> into) {
        String body;
        try {
            body = request.bodyToString();
        } catch (RuntimeException e) {
            return;
        }
        if (body == null || body.isBlank()) {
            return;
        }
        String ct = contentType(request.headers());
        if (ct.contains("json") || looksLikeJson(body)) {
            Matcher m = JSON_KEY.matcher(body);
            while (m.find()) {
                into.putIfAbsent(m.group(1), ""); // JSON values aren't easily typed here; name only
            }
        } else if (ct.contains("multipart")) {
            Matcher m = MULTIPART_NAME.matcher(body);
            while (m.find()) {
                into.putIfAbsent(m.group(1), "");
            }
        } else {
            for (String pair : body.split("&")) {
                int eq = pair.indexOf('=');
                String name = (eq >= 0 ? pair.substring(0, eq) : pair).trim();
                String value = eq >= 0 ? pair.substring(eq + 1) : "";
                if (!name.isEmpty() && name.length() <= 60 && !name.contains(" ")) {
                    into.putIfAbsent(name, typeOf(value));
                }
            }
        }
    }

    /** The value's TYPE (not the value): numeric, uuid, jwt, email, base64, hex, bool, or "" for plain text. */
    static String typeOf(String rawValue) {
        String v = rawValue == null ? "" : rawValue.trim();
        if (v.isEmpty()) {
            return "";
        }
        if (NUMERIC.matcher(v).matches()) {
            return "numeric";
        }
        if (v.equalsIgnoreCase("true") || v.equalsIgnoreCase("false")) {
            return "bool";
        }
        if (UUID.matcher(v).matches()) {
            return "uuid";
        }
        if (JWT.matcher(v).matches()) {
            return "jwt";
        }
        if (EMAIL.matcher(v).matches()) {
            return "email";
        }
        if (v.length() >= 16 && LONG_HEX.matcher(v).matches()) {
            return "hex";
        }
        if (BASE64ISH.matcher(v).matches()) {
            return "base64";
        }
        return "";
    }

    private static boolean isInteresting(String rawName) {
        String name = rawName.toLowerCase(Locale.ROOT);
        for (String token : name.split("[^a-z0-9]+")) {
            if (token.isEmpty()) {
                continue;
            }
            for (String root : INTERESTING_PARAM_ROOTS) {
                if (token.equals(root)) {
                    return true;
                }
            }
        }
        return false;
    }

    // ---- behaviour signals ----

    private static void addPathSignals(String path, Set<String> signals) {
        String lower = path.toLowerCase(Locale.ROOT);
        if (lower.contains("/graphql")) {
            signals.add("graphql");
        }
        for (String seg : path.split("/")) {
            if (API_VERSION.matcher(seg).matches()) {
                signals.add("api-" + seg.toLowerCase(Locale.ROOT));
            }
        }
    }

    private static void addResponseSignals(HttpResponse response, Set<String> signals) {
        String acao = headerValue(response.headers(), "Access-Control-Allow-Origin");
        if (!acao.isEmpty()) {
            signals.add("*".equals(acao) ? "cors:*" : "cors");
        }
        if (!headerValue(response.headers(), "WWW-Authenticate").isEmpty()) {
            signals.add("http-auth");
        }
    }

    /**
     * Distinctive request values (query and form body) worth checking for reflection: at least 6 characters,
     * containing a letter, and not the redaction marker. Collected locally and discarded; never stored.
     */
    private static Set<String> distinctiveValues(String url, HttpRequest request) {
        Set<String> values = new LinkedHashSet<>();
        int q = url.indexOf('?');
        if (q >= 0) {
            int end = url.indexOf('#', q);
            addDistinctive(end < 0 ? url.substring(q + 1) : url.substring(q + 1, end), values);
        }
        try {
            String body = request.bodyToString();
            String ct = contentType(request.headers());
            if (body != null && !body.isBlank() && !ct.contains("json") && !ct.contains("multipart")
                    && !looksLikeJson(body)) {
                addDistinctive(body, values);
            }
        } catch (RuntimeException ignored) {
            // no readable body
        }
        return values;
    }

    private static void addDistinctive(String pairs, Set<String> values) {
        for (String pair : pairs.split("&")) {
            int eq = pair.indexOf('=');
            if (eq < 0 || eq + 1 >= pair.length()) {
                continue;
            }
            String value = pair.substring(eq + 1).trim();
            if (value.length() >= 6 && !"[redacted]".equals(value) && value.chars().anyMatch(Character::isLetter)) {
                values.add(value);
            }
        }
    }

    /** True if any distinctive request value appears verbatim in the response body (reflected input). */
    private static boolean reflects(Set<String> values, HttpResponse response) {
        if (values.isEmpty()) {
            return false;
        }
        String body;
        try {
            body = response.bodyToString();
        } catch (RuntimeException e) {
            return false;
        }
        if (body == null || body.isEmpty()) {
            return false;
        }
        String scan = body.length() > MAX_REFLECT_SCAN ? body.substring(0, MAX_REFLECT_SCAN) : body;
        for (String value : values) {
            if (scan.contains(value)) {
                return true;
            }
        }
        return false;
    }

    // ---- small header/url helpers ----

    private static void addTech(List<HttpHeader> headers, Set<String> tech) {
        String server = headerValue(headers, "Server");
        if (!server.isEmpty()) {
            tech.add("Server: " + server);
        }
        String powered = headerValue(headers, "X-Powered-By");
        if (!powered.isEmpty()) {
            tech.add("X-Powered-By: " + powered);
        }
        String aspnet = headerValue(headers, "X-AspNet-Version");
        if (!aspnet.isEmpty()) {
            tech.add("ASP.NET: " + aspnet);
        }
    }

    private static boolean headerPresent(List<HttpHeader> headers, String name) {
        if (headers == null) {
            return false;
        }
        for (HttpHeader h : headers) {
            if (h != null && h.name() != null && h.name().equalsIgnoreCase(name)) {
                return true;
            }
        }
        return false;
    }

    private static String headerValue(List<HttpHeader> headers, String name) {
        if (headers == null) {
            return "";
        }
        for (HttpHeader h : headers) {
            if (h != null && h.name() != null && h.name().equalsIgnoreCase(name) && h.value() != null) {
                return h.value().trim();
            }
        }
        return "";
    }

    private static String contentType(List<HttpHeader> headers) {
        String ct = headerValue(headers, "Content-Type").toLowerCase(Locale.ROOT);
        int semi = ct.indexOf(';');
        return semi >= 0 ? ct.substring(0, semi).trim() : ct;
    }

    private static boolean looksLikeJson(String body) {
        String t = body.strip();
        return t.startsWith("{") || t.startsWith("[");
    }

    private static String pathOf(String url) {
        int scheme = url.indexOf("://");
        int from = scheme >= 0 ? scheme + 3 : 0;
        int slash = url.indexOf('/', from);
        if (slash < 0) {
            return "/";
        }
        int end = url.length();
        for (char c : new char[]{'?', '#'}) {
            int idx = url.indexOf(c, slash);
            if (idx >= 0 && idx < end) {
                end = idx;
            }
        }
        return url.substring(slash, end);
    }

    private static String hostOf(String url) {
        int scheme = url.indexOf("://");
        if (scheme < 0) {
            return "";
        }
        int start = scheme + 3;
        int end = url.length();
        for (char c : new char[]{'/', '?', '#'}) {
            int idx = url.indexOf(c, start);
            if (idx >= 0 && idx < end) {
                end = idx;
            }
        }
        String hostPort = url.substring(start, end);
        int at = hostPort.indexOf('@');
        return at >= 0 ? hostPort.substring(at + 1) : hostPort;
    }

    private static String scheme(String url) {
        int scheme = url.indexOf("://");
        return scheme < 0 ? "" : url.substring(0, scheme + 3);
    }

    private static Set<String> limit(Set<String> values, int max) {
        if (values.size() <= max) {
            return values;
        }
        Set<String> out = new LinkedHashSet<>();
        int i = 0;
        for (String v : values) {
            if (i++ >= max) {
                break;
            }
            out.add(v);
        }
        out.add("\u2026");
        return out;
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }

    private static String cap(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max) + "\n...[truncated]";
    }
}
