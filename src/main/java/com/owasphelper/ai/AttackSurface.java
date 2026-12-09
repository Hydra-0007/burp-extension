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
 * analysis. It records only the <b>shape</b> of the traffic — hosts, endpoints (with path IDs normalised to
 * {@code {id}}), request methods, parameter <b>names</b>, response statuses and content types, which
 * endpoints need a session, and server/tech fingerprints. It never includes a parameter <b>value</b>, a
 * body, a header value, or any response content, so no secret or user data reaches the model.
 *
 * <p>Pure logic with no network and no UI, so it can be unit-tested. The caller (the dashboard) passes the
 * de-duplicated in-scope traffic; this caps the endpoint list so a large site still produces a bounded
 * summary.</p>
 */
public final class AttackSurface {

    /** Overall character cap on the summary, so it fits a model's context even for a big site. */
    private static final int MAX_SUMMARY_CHARS = 8000;

    /** Path segments that look like an id are collapsed to {@code {id}}, so endpoints group across ids. */
    private static final Pattern NUMERIC = Pattern.compile("\\d+");
    private static final Pattern LONG_HEX = Pattern.compile("[0-9a-fA-F]{8,}");
    private static final Pattern UUID = Pattern.compile(
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    private static final Pattern JSON_KEY = Pattern.compile("\"([A-Za-z0-9_\\-]{1,60})\"\\s*:");
    private static final Pattern MULTIPART_NAME =
            Pattern.compile("name\\s*=\\s*\"([^\"]{1,60})\"", Pattern.CASE_INSENSITIVE);

    /** Path words that mark an authentication-related endpoint, surfaced separately for the model. */
    private static final Pattern AUTH_PATH = Pattern.compile(
            "login|log-in|signin|sign-in|signout|logout|log-out|/auth|/sso|oauth|/token|register|signup"
                    + "|sign-up|password|passwd|reset|forgot|session|mfa|otp|2fa|verify",
            Pattern.CASE_INSENSITIVE);

    /** Parameter names worth calling out as test targets, by a distinctive root in the name's tokens. */
    private static final String[] INTERESTING_PARAM_ROOTS = {
            "id", "uid", "user", "account", "acct", "customer", "order", "invoice", "doc", "document",
            "report", "file", "filename", "path", "dir", "folder", "url", "uri", "redirect", "next",
            "return", "callback", "dest", "continue", "role", "admin", "group", "perm", "priv", "token",
            "key", "ref", "owner", "org", "tenant", "page", "query", "search", "q", "sort", "filter"};

    private AttackSurface() {
    }

    /** One endpoint (a method + normalised path) seen in the traffic, with the shapes observed on it. */
    private static final class Endpoint {
        final String method;
        final String path;
        final Set<String> params = new TreeSet<>();
        final Set<Integer> statuses = new TreeSet<>();
        final Set<String> contentTypes = new TreeSet<>();
        boolean auth;
        boolean setsCookie;

        Endpoint(String method, String path) {
            this.method = method;
            this.path = path;
        }

        String key() {
            return method + " " + path;
        }
    }

    /**
     * Builds the summary. {@code maxEndpoints} caps how many endpoints are listed (the rest are counted but
     * not detailed). Returns a human- and model-readable block; never null.
     */
    public static String summarize(List<HttpRequestResponse> items, int maxEndpoints) {
        Map<String, Endpoint> endpoints = new LinkedHashMap<>();
        Set<String> hosts = new TreeSet<>();
        Set<String> tech = new TreeSet<>();
        Set<String> authEndpoints = new TreeSet<>();
        Map<String, Set<String>> interesting = new LinkedHashMap<>(); // param name -> endpoints it appears on

        if (items != null) {
            for (HttpRequestResponse rr : items) {
                try {
                    fold(rr, endpoints, hosts, tech, authEndpoints, interesting);
                } catch (RuntimeException e) {
                    // a malformed exchange: skip it, keep summarising the rest
                }
            }
        }

        StringBuilder b = new StringBuilder(2048);
        b.append("CAPTURED ATTACK SURFACE (shape only; no values, bodies or secrets included).\n");
        b.append("Hosts: ").append(hosts.isEmpty() ? "(unknown)" : String.join(", ", hosts)).append('\n');
        b.append("Technology hints: ").append(tech.isEmpty() ? "(none seen)" : String.join("; ", tech))
                .append('\n');
        if (!authEndpoints.isEmpty()) {
            b.append("Authentication endpoints: ").append(String.join(", ", authEndpoints)).append('\n');
        }

        int total = endpoints.size();
        int shown = Math.min(total, Math.max(1, maxEndpoints));
        b.append("Endpoints (").append(shown).append(" of ").append(total).append(" shown):\n");
        int i = 0;
        for (Endpoint e : endpoints.values()) {
            if (i++ >= shown) {
                break;
            }
            b.append("- ").append(e.method).append(' ').append(e.path);
            if (e.auth) {
                b.append("  [needs session]");
            }
            if (!e.params.isEmpty()) {
                b.append("  params: ").append(String.join(",", e.params));
            }
            if (!e.statuses.isEmpty()) {
                b.append("  resp: ").append(firstStatus(e.statuses));
            }
            if (!e.contentTypes.isEmpty()) {
                b.append(' ').append(String.join("/", e.contentTypes));
            }
            if (e.setsCookie) {
                b.append("  sets-cookie");
            }
            b.append('\n');
        }

        if (!interesting.isEmpty()) {
            b.append("Interesting parameters to test:\n");
            for (Map.Entry<String, Set<String>> en : interesting.entrySet()) {
                b.append("- ").append(en.getKey()).append(" (on ")
                        .append(String.join(", ", limit(en.getValue(), 5))).append(")\n");
            }
        }
        if (total == 0) {
            b.append("No endpoints were captured in scope. Browse the target through Burp (or crawl it) first.\n");
        }
        return cap(b.toString());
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
        String epKey = method + " " + path;
        Endpoint ep = endpoints.computeIfAbsent(epKey, k -> new Endpoint(method, path));

        Set<String> names = new LinkedHashSet<>();
        names.addAll(queryParamNames(url));
        names.addAll(bodyParamNames(request));
        ep.params.addAll(names);

        boolean auth = headerPresent(request.headers(), "Cookie") || headerPresent(request.headers(), "Authorization");
        ep.auth |= auth;

        if (AUTH_PATH.matcher(path).find()) {
            authEndpoints.add(method + " " + path);
        }
        for (String name : names) {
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
            addTech(response.headers(), tech);
        }
    }

    // ---- path and parameter extraction (names only) ----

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

    private static List<String> queryParamNames(String url) {
        List<String> names = new ArrayList<>();
        int q = url.indexOf('?');
        if (q < 0) {
            return names;
        }
        int end = url.indexOf('#', q);
        String query = end < 0 ? url.substring(q + 1) : url.substring(q + 1, end);
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            String name = eq >= 0 ? pair.substring(0, eq) : pair;
            name = name.trim();
            if (!name.isEmpty()) {
                names.add(name);
            }
        }
        return names;
    }

    private static List<String> bodyParamNames(HttpRequest request) {
        List<String> names = new ArrayList<>();
        String body;
        try {
            body = request.bodyToString();
        } catch (RuntimeException e) {
            return names;
        }
        if (body == null || body.isBlank()) {
            return names;
        }
        String ct = contentType(request.headers());
        if (ct.contains("json") || looksLikeJson(body)) {
            Matcher m = JSON_KEY.matcher(body);
            while (m.find()) {
                names.add(m.group(1));
            }
        } else if (ct.contains("multipart")) {
            Matcher m = MULTIPART_NAME.matcher(body);
            while (m.find()) {
                names.add(m.group(1));
            }
        } else {
            // treat as form-encoded (the default for a POST body)
            for (String pair : body.split("&")) {
                int eq = pair.indexOf('=');
                String name = eq >= 0 ? pair.substring(0, eq) : pair;
                name = name.trim();
                if (!name.isEmpty() && name.length() <= 60 && !name.contains(" ")) {
                    names.add(name);
                }
            }
        }
        return names;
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
        return !headerValue(headers, name).isEmpty() || hasHeaderName(headers, name);
    }

    private static boolean hasHeaderName(List<HttpHeader> headers, String name) {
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
        int at = hostPort.indexOf('@'); // strip any userinfo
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

    private static String firstStatus(Set<Integer> statuses) {
        return statuses.iterator().next().toString();
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }

    private static String cap(String s) {
        return s.length() <= MAX_SUMMARY_CHARS ? s : s.substring(0, MAX_SUMMARY_CHARS) + "\n...[truncated]";
    }
}
