package com.owasphelper.scan;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.owasphelper.util.Http;

import java.net.URI;
import java.util.List;
import java.util.Locale;

/**
 * Pre-parsed view of a request/response pair, built once per scanned item and shared
 * across all checks to avoid repeated parsing of the same message.
 */
public final class CheckContext {

    private static final int BODY_SCAN_CAP = 1_000_000;
    /** Cap on the request/response text scanned for markers, so a huge message can't tie up a check thread. */
    private static final int MESSAGE_SCAN_CAP = 2_000_000;

    public final HttpRequestResponse rr;
    public final HttpRequest request;
    public final HttpResponse response;
    public final String url;
    public final String host;
    public final boolean https;
    public final int statusCode;
    public final List<HttpHeader> requestHeaders;
    public final List<HttpHeader> responseHeaders;
    public final String contentType;
    public final boolean isHtml;
    public final boolean isJavaScript;
    public final String responseString;
    public final String requestString;
    public final String body;
    public final String bodyLower;

    private CheckContext(HttpRequestResponse rr) {
        this.rr = rr;
        this.request = rr.request();
        this.response = rr.response();
        this.url = safeUrl(rr);

        boolean secure;
        String resolvedHost;
        try {
            secure = rr.httpService() != null && rr.httpService().secure();
            resolvedHost = rr.httpService() != null ? rr.httpService().host() : hostFromUrl(url);
        } catch (RuntimeException e) {
            secure = url.toLowerCase(Locale.ROOT).startsWith("https://");
            resolvedHost = hostFromUrl(url);
        }
        this.https = secure;
        this.host = resolvedHost == null ? "" : resolvedHost;

        this.statusCode = response != null ? (int) response.statusCode() : 0;
        this.requestHeaders = request != null ? request.headers() : List.of();
        this.responseHeaders = response != null ? response.headers() : List.of();

        String ct = Http.headerValue(responseHeaders, "Content-Type");
        this.contentType = ct == null ? "" : ct.toLowerCase(Locale.ROOT);
        this.isHtml = contentType.contains("text/html") || contentType.contains("application/xhtml");
        this.isJavaScript = contentType.contains("javascript") || contentType.contains("ecmascript");

        this.responseString = cap(response != null ? response.toString() : "", MESSAGE_SCAN_CAP);
        this.requestString = cap(request != null ? request.toString() : "", MESSAGE_SCAN_CAP);

        String b = response != null ? response.bodyToString() : "";
        // Cap the body too (not just its lower-cased copy), so regex checks that scan ctx.body are bounded
        // on a very large download rather than running over the whole response.
        this.body = cap(b == null ? "" : b, BODY_SCAN_CAP);
        this.bodyLower = this.body.toLowerCase(Locale.ROOT);
    }

    private static String cap(String s, int max) {
        return s.length() > max ? s.substring(0, max) : s;
    }

    public static CheckContext build(HttpRequestResponse rr) {
        return new CheckContext(rr);
    }

    private static String safeUrl(HttpRequestResponse rr) {
        try {
            if (rr.request() != null) {
                return rr.request().url();
            }
        } catch (RuntimeException ignored) {
            // URL not resolvable (e.g. malformed request) -> empty
        }
        return "";
    }

    private static String hostFromUrl(String url) {
        try {
            String h = URI.create(url).getHost();
            return h == null ? "" : h;
        } catch (RuntimeException e) {
            return "";
        }
    }
}
