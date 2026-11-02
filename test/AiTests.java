package com.owasphelper.ai;

import com.owasphelper.util.Json;
import com.sun.net.httpserver.HttpServer;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/**
 * Standalone tests for the AI helper code, with no Burp needed. Exercises the JSON parser, the secret
 * redactor and the HTTP client (against a local fake OpenAI-compatible server). Declared in the
 * {@code com.owasphelper.ai} package so it can reach the package-private {@link Redactor}.
 *
 * <p>Not shipped in the jar. Compile with the extension classes on the classpath, then run.</p>
 */
public final class AiTests {

    private static int passed;
    private static int failed;

    private static String lastBody;
    private static String lastAuth;
    private static int responseStatus = 200;
    private static String responseBody = "";

    public static void main(String[] args) throws Exception {
        jsonTests();
        redactorTests();
        httpTests();

        System.out.println();
        System.out.println("RESULTS: " + passed + " passed, " + failed + " failed");
        if (failed > 0) {
            System.exit(1);
        }
    }

    // ---- JSON ----

    private static void jsonTests() {
        System.out.println("JSON parser");
        Map<String, Object> obj = Json.asObject(Json.parse(
                "{\"a\":1,\"b\":\"two\",\"c\":true,\"d\":null,\"e\":[1,2,3]}"));
        check("object parsed", obj != null);
        check("number value", obj != null && ((Double) obj.get("a")).intValue() == 1);
        check("string value", obj != null && "two".equals(obj.get("b")));
        check("boolean value", obj != null && Boolean.TRUE.equals(obj.get("c")));
        check("null value", obj != null && obj.containsKey("d") && obj.get("d") == null);
        List<Object> e = obj == null ? null : Json.asArray(obj.get("e"));
        check("array value", e != null && e.size() == 3);

        Map<String, Object> nested = Json.asObject(Json.parse(
                "{\"choices\":[{\"message\":{\"content\":\"hi \\\"there\\\"\\nline2\"}}]}"));
        List<Object> choices = nested == null ? null : Json.asArray(nested.get("choices"));
        Map<String, Object> message = choices == null ? null : Json.asObject(Json.asObject(choices.get(0)).get("message"));
        check("nested escaped content", message != null
                && "hi \"there\"\nline2".equals(message.get("content")));

        check("unicode escape", "A".equals(Json.parse("\"\\u0041\"")));
        check("quote round-trips", "\"a\\\"b\\n\"".equals(Json.quote("a\"b\n")));

        boolean threw = false;
        try {
            Json.parse("{bad}");
        } catch (Json.JsonException ex) {
            threw = true;
        }
        check("invalid json throws", threw);
    }

    // ---- redaction ----

    private static void redactorTests() {
        System.out.println("Redactor");
        String request = "GET /a HTTP/1.1\r\nHost: ex.com\r\nCookie: session=abc123secret\r\n"
                + "Authorization: Bearer sk-abcdef1234567890\r\n\r\nbody";
        String redacted = Redactor.redact(request);
        check("cookie value removed", !redacted.contains("abc123secret"));
        check("cookie header kept", redacted.contains("Cookie: [redacted]"));
        check("authorization removed", !redacted.contains("sk-abcdef1234567890"));
        check("host header kept", redacted.contains("Host: ex.com"));

        String body = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nkey=AKIAIOSFODNN7EXAMPLE and more";
        String redactedBody = Redactor.redact(body);
        check("aws key redacted", !redactedBody.contains("AKIAIOSFODNN7EXAMPLE"));

        String big = "H: v\r\n\r\n" + "x".repeat(Redactor.MAX_CHARS + 500);
        String truncated = Redactor.redact(big);
        check("long message truncated", truncated.length() <= Redactor.MAX_CHARS + 20
                && truncated.endsWith("[truncated]"));

        check("null stays null", Redactor.redact(null) == null);
    }

    // ---- HTTP client ----

    private static void httpTests() throws Exception {
        System.out.println("AiClient");
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/chat/completions", exchange -> {
            lastBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            lastAuth = exchange.getRequestHeaders().getFirst("Authorization");
            byte[] out = responseBody.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(responseStatus, out.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(out);
            }
        });
        server.start();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort() + "/v1";

            // 1. success, content as a string
            responseStatus = 200;
            responseBody = "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"Hello world\"}}]}";
            String reply = AiClient.complete(snapshot(base, "testkey"), "sys", "user question");
            check("success returns content", "Hello world".equals(reply));
            check("request carried the model", lastBody != null && lastBody.contains("\"model\":\"test-model\""));
            check("request carried the messages", lastBody != null
                    && lastBody.contains("user question") && lastBody.contains("\"role\":\"system\""));
            check("bearer key sent", "Bearer testkey".equals(lastAuth));

            // 2. base URL already including the full path
            String replyFullPath = AiClient.complete(snapshot(base + "/chat/completions", "k"), "s", "u");
            check("full-path base URL works", "Hello world".equals(replyFullPath));

            // 3. trailing slash on the base URL
            String replyTrailing = AiClient.complete(snapshot(base + "/", "k"), "s", "u");
            check("trailing-slash base URL works", "Hello world".equals(replyTrailing));

            // 4. content delivered as an array of parts
            responseBody = "{\"choices\":[{\"message\":{\"content\":"
                    + "[{\"type\":\"text\",\"text\":\"part1 \"},{\"type\":\"text\",\"text\":\"part2\"}]}}]}";
            check("array content is joined", "part1 part2".equals(AiClient.complete(snapshot(base, "k"), "s", "u")));

            // 5. HTTP error with a JSON error message
            responseStatus = 401;
            responseBody = "{\"error\":{\"message\":\"invalid api key\"}}";
            check("401 maps to a clear error", errorFrom(base).contains("401")
                    && errorFrom(base).contains("invalid api key"));

            // 6. non-JSON server error
            responseStatus = 500;
            responseBody = "<html>Bad Gateway</html>";
            check("non-JSON error is reported", errorFrom(base).contains("500"));

            // 7. a refusal with no content
            responseStatus = 200;
            responseBody = "{\"choices\":[{\"message\":{\"content\":null,\"refusal\":\"cannot help\"}}]}";
            check("refusal is surfaced", errorFrom(base).toLowerCase().contains("declined"));

            // 8. no key configured -> request fails before any call
            boolean threw = false;
            try {
                AiClient.complete(AiSettings.snapshotOf(AiProvider.CUSTOM, "", "", "m", "100", ""), "s", "u");
            } catch (AiException ex) {
                threw = true;
            }
            check("blank base URL rejected", threw);
        } finally {
            server.stop(0);
        }
    }

    private static AiSettings.Snapshot snapshot(String base, String key) {
        return AiSettings.snapshotOf(AiProvider.CUSTOM, base, key, "test-model", "256", "0.2");
    }

    private static String errorFrom(String base) {
        try {
            AiClient.complete(snapshot(base, "k"), "s", "u");
            return "(no error thrown)";
        } catch (AiException ex) {
            return ex.getMessage() == null ? "" : ex.getMessage();
        }
    }

    // ---- tiny assert helper ----

    private static void check(String name, boolean ok) {
        if (ok) {
            passed++;
            System.out.println("  PASS  " + name);
        } else {
            failed++;
            System.out.println("  FAIL  " + name);
        }
    }
}
