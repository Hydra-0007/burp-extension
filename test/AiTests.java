package com.owasphelper.ai;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.owasphelper.model.OwaspCategory;
import com.owasphelper.model.OwaspEdition;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.util.Json;
import com.sun.net.httpserver.HttpServer;

import java.io.OutputStream;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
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
        parseFirstTests();
        parseJsonArrayTests();
        redactorTests();
        redactorNameAndBodyTests();
        redactorBodyFormatTests();
        requestBodyTests();
        jsonModeTests();
        chatTests();
        settingsTests();
        requestShapeTests();
        testFindingTests();
        verdictTests();
        restoreRedactedTests();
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

    // ---- AiTasks.parseFirst: pull JSON out of a reply that wraps it in prose/fences ----

    private static void parseFirstTests() {
        System.out.println("AiTasks.parseFirst");
        Object arr = AiTasks.parseFirst("Findings [2 total]:\n```json\n[{\"a\":1}]\n```", '[', ']');
        check("array after a prose bracket parsed", Json.asArray(arr) != null && Json.asArray(arr).size() == 1);

        Object obj = AiTasks.parseFirst("note {not json} then {\"verdict\":\"real\"}", '{', '}');
        check("object after non-JSON braces parsed",
                Json.asObject(obj) != null && "real".equals(Json.asObject(obj).get("verdict")));

        check("plain array still parsed", Json.asArray(AiTasks.parseFirst("[1,2,3]", '[', ']')).size() == 3);
        check("no JSON present -> null", AiTasks.parseFirst("just prose, no json", '{', '}') == null);
    }

    // ---- AiTasks.parseJsonArray: object-wrapped vs bare array (strict-JSON mode shapes) ----

    private static void parseJsonArrayTests() {
        System.out.println("AiTasks.parseJsonArray");
        check("object-wrapped array under the key",
                AiTasks.parseJsonArray("{\"findings\":[{\"a\":1},{\"b\":2}]}", "findings").size() == 2);
        check("bare array still works", AiTasks.parseJsonArray("[{\"a\":1}]", "findings").size() == 1);
        check("array under a different key falls back",
                AiTasks.parseJsonArray("{\"leads\":[{\"a\":1}]}", "findings").size() == 1);
        check("no array present -> null", AiTasks.parseJsonArray("{\"x\":1}", "findings") == null);
    }

    // ---- AiClient JSON mode: response_format added only when a JSON task asks and the setting allows ----

    private static void jsonModeTests() {
        System.out.println("AiClient (JSON mode)");
        AiSettings.Snapshot on = AiSettings.snapshotOf(AiProvider.OPENAI, "https://api.openai.com/v1",
                "k", "m", "", "", true);
        AiSettings.Snapshot off = AiSettings.snapshotOf(AiProvider.OPENAI, "https://api.openai.com/v1",
                "k", "m", "", "", false);

        check("json task + setting on adds response_format",
                AiClient.requestBody(on, "sys json", "usr", true)
                        .contains("\"response_format\":{\"type\":\"json_object\"}"));
        check("json task + setting off omits response_format",
                !AiClient.requestBody(off, "sys", "usr", true).contains("response_format"));
        check("free-text task never adds response_format",
                !AiClient.requestBody(on, "sys", "usr", false).contains("response_format"));
    }

    // ---- AiClient.chat + ChatSession: multi-turn body, role wire, and history trimming ----

    private static void chatTests() {
        System.out.println("AiClient.chat / ChatSession");
        AiSettings.Snapshot cfg = AiSettings.snapshotOf(AiProvider.OLLAMA, "http://localhost:11434/v1",
                "", "qwen2.5-coder:7b", "", "", true);

        // The messages-based body equals the legacy two-message body, so the single-prompt tasks are unchanged.
        List<ChatMessage> two = List.of(ChatMessage.system("s"), ChatMessage.user("u"));
        check("messages body equals legacy two-message body",
                AiClient.requestBody(cfg, two, false).equals(AiClient.requestBody(cfg, "s", "u", false)));
        // Chat replies are free text, so chat never asks for strict JSON.
        check("chat body has no response_format", !AiClient.requestBody(cfg, two, false).contains("response_format"));
        check("assistant role goes out on the wire",
                AiClient.requestBody(cfg, List.of(ChatMessage.assistant("hi")), false)
                        .contains("\"role\":\"assistant\""));

        // Trimming keeps the first turn (which carries the evidence context) and the last (the new question).
        ChatSession s = new ChatSession();
        s.addUser("FIRST");
        for (int i = 1; i <= 40; i++) {
            s.addAssistant("a-filler-" + i);
            s.addUser("q-filler-" + i);
        }
        s.addUser("LAST");
        List<ChatMessage> built = s.buildMessages("CONTEXT-BLOCK", 50);
        check("first sent message is the system prompt", built.get(0).role() == ChatMessage.Role.SYSTEM);
        check("context and first question attach to the first user turn",
                built.get(1).role() == ChatMessage.Role.USER
                        && built.get(1).text().contains("CONTEXT-BLOCK")
                        && built.get(1).text().contains("FIRST"));
        check("last sent message is the newest question",
                built.get(built.size() - 1).text().equals("LAST"));
        check("a tiny budget drops middle turns", built.size() < s.turns().size());

        // A large context block must not crowd the conversation history out of the budget: the budget covers
        // the turns, and the context is sent on top of it. A prior answer survives a local-sized (6000) budget
        // even when the evidence is several KB (which charging the context against the budget used to drop).
        ChatSession ev = new ChatSession();
        ev.addUser("Is it real?");
        ev.addAssistant("Likely real: the CSP header is missing. " + "d".repeat(300));
        ev.addUser("How do I confirm it?");
        String bigContext = "CONTEXT-" + "e".repeat(5800); // ~5.8 KB, the size a real finding's evidence reaches
        List<ChatMessage> withCtx = ev.buildMessages(bigContext, 6000); // 6000 = ChatPanel's local budget
        check("large context keeps the prior answer (history budget excludes the context)",
                withCtx.stream().anyMatch(m -> m.role() == ChatMessage.Role.ASSISTANT));
        check("big context still attached to the first turn", withCtx.get(1).text().contains("CONTEXT-"));

        // An empty conversation sends only the system rules.
        check("empty session sends only the system message",
                new ChatSession().buildMessages("CTX", 1000).size() == 1);

        // restoreTurns keeps user/assistant turns in order and drops any stored system turn.
        ChatSession r = new ChatSession();
        r.restoreTurns(List.of(ChatMessage.system("sys"), ChatMessage.user("u1"), ChatMessage.assistant("a1")));
        check("restoreTurns keeps the two non-system turns", r.turns().size() == 2);
        check("restoreTurns drops the system turn", r.turns().get(0).role() == ChatMessage.Role.USER);

        // The reply helpers: extract a raw request from a fenced block, and never emit a raw <img> tag.
        String reply = "Try this:\n```http\nGET /x HTTP/1.1\nHost: e\n```\ndone";
        check("extractRequest pulls the fenced HTTP request",
                "GET /x HTTP/1.1\nHost: e".equals(com.owasphelper.ui.ChatPanel.extractRequest(reply)));
        check("extractRequest returns null without a request",
                com.owasphelper.ui.ChatPanel.extractRequest("no request here") == null);
        check("toHtml escapes angle brackets",
                !com.owasphelper.ui.ChatPanel.toHtml("<img src=x>").contains("<img"));
    }

    // ---- redaction: content-type-aware bodies and extra secret names/shapes ----

    private static void redactorBodyFormatTests() {
        System.out.println("Redactor (body formats and extra secrets)");

        // multipart/form-data: a sensitive part is redacted, a non-sensitive part kept.
        String multipart = "POST /u HTTP/1.1\r\nHost: a\r\nContent-Type: multipart/form-data; boundary=XX\r\n\r\n"
                + "--XX\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2\r\n"
                + "--XX\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\nkeepme\r\n--XX--\r\n";
        String redMulti = Redactor.redact(multipart);
        check("multipart password redacted", !redMulti.contains("hunter2"));
        check("multipart non-sensitive part kept", redMulti.contains("keepme"));

        // XML: sensitive element text redacted, others kept.
        String xml = "POST /s HTTP/1.1\r\nHost: a\r\nContent-Type: text/xml\r\n\r\n"
                + "<login><user>bob</user><password>hunter2</password></login>";
        String redXml = Redactor.redact(xml);
        check("xml password redacted", !redXml.contains("hunter2"));
        check("xml non-sensitive element kept", redXml.contains("<user>bob</user>"));

        // OAuth "code" in the query string is redacted, but "country_code" is left intact.
        String country = "GET /x?country_code=US&code=SplxlOBeZQQYbYS6WxSbIA HTTP/1.1\r\nHost: a\r\n\r\n";
        String redCountry = Redactor.redact(country);
        check("bare code redacted", !redCountry.contains("SplxlOBeZQQYbYS6WxSbIA"));
        check("country_code kept", redCountry.contains("country_code=US"));

        // AWS signature in the query string.
        String sig = "GET /f?X-Amz-Signature=deadbeefcafe1234&x=1 HTTP/1.1\r\nHost: a\r\n\r\n";
        String redSig = Redactor.redact(sig);
        check("aws signature redacted", !redSig.contains("deadbeefcafe1234"));
        check("signature sibling kept", redSig.contains("x=1"));

        // Encrypted private key block (not RSA/EC/etc.) is still redacted.
        String enc = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                + "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFsecretbytes\n-----END ENCRYPTED PRIVATE KEY-----";
        check("encrypted private key redacted", !Redactor.redact(enc).contains("MIIFsecretbytes"));

        // A long JSON string value must not overflow the field regex (it used to recurse once per character,
        // throwing StackOverflowError from about 1,600 characters and breaking every AI feature). The 200 KB
        // value is last so the regex has to scan it; the earlier fields sit before the 4,000-char truncation,
        // so they prove redaction still works around a long value rather than just being cut off.
        String longJson = "POST /u HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\r\n"
                + "{\"note\":\"keepme\",\"password\":\"hunter2\",\"image\":\"" + "QUJD".repeat(50_000) + "\"}";
        String redLong = null;
        boolean overflowed = false;
        try {
            redLong = Redactor.redact(longJson);
        } catch (StackOverflowError e) {
            overflowed = true;
        }
        check("long JSON string value does not overflow redaction", !overflowed);
        check("long JSON: sensitive field before the long value redacted",
                redLong != null && !redLong.contains("hunter2") && redLong.contains("[redacted]"));
        check("long JSON: non-sensitive field before the long value kept",
                redLong != null && redLong.contains("keepme"));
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

        // Additional secret shapes: GitHub, Stripe and OpenAI tokens, and a session id carried in the path.
        check("github token redacted", !Redactor.redact(
                "HTTP/1.1 200 OK\r\n\r\ntoken ghp_0123456789abcdefghijklmnopqrstuvwxyz").contains("ghp_0123456789"));
        check("github fine-grained PAT redacted", !Redactor.redact(
                "HTTP/1.1 200 OK\r\n\r\ngithub_pat_ABCDEFGHIJKLMNOPQRSTUV_wxyz0123456789")
                .contains("github_pat_ABCDEFGHIJKLMNOPQRSTUV"));
        check("stripe key redacted", !Redactor.redact(
                "HTTP/1.1 200 OK\r\n\r\nsk_live_abcdefghijklmnop0123456789").contains("sk_live_abcdefghij"));
        check("openai key redacted", !Redactor.redact(
                "HTTP/1.1 200 OK\r\n\r\nsk-proj-abcdefghijklmnopqrstuvwxyz0123").contains("sk-proj-abcdefghij"));
        check("jsessionid in path redacted", !Redactor.redact(
                "GET /app;jsessionid=0A1B2C3D4E5F6071 HTTP/1.1\r\nHost: ex.com\r\n\r\n").contains("0A1B2C3D4E5F6071"));
        check("Azure SAS sig value redacted", Redactor.redact(
                "GET /c/b?sv=2022-11-02&sig=ABC123signaturevalue HTTP/1.1\r\nHost: ex.com\r\n\r\n")
                .contains("sig=[redacted]"));
        // A harmless word that merely contains "sig" is not over-redacted.
        check("'design' not treated as a secret name", Redactor.redact(
                "GET /p?design=modern HTTP/1.1\r\nHost: ex.com\r\n\r\n").contains("design=modern"));

        String big = "H: v\r\n\r\n" + "x".repeat(Redactor.MAX_CHARS + 500);
        String truncated = Redactor.redact(big);
        check("long message truncated", truncated.length() <= Redactor.MAX_CHARS + 20
                && truncated.endsWith("[truncated]"));

        check("null stays null", Redactor.redact(null) == null);
    }

    // ---- redaction: compound names, content-type-aware body, URL-valued headers ----

    private static void redactorNameAndBodyTests() {
        System.out.println("Redactor (names and body)");

        // Compound key/secret header names (the token-prefix test alone misses these).
        String headers = "GET /v1/items HTTP/1.1\r\nHost: api.example.com\r\n"
                + "X-API-Key: live_AAAA1111\r\nApi-Key: azure_BBBB2222\r\nX-Goog-Api-Key: goog_CCCC3333\r\n"
                + "Ocp-Apim-Subscription-Key: apim_DDDD4444\r\n\r\n";
        String redHeaders = Redactor.redact(headers);
        check("X-API-Key redacted", !redHeaders.contains("live_AAAA1111"));
        check("Api-Key redacted", !redHeaders.contains("azure_BBBB2222"));
        check("X-Goog-Api-Key redacted", !redHeaders.contains("goog_CCCC3333"));
        check("APIM subscription key redacted", !redHeaders.contains("apim_DDDD4444"));
        check("Host kept", redHeaders.contains("Host: api.example.com"));

        // Sensitive query-string names: api_key and apiKey, not only the one-word apikey.
        String query = "POST /login?api_key=QS1&apiKey=QS2&safe=keep HTTP/1.1\r\nHost: ex.com\r\n\r\n";
        String redQuery = Redactor.redact(query);
        check("query api_key redacted", !redQuery.contains("QS1"));
        check("query apiKey redacted", !redQuery.contains("QS2"));
        check("non-sensitive query param kept", redQuery.contains("safe=keep"));

        // JSON body: sensitive field values redacted, evidence kept.
        String json = "POST /a HTTP/1.1\r\nHost: ex.com\r\nContent-Type: application/json\r\n\r\n"
                + "{\"user\":\"bob\",\"pass\":\"hunter2\",\"apiKey\":\"K1\",\"private_key\":\"K2\",\"note\":\"keepme\"}";
        String redJson = Redactor.redact(json);
        check("json pass redacted", !redJson.contains("hunter2"));
        check("json apiKey redacted", !redJson.contains("K1"));
        check("json private_key redacted", !redJson.contains("K2"));
        check("json non-sensitive value kept", redJson.contains("keepme") && redJson.contains("\"user\":\"bob\""));

        // HTML body must NOT be treated as a form: evidence and entities survive.
        String html = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                + "<p>Terms &amp; conditions</p><a href=\"/x?a=1&amp;token=abc\">n</a>"
                + "<div id=\"evidence\">KEEP THIS</div>";
        String redHtml = Redactor.redact(html);
        check("html evidence preserved", redHtml.contains("KEEP THIS") && redHtml.contains("id=\"evidence\""));
        check("html entity preserved", redHtml.contains("Terms &amp; conditions"));

        // JSON response whose value contains a URL with &token= must keep sibling fields intact.
        String jsonUrl = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"next\":\"/p?x=1&token=abc\",\"items\":[{\"id\":1,\"owner\":\"alice\"}]}";
        String redJsonUrl = Redactor.redact(jsonUrl);
        check("json sibling array preserved", redJsonUrl.contains("\"items\"") && redJsonUrl.contains("alice"));

        // A token inside a URL-valued response header is redacted.
        String location = "HTTP/1.1 302 Found\r\nLocation: https://app.ex.com/cb?access_token=SEKRET&v=1\r\n\r\n";
        String redLocation = Redactor.redact(location);
        check("Location access_token redacted", !redLocation.contains("SEKRET"));
        check("Location non-sensitive param kept", redLocation.contains("v=1"));
    }

    // ---- AiClient request body: reply-limit field name and omission ----

    private static void requestBodyTests() {
        System.out.println("AiClient (request body)");
        check("openai host detected", AiClient.isOpenAiApi("https://api.openai.com/v1"));
        check("other host not openai", !AiClient.isOpenAiApi("http://localhost:11434/v1"));
        check("gemini compat not openai", !AiClient.isOpenAiApi(
                "https://generativelanguage.googleapis.com/v1beta/openai"));

        String openai = AiClient.requestBody(
                AiSettings.snapshotOf(AiProvider.OPENAI, "https://api.openai.com/v1", "k", "m", "500", ""),
                "sys", "usr");
        check("openai uses max_completion_tokens", openai.contains("\"max_completion_tokens\":500")
                && !openai.contains("\"max_tokens\""));

        String local = AiClient.requestBody(
                AiSettings.snapshotOf(AiProvider.OLLAMA, "http://localhost:11434/v1", "", "m", "500", ""),
                "sys", "usr");
        check("local uses max_tokens", local.contains("\"max_tokens\":500")
                && !local.contains("max_completion_tokens"));

        String noLimit = AiClient.requestBody(
                AiSettings.snapshotOf(AiProvider.OPENAI, "https://api.openai.com/v1", "k", "m", "", ""),
                "sys", "usr");
        check("blank max tokens omits the field", !noLimit.contains("max_tokens")
                && !noLimit.contains("max_completion_tokens"));

        String withTemp = AiClient.requestBody(
                AiSettings.snapshotOf(AiProvider.OLLAMA, "http://localhost:11434/v1", "", "m", "", "0.2"),
                "sys", "usr");
        check("temperature sent when set", withTemp.contains("\"temperature\":0.2"));
    }

    // ---- AiSettings parsing and validation ----

    private static void settingsTests() {
        System.out.println("AiSettings");
        check("blank max tokens -> 0 (none)", AiSettings.parseMaxTokens("") == 0);
        check("\"0\" max tokens -> 0", AiSettings.parseMaxTokens("0") == 0);
        check("\"500\" max tokens -> 500", AiSettings.parseMaxTokens("500") == 500);
        check("negative max tokens -> 0", AiSettings.parseMaxTokens("-5") == 0);
        check("non-numeric max tokens -> 0", AiSettings.parseMaxTokens("abc") == 0);

        check("blank temperature -> null", AiSettings.parseTemperature("") == null);
        check("\"0.2\" temperature parsed", Double.valueOf(0.2).equals(AiSettings.parseTemperature("0.2")));
        check("NaN temperature -> null", AiSettings.parseTemperature("NaN") == null);

        check("blank max tokens valid", AiSettings.maxTokensProblem("") == null);
        check("whole max tokens valid", AiSettings.maxTokensProblem("1024") == null);
        check("negative max tokens flagged", AiSettings.maxTokensProblem("-1") != null);
        check("fractional max tokens flagged", AiSettings.maxTokensProblem("1.5") != null);
        check("temperature 0.2 valid", AiSettings.temperatureProblem("0.2") == null);
        check("temperature 5 flagged", AiSettings.temperatureProblem("5") != null);
    }

    // ---- raw request well-formedness (the Repeater timeout fix) ----

    private static void requestShapeTests() {
        System.out.println("AiTasks.ensureRequestWellFormed");
        String noBlankLine = "GET /a?x=1 HTTP/1.1\nHost: ex.com\nAccept: */*";
        String fixed = AiTasks.ensureRequestWellFormed(noBlankLine);
        check("CRLF line endings", fixed.contains("\r\n") && !fixed.contains("\n\n\r"));
        check("header block terminated", fixed.endsWith("\r\n\r\n"));
        check("no double terminator", !fixed.contains("\r\n\r\n\r\n"));

        String withBody = "POST /a HTTP/1.1\r\nHost: ex.com\r\nContent-Type: text/plain\r\n\r\nhello=world";
        String keptBody = AiTasks.ensureRequestWellFormed(withBody);
        check("body preserved", keptBody.endsWith("\r\n\r\nhello=world"));
        check("idempotent on well-formed request",
                keptBody.equals(AiTasks.ensureRequestWellFormed(keptBody)));

        String fenced = AiTasks.stripFences("```http\nGET / HTTP/1.1\nHost: ex.com\n```");
        check("fence stripped leaves no backticks", !fenced.contains("`"));
        check("stripped request can be made well-formed",
                AiTasks.ensureRequestWellFormed(fenced).endsWith("\r\n\r\n"));
    }

    // ---- analyze & test: turning an AI verdict into a finding ----

    private static void testFindingTests() {
        System.out.println("AiTasks.toTestFinding");
        AiTasks.TestFinding confirmed = new AiTasks.TestFinding("SQL injection", OwaspCategory.INJECTION,
                AuditIssueSeverity.HIGH, true, "the response leaked a SQL error", "use parameterised queries", "");
        OwaspFinding f = AiTasks.toTestFinding(confirmed, null);
        check("tagged [AI test]", "[AI test] SQL injection".equals(f.name()));
        check("confirmed -> FIRM confidence", f.confidence() == AuditIssueConfidence.FIRM);
        check("severity carried through", f.severity() == AuditIssueSeverity.HIGH);
        check("finding is endpoint-specific", f.endpointSpecific());
        check("detail mentions confirmed", f.detail().toLowerCase().contains("confirmed"));

        AiTasks.TestFinding possible = new AiTasks.TestFinding("Maybe IDOR",
                OwaspCategory.BROKEN_ACCESS_CONTROL, AuditIssueSeverity.MEDIUM, false, "", "", "");
        OwaspFinding f2 = AiTasks.toTestFinding(possible, null);
        check("possible -> TENTATIVE confidence", f2.confidence() == AuditIssueConfidence.TENTATIVE);
        check("empty remediation filled with guidance", !f2.remediation().isBlank());
        check("no evidence -> no markers", f2.responseMarkers().isEmpty());
    }

    // ---- review verdict parsing, including negated free-text verdicts ----

    private static void verdictTests() {
        System.out.println("AiTasks.toVerdict");
        check("'real' -> real", AiTasks.toVerdict("real") == AiTasks.Verdict.LIKELY_REAL);
        check("'false_positive' -> false positive",
                AiTasks.toVerdict("false_positive") == AiTasks.Verdict.LIKELY_FALSE_POSITIVE);
        check("'uncertain' -> uncertain", AiTasks.toVerdict("uncertain") == AiTasks.Verdict.UNCERTAIN);
        check("'not real' -> false positive",
                AiTasks.toVerdict("not real") == AiTasks.Verdict.LIKELY_FALSE_POSITIVE);
        check("'not a true positive' -> false positive",
                AiTasks.toVerdict("not a true positive") == AiTasks.Verdict.LIKELY_FALSE_POSITIVE);
        check("'unlikely to be real' -> false positive",
                AiTasks.toVerdict("unlikely to be real") == AiTasks.Verdict.LIKELY_FALSE_POSITIVE);
        check("'isn't real' -> false positive",
                AiTasks.toVerdict("isn't real") == AiTasks.Verdict.LIKELY_FALSE_POSITIVE);
        check("'not a false positive' -> real",
                AiTasks.toVerdict("not a false positive") == AiTasks.Verdict.LIKELY_REAL);
        check("'real, not false' -> real", AiTasks.toVerdict("real, not false") == AiTasks.Verdict.LIKELY_REAL);
        check("'false positive, not real' -> false positive",
                AiTasks.toVerdict("false positive, not real") == AiTasks.Verdict.LIKELY_FALSE_POSITIVE);
        check("negator in an earlier clause doesn't flip: 'no, it's real' -> real",
                AiTasks.toVerdict("no, it's real") == AiTasks.Verdict.LIKELY_REAL);
        check("'likely_real' -> real", AiTasks.toVerdict("likely_real") == AiTasks.Verdict.LIKELY_REAL);
        check("no verdict word -> uncertain", AiTasks.toVerdict("can't tell") == AiTasks.Verdict.UNCERTAIN);
        check("null -> uncertain", AiTasks.toVerdict(null) == AiTasks.Verdict.UNCERTAIN);
    }

    // ---- putting real values back into an AI-built request ----

    private static void restoreRedactedTests() {
        System.out.println("AiTasks.restoreRedactedQuery / restoreRedactedValues");
        String original = "GET /api/items?api_key=K-123&page=2 HTTP/1.1\r\nHost: ex.com\r\n\r\n";
        check("redactor blanks the query value", Redactor.redact(original).contains("api_key=[redacted]"));
        check("redact then restore gives the original request line back",
                AiTasks.restoreRedactedQuery(Redactor.redact(original), original).startsWith(
                        "GET /api/items?api_key=K-123&page=2 HTTP/1.1\r\n"));

        String probe = "GET /api/items?api_key=[redacted]&page=3%27 HTTP/1.1\r\nHost: ex.com\r\n\r\n";
        String restored = AiTasks.restoreRedactedQuery(probe, original);
        check("redacted value restored, the AI's probe value kept",
                restored.equals("GET /api/items?api_key=K-123&page=3%27 HTTP/1.1\r\nHost: ex.com\r\n\r\n"));
        check("URL-encoded marker restored", AiTasks.restoreRedactedQuery(
                "GET /api/items?api_key=%5Bredacted%5D HTTP/1.1\r\n\r\n", original)
                .startsWith("GET /api/items?api_key=K-123 HTTP/1.1\r\n"));
        check("repeated names restored in order", AiTasks.restoreRedactedQuery(
                "GET /a?t=[redacted]&t=[redacted] HTTP/1.1\r\n\r\n", "GET /a?t=A&t=B HTTP/1.1\r\n\r\n")
                .startsWith("GET /a?t=A&t=B HTTP/1.1"));
        check("parameter the original lacks is left alone", AiTasks.restoreRedactedQuery(
                "GET /a?other=[redacted] HTTP/1.1\r\n\r\n", original).contains("other=[redacted]"));
        check("original without a query changes nothing", AiTasks.restoreRedactedQuery(
                probe, "GET /api/items HTTP/1.1\r\n\r\n").equals(probe));
        String withBody = AiTasks.restoreRedactedQuery(
                "POST /a?api_key=[redacted] HTTP/1.1\r\nHost: ex.com\r\n\r\nnote=?api_key=[redacted]", original);
        check("only the request line is touched", withBody.startsWith("POST /a?api_key=K-123 HTTP/1.1\r\n")
                && withBody.endsWith("\r\n\r\nnote=?api_key=[redacted]"));

        // End to end, as the dashboard calls it: headers and query values both come back.
        HttpRequestResponse exchange = exchange(
                "GET /api?api_key=K1&q=x HTTP/1.1\r\nHost: ex.com\r\nCookie: sid=S1\r\n\r\n",
                "Host", "ex.com", "Cookie", "sid=S1");
        String aiRequest = "GET /api?api_key=[redacted]&q=%27 HTTP/1.1\r\nHost: ex.com\r\nCookie: [redacted]\r\n\r\n";
        String sendable = AiTasks.restoreRedactedValues(aiRequest, exchange);
        check("restoreRedactedValues restores the query value",
                sendable.startsWith("GET /api?api_key=K1&q=%27 HTTP/1.1\r\n"));
        check("restoreRedactedValues restores the cookie", sendable.contains("\r\nCookie: sid=S1\r\n"));
        check("restoreRedactedValues with no original changes nothing",
                AiTasks.restoreRedactedValues(aiRequest, null).equals(aiRequest));
    }

    /** A minimal request/response whose request has this raw text and these header name/value pairs. */
    private static HttpRequestResponse exchange(String rawRequest, String... headerNamesAndValues) {
        List<HttpHeader> headers = new ArrayList<>();
        for (int i = 0; i + 1 < headerNamesAndValues.length; i += 2) {
            headers.add(fake(HttpHeader.class,
                    Map.of("name", headerNamesAndValues[i], "value", headerNamesAndValues[i + 1])));
        }
        HttpRequest request = fake(HttpRequest.class, Map.of("toString", rawRequest, "headers", headers));
        return fake(HttpRequestResponse.class, Map.of("request", request));
    }

    /** An interface proxy that answers each no-argument method from {@code values}, or null. */
    @SuppressWarnings("unchecked")
    private static <T> T fake(Class<T> type, Map<String, Object> values) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
                (proxy, method, args) -> values.get(method.getName()));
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

            // 7b. empty answer because the model hit the reply limit while thinking (finish_reason=length)
            responseStatus = 200;
            responseBody = "{\"choices\":[{\"finish_reason\":\"length\",\"message\":{\"content\":\"\"}}]}";
            check("length finish reason explained", errorFrom(base).toLowerCase().contains("reply limit"));

            // 8. no key configured -> request fails before any call
            boolean threw = false;
            try {
                AiClient.complete(AiSettings.snapshotOf(AiProvider.CUSTOM, "", "", "m", "100", ""), "s", "u");
            } catch (AiException ex) {
                threw = true;
            }
            check("blank base URL rejected", threw);

            // 9. proposeTests parses the AI's JSON array of probes and makes each request well-formed.
            String probeArray = "[{\"purpose\":\"xss probe\",\"request\":\"GET /?q=x HTTP/1.1\\nHost: ex.com\"},"
                    + "{\"purpose\":\"sqli\",\"request\":\"GET /?id=1' HTTP/1.1\\nHost: ex.com\"}]";
            responseStatus = 200;
            responseBody = "{\"choices\":[{\"message\":{\"content\":" + Json.quote(probeArray) + "}}]}";
            List<AiTasks.Probe> probes = AiTasks.proposeTests(snapshot(base, "k"), null, 5);
            check("proposeTests parses probes", probes.size() == 2);
            check("probe purpose parsed", "xss probe".equals(probes.get(0).purpose()));
            check("probe request made well-formed", probes.get(0).rawRequest().endsWith("\r\n\r\n"));
            check("proposeTests honours the cap", AiTasks.proposeTests(snapshot(base, "k"), null, 1).size() == 1);

            // 10. evaluateTest: a "no" verdict reports nothing; "confirmed" yields a finding.
            responseBody = "{\"choices\":[{\"message\":{\"content\":" + Json.quote("{\"verdict\":\"no\"}") + "}}]}";
            check("evaluateTest 'no' -> null", AiTasks.evaluateTest(snapshot(base, "k"), "p", null) == null);
            String verdict = "{\"verdict\":\"confirmed\",\"issue\":\"SQLi\",\"category\":\"injection\","
                    + "\"severity\":\"high\",\"detail\":\"d\",\"remediation\":\"r\",\"evidence\":\"\"}";
            responseBody = "{\"choices\":[{\"message\":{\"content\":" + Json.quote(verdict) + "}}]}";
            AiTasks.TestFinding tf = AiTasks.evaluateTest(snapshot(base, "k"), "p", null);
            check("evaluateTest confirmed parsed", tf != null && tf.confirmed() && "SQLi".equals(tf.issue()));

            // 10b. Negated verdicts must not read as confirmed; "possible" is kept as a possible lead.
            responseBody = reply("{\"verdict\":\"unconfirmed\"}");
            check("evaluateTest 'unconfirmed' -> null", AiTasks.evaluateTest(snapshot(base, "k"), "p", null) == null);
            responseBody = reply("{\"verdict\":\"not confirmed\"}");
            check("evaluateTest 'not confirmed' -> null", AiTasks.evaluateTest(snapshot(base, "k"), "p", null) == null);
            responseBody = reply("{\"verdict\":\"possible\",\"issue\":\"X\",\"severity\":\"low\"}");
            AiTasks.TestFinding possible = AiTasks.evaluateTest(snapshot(base, "k"), "p", null);
            check("evaluateTest 'possible' -> possible lead", possible != null && !possible.confirmed());

            // 11. review verdict mapping: negated "false" reads as real; plain false_positive as FP.
            OwaspFinding dummy = OwaspFinding.of(OwaspCategory.INJECTION, "x").build();
            responseBody = reply("{\"verdict\":\"false_positive\",\"reason\":\"r\"}");
            check("review false_positive",
                    reviewVerdict(base, dummy) == AiTasks.Verdict.LIKELY_FALSE_POSITIVE);
            responseBody = reply("{\"verdict\":\"real\",\"reason\":\"r\"}");
            check("review real", reviewVerdict(base, dummy) == AiTasks.Verdict.LIKELY_REAL);
            responseBody = reply("{\"verdict\":\"not a false positive\",\"reason\":\"r\"}");
            check("review 'not a false positive' -> real",
                    reviewVerdict(base, dummy) == AiTasks.Verdict.LIKELY_REAL);

            // 12. Strict-JSON mode shapes: object-wrapped arrays parse through the client end to end.
            responseBody = reply("{\"probes\":[{\"purpose\":\"p\",\"request\":\"GET / HTTP/1.1\\nHost: a\"}]}");
            check("proposeTests parses object-wrapped probes",
                    AiTasks.proposeTests(snapshot(base, "k"), null, 5).size() == 1);
            // A lead must quote the exchange it was read from, so the exchange carries the quoted text.
            HttpRequestResponse quoted = exchange("GET /api/orders?debug=true HTTP/1.1\r\nHost: ex.com\r\n\r\n");
            responseBody = reply("{\"findings\":[{\"issue\":\"X\",\"severity\":\"low\","
                    + "\"evidence\":\"/api/orders?debug=true\"}]}");
            check("discover parses object-wrapped findings",
                    AiTasks.discover(snapshot(base, "k"), quoted).size() == 1);
        } finally {
            server.stop(0);
        }
    }

    private static AiSettings.Snapshot snapshot(String base, String key) {
        return AiSettings.snapshotOf(AiProvider.CUSTOM, base, key, "test-model", "256", "0.2");
    }

    /** Wraps assistant content as an OpenAI-style chat-completions response body. */
    private static String reply(String content) {
        return "{\"choices\":[{\"message\":{\"content\":" + Json.quote(content) + "}}]}";
    }

    private static AiTasks.Verdict reviewVerdict(String base, OwaspFinding finding) throws Exception {
        return AiTasks.review(snapshot(base, "k"), finding, OwaspEdition.OWASP_2025, "h", "u", null).verdict();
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
