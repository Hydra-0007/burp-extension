package com.owasphelper.ai;

import com.owasphelper.ai.AiSettings.Snapshot;
import com.owasphelper.util.Json;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Sends a chat-completion request to an OpenAI-compatible endpoint and returns the reply text. Uses the
 * JDK HTTP client directly, so AI traffic does not pass through Burp's proxy. Every failure is turned
 * into an {@link AiException} with a message fit to show the user.
 */
public final class AiClient {

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(20);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(90);
    private static final Duration LIST_TIMEOUT = Duration.ofSeconds(10);
    private static final int MAX_ERROR_CHARS = 300;

    /**
     * The temperature sent with the JSON tasks (review, find issues, test probes) when the user left
     * Temperature blank. Those tasks classify an exchange and quote evidence rather than write prose, so the
     * same input should give the same answer. At a provider's default (often 0.8 to 1) a model invents a
     * different set of leads, with different titles, on every run.
     */
    static final double JSON_TASK_TEMPERATURE = 0.0;

    /**
     * Endpoint and model pairs that rejected {@link #JSON_TASK_TEMPERATURE}. Some reasoning models accept
     * only their default temperature and answer HTTP 400 to any other value. After the first such answer the
     * request is retried without a temperature, and none is sent to that model again while the extension is
     * loaded, so later calls don't pay for a failed request.
     */
    private static final Set<String> TEMPERATURE_REJECTED = ConcurrentHashMap.newKeySet();

    /**
     * One client is shared across all calls. Building a new {@link HttpClient} per request leaks a
     * connection pool and thread each time, so it is created once, lazily, and reused.
     */
    private static volatile HttpClient sharedClient;

    private AiClient() {
    }

    private static HttpClient client() {
        HttpClient local = sharedClient;
        if (local == null) {
            synchronized (AiClient.class) {
                local = sharedClient;
                if (local == null) {
                    local = HttpClient.newBuilder().connectTimeout(CONNECT_TIMEOUT).build();
                    sharedClient = local;
                }
            }
        }
        return local;
    }

    /**
     * Sends the prompt and returns the assistant's reply.
     *
     * @throws AiException if the configuration is incomplete, the request fails, or the reply can't be read
     */
    public static String complete(Snapshot cfg, String systemMessage, String userMessage) throws AiException {
        return complete(cfg, systemMessage, userMessage, false);
    }

    /**
     * As {@link #complete(Snapshot, String, String)}, but asks the provider to return a strict JSON object
     * (via {@code response_format}) when the user's settings allow it. Use for the tasks that parse the
     * reply as JSON (review, discover, propose/evaluate tests); the free-text tasks use {@link #complete}.
     */
    public static String completeJson(Snapshot cfg, String systemMessage, String userMessage) throws AiException {
        return complete(cfg, systemMessage, userMessage, true);
    }

    /**
     * Sends a multi-turn chat and returns the assistant's reply, for the AI Chat tab. The {@code messages}
     * already include the system rules and the context-bearing first turn. No strict-JSON format is asked
     * for, because chat replies are free text.
     */
    public static String chat(Snapshot cfg, List<ChatMessage> messages) throws AiException {
        return post(cfg, requestBody(cfg, messages, false));
    }

    /**
     * Sends one system + user prompt. A JSON task with Temperature left blank is sent with
     * {@link #JSON_TASK_TEMPERATURE}; if the provider rejects that value, the request is sent again without
     * one (see {@link #TEMPERATURE_REJECTED}).
     */
    private static String complete(Snapshot cfg, String systemMessage, String userMessage, boolean jsonObject)
            throws AiException {
        List<ChatMessage> messages = List.of(ChatMessage.system(systemMessage), ChatMessage.user(userMessage));
        boolean sendDefault = jsonObject && cfg != null && cfg.temperature() == null
                && !TEMPERATURE_REJECTED.contains(modelKey(cfg));
        if (!sendDefault) {
            return post(cfg, requestBody(cfg, messages, jsonObject, null));
        }
        HttpResponse<String> response = send(cfg, requestBody(cfg, messages, true, JSON_TASK_TEMPERATURE));
        if (rejectsTemperature(response)) {
            TEMPERATURE_REJECTED.add(modelKey(cfg));
            response = send(cfg, requestBody(cfg, messages, true, null));
        }
        return readReply(response, cfg.maxTokens());
    }

    /** The endpoint and model a temperature rejection applies to. */
    private static String modelKey(Snapshot cfg) {
        return cfg.baseUrl().trim().toLowerCase(Locale.ROOT) + " " + cfg.model().trim();
    }

    /** True for a 400 or 422 answer whose error text names the temperature, as providers reject a value. */
    private static boolean rejectsTemperature(HttpResponse<String> response) {
        int status = response.statusCode();
        String body = response.body();
        return (status == 400 || status == 422) && body != null
                && body.toLowerCase(Locale.ROOT).contains("temperature");
    }

    /** Validates the configuration, POSTs the body to the chat-completions endpoint, and returns the reply. */
    private static String post(Snapshot cfg, String body) throws AiException {
        HttpResponse<String> response = send(cfg, body);
        return readReply(response, cfg.maxTokens());
    }

    /** Validates the configuration and POSTs the body to the chat-completions endpoint. */
    private static HttpResponse<String> send(Snapshot cfg, String body) throws AiException {
        if (cfg == null || cfg.baseUrl().isBlank()) {
            throw new AiException("No AI endpoint is configured. Set one in AI \u25be \u2192 Settings...");
        }
        if (cfg.model().isBlank()) {
            throw new AiException("No AI model is configured. Set one in AI \u25be \u2192 Settings...");
        }

        HttpRequest.Builder request = HttpRequest.newBuilder(endpoint(cfg.baseUrl()))
                .timeout(REQUEST_TIMEOUT)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        if (!cfg.apiKey().isEmpty()) {
            request.header("Authorization", "Bearer " + cfg.apiKey());
        }

        try {
            return client().send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (java.net.http.HttpConnectTimeoutException e) {
            throw new AiException("Timed out connecting to the AI endpoint. Check the base URL and your network.", e);
        } catch (java.io.IOException e) {
            throw new AiException("Could not reach the AI endpoint: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AiException("The AI request was interrupted.", e);
        }
    }

    /** The reply text of a chat-completions answer, or an {@link AiException} for an error status. */
    private static String readReply(HttpResponse<String> response, int maxTokens) throws AiException {
        int status = response.statusCode();
        if (status < 200 || status >= 300) {
            throw new AiException("The AI provider returned HTTP " + status + ": " + errorMessage(response.body()));
        }
        return extractContent(response.body(), maxTokens);
    }

    /**
     * Lists the model names the endpoint reports, via {@code GET <base>/models} (the OpenAI-compatible
     * endpoint Ollama, LM Studio, OpenAI and others all expose). Used by the "Detect local AI" button so
     * the user can pick from the models actually installed rather than typing a name.
     *
     * @return the model ids, sorted, never null (may be empty if the endpoint reports none)
     * @throws AiException if the endpoint can't be reached or the reply can't be read
     */
    public static List<String> listModels(String baseUrl, String apiKey) throws AiException {
        if (baseUrl == null || baseUrl.isBlank()) {
            throw new AiException("No AI endpoint is configured.");
        }
        HttpRequest.Builder request = HttpRequest.newBuilder(modelsEndpoint(baseUrl))
                .timeout(LIST_TIMEOUT)
                .header("Accept", "application/json")
                .GET();
        if (apiKey != null && !apiKey.isBlank()) {
            request.header("Authorization", "Bearer " + apiKey.trim());
        }

        HttpResponse<String> response;
        try {
            response = client().send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (java.net.http.HttpConnectTimeoutException e) {
            throw new AiException("Timed out connecting to " + baseUrl + ". Is the AI server running?", e);
        } catch (java.io.IOException e) {
            throw new AiException("Could not reach " + baseUrl + ": " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AiException("The request was interrupted.", e);
        }

        int status = response.statusCode();
        if (status < 200 || status >= 300) {
            throw new AiException("The endpoint returned HTTP " + status + ": " + errorMessage(response.body()));
        }
        return parseModelList(response.body());
    }

    /** Pulls the model ids out of an OpenAI-style {@code {"data":[{"id":...}]}} list. */
    private static List<String> parseModelList(String responseBody) throws AiException {
        Object root;
        try {
            root = Json.parse(responseBody);
        } catch (Json.JsonException e) {
            throw new AiException("The endpoint returned an unreadable model list: " + snippet(responseBody));
        }
        Map<String, Object> obj = Json.asObject(root);
        List<Object> data = obj == null ? null : Json.asArray(obj.get("data"));
        if (data == null) {
            // Some servers return {"models":[...]} or a bare array; accept those too.
            data = obj == null ? Json.asArray(root) : Json.asArray(obj.get("models"));
        }
        if (data == null) {
            throw new AiException("The endpoint returned no model list: " + snippet(responseBody));
        }
        TreeSet<String> names = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        for (Object element : data) {
            Map<String, Object> entry = Json.asObject(element);
            String id = entry == null ? Json.asString(element) : firstNonBlank(
                    Json.asString(entry.get("id")), Json.asString(entry.get("name")),
                    Json.asString(entry.get("model")));
            if (id != null && !id.isBlank()) {
                names.add(id.trim());
            }
        }
        return new ArrayList<>(names);
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return null;
    }

    private static URI modelsEndpoint(String baseUrl) throws AiException {
        String base = trimTrailingSlashes(baseUrl.trim());
        String url = base.endsWith("/models") ? base : base + "/models";
        try {
            return URI.create(url);
        } catch (IllegalArgumentException e) {
            throw new AiException("The AI base URL is not valid: " + baseUrl);
        }
    }

    private static String trimTrailingSlashes(String base) {
        String b = base;
        while (b.endsWith("/")) {
            b = b.substring(0, b.length() - 1);
        }
        return b;
    }

    private static URI endpoint(String baseUrl) throws AiException {
        String base = trimTrailingSlashes(baseUrl.trim());
        String url = base.endsWith("/chat/completions") ? base : base + "/chat/completions";
        try {
            return URI.create(url);
        } catch (IllegalArgumentException e) {
            throw new AiException("The AI base URL is not valid: " + baseUrl);
        }
    }

    static String requestBody(Snapshot cfg, String systemMessage, String userMessage) {
        return requestBody(cfg, systemMessage, userMessage, false);
    }

    /**
     * Builds the chat-completions request body. When {@code jsonObject} is set and the user hasn't turned
     * strict JSON off, a {@code response_format: {"type":"json_object"}} field is added so the provider
     * returns valid JSON instead of prose the reply parser has to dig through. Providers that don't know
     * the field ignore it, and the JSON prompts still work; the toggle exists for the rare endpoint that
     * rejects it.
     */
    static String requestBody(Snapshot cfg, String systemMessage, String userMessage, boolean jsonObject) {
        return requestBody(cfg, List.of(ChatMessage.system(systemMessage), ChatMessage.user(userMessage)), jsonObject);
    }

    /**
     * Builds the chat-completions request body for an arbitrary list of messages. The two-message
     * {@link #requestBody(Snapshot, String, String, boolean)} delegates here, so the single-prompt tasks
     * and the chat produce the same wire format. A JSON task gets {@link #JSON_TASK_TEMPERATURE} when the
     * user set no temperature; a free-text task (chat, explanations) gets none, so the provider decides.
     */
    static String requestBody(Snapshot cfg, List<ChatMessage> messages, boolean jsonObject) {
        return requestBody(cfg, messages, jsonObject, jsonObject ? JSON_TASK_TEMPERATURE : null);
    }

    /**
     * As {@link #requestBody(Snapshot, List, boolean)}, with {@code fallbackTemperature} sent when the user
     * set no temperature; null sends none. The user's own value always wins.
     */
    static String requestBody(Snapshot cfg, List<ChatMessage> messages, boolean jsonObject,
                              Double fallbackTemperature) {
        StringBuilder b = new StringBuilder(512);
        b.append("{\"model\":").append(Json.quote(cfg.model()));
        b.append(",\"messages\":[");
        for (int i = 0; i < messages.size(); i++) {
            ChatMessage m = messages.get(i);
            if (i > 0) {
                b.append(',');
            }
            b.append("{\"role\":").append(Json.quote(m.role().wire()))
                    .append(",\"content\":").append(Json.quote(m.text())).append('}');
        }
        b.append(']');
        if (jsonObject && cfg.jsonMode()) {
            b.append(",\"response_format\":{\"type\":\"json_object\"}");
        }
        if (cfg.maxTokens() > 0) {
            b.append(isOpenAiApi(cfg.baseUrl()) ? ",\"max_completion_tokens\":" : ",\"max_tokens\":")
                    .append(cfg.maxTokens());
        }
        Double temperature = cfg.temperature() != null ? cfg.temperature() : fallbackTemperature;
        if (temperature != null) {
            b.append(",\"temperature\":").append(temperature);
        }
        b.append(",\"stream\":false}");
        return b.toString();
    }

    /**
     * True for OpenAI's own API, which takes the reply limit as {@code max_completion_tokens}: its reasoning
     * models reject the older {@code max_tokens}. Other OpenAI-compatible servers (Ollama, LM Studio, the
     * Gemini and Anthropic compatibility endpoints) accept {@code max_tokens}, so they keep getting it.
     */
    static boolean isOpenAiApi(String baseUrl) {
        try {
            String host = URI.create(baseUrl == null ? "" : baseUrl.trim()).getHost();
            return host != null && host.equalsIgnoreCase("api.openai.com");
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** Pulls {@code choices[0].message.content} out of a successful response. */
    private static String extractContent(String responseBody, int maxTokens) throws AiException {
        Object root;
        try {
            root = Json.parse(responseBody);
        } catch (Json.JsonException e) {
            throw new AiException("The AI provider returned an unreadable response: " + snippet(responseBody));
        }
        Map<String, Object> obj = Json.asObject(root);
        List<Object> choices = obj == null ? null : Json.asArray(obj.get("choices"));
        if (choices == null || choices.isEmpty()) {
            throw new AiException("The AI response contained no choices: " + snippet(responseBody));
        }
        Map<String, Object> choice = Json.asObject(choices.get(0));
        Map<String, Object> message = choice == null ? null : Json.asObject(choice.get("message"));
        if (message == null) {
            throw new AiException("The AI response had no message: " + snippet(responseBody));
        }
        String content = contentToString(message.get("content"));
        if (content != null && !content.isBlank()) {
            return content.strip();
        }
        String refusal = Json.asString(message.get("refusal"));
        if (refusal != null && !refusal.isBlank()) {
            throw new AiException("The AI declined to answer: " + refusal.strip());
        }
        if ("length".equals(Json.asString(choice.get("finish_reason")))) {
            // Reasoning models count their hidden thinking against the limit, so a small cap can be used up
            // before any answer is written.
            throw new AiException("The model reached its reply limit before it wrote an answer"
                    + (maxTokens > 0 ? " (Max tokens is " + maxTokens + ")" : "")
                    + ". Raise Max tokens in AI \u25be \u2192 Settings, or leave it blank to let the provider decide.");
        }
        throw new AiException("The AI returned an empty answer.");
    }

    /** Content is normally a string, but some providers return an array of typed parts. */
    private static String contentToString(Object content) {
        if (content instanceof String s) {
            return s;
        }
        List<Object> parts = Json.asArray(content);
        if (parts == null) {
            return null;
        }
        StringBuilder text = new StringBuilder();
        for (Object part : parts) {
            Map<String, Object> partObj = Json.asObject(part);
            if (partObj != null) {
                String t = Json.asString(partObj.get("text"));
                if (t != null) {
                    text.append(t);
                }
            }
        }
        return text.length() == 0 ? null : text.toString();
    }

    /** The provider's error text if the body is JSON with an {@code error.message}, else a snippet. */
    private static String errorMessage(String responseBody) {
        try {
            Map<String, Object> obj = Json.asObject(Json.parse(responseBody));
            Map<String, Object> error = obj == null ? null : Json.asObject(obj.get("error"));
            if (error != null) {
                String message = Json.asString(error.get("message"));
                if (message != null && !message.isBlank()) {
                    return message.strip();
                }
            }
            if (obj != null && obj.get("error") instanceof String s && !s.isBlank()) {
                return s.strip();
            }
        } catch (Json.JsonException ignored) {
            // not JSON: fall through to a plain snippet
        }
        return snippet(responseBody);
    }

    private static String snippet(String body) {
        if (body == null || body.isBlank()) {
            return "(empty response)";
        }
        String trimmed = body.strip();
        return trimmed.length() > MAX_ERROR_CHARS ? trimmed.substring(0, MAX_ERROR_CHARS) + "..." : trimmed;
    }
}
