package com.owasphelper.ai;

import com.owasphelper.ai.AiSettings.Snapshot;
import com.owasphelper.util.Json;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * Sends a chat-completion request to an OpenAI-compatible endpoint and returns the reply text. Uses the
 * JDK HTTP client directly, so AI traffic does not pass through Burp's proxy. Every failure is turned
 * into an {@link AiException} with a message fit to show the user.
 */
public final class AiClient {

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(20);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(90);
    private static final int MAX_ERROR_CHARS = 300;

    private AiClient() {
    }

    /**
     * Sends the prompt and returns the assistant's reply.
     *
     * @throws AiException if the configuration is incomplete, the request fails, or the reply can't be read
     */
    public static String complete(Snapshot cfg, String systemMessage, String userMessage) throws AiException {
        if (cfg == null || cfg.baseUrl().isBlank()) {
            throw new AiException("No AI endpoint is configured. Set one with the AI... button.");
        }
        if (cfg.model().isBlank()) {
            throw new AiException("No AI model is configured. Set one with the AI... button.");
        }

        String body = requestBody(cfg, systemMessage, userMessage);
        HttpRequest.Builder request = HttpRequest.newBuilder(endpoint(cfg.baseUrl()))
                .timeout(REQUEST_TIMEOUT)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        if (!cfg.apiKey().isEmpty()) {
            request.header("Authorization", "Bearer " + cfg.apiKey());
        }

        HttpClient client = HttpClient.newBuilder().connectTimeout(CONNECT_TIMEOUT).build();
        HttpResponse<String> response;
        try {
            response = client.send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (java.net.http.HttpConnectTimeoutException e) {
            throw new AiException("Timed out connecting to the AI endpoint. Check the base URL and your network.", e);
        } catch (java.io.IOException e) {
            throw new AiException("Could not reach the AI endpoint: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AiException("The AI request was interrupted.", e);
        }

        int status = response.statusCode();
        if (status < 200 || status >= 300) {
            throw new AiException("The AI provider returned HTTP " + status + ": " + errorMessage(response.body()));
        }
        return extractContent(response.body());
    }

    private static URI endpoint(String baseUrl) throws AiException {
        String base = baseUrl.trim();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        String url = base.endsWith("/chat/completions") ? base : base + "/chat/completions";
        try {
            return URI.create(url);
        } catch (IllegalArgumentException e) {
            throw new AiException("The AI base URL is not valid: " + baseUrl);
        }
    }

    private static String requestBody(Snapshot cfg, String systemMessage, String userMessage) {
        StringBuilder b = new StringBuilder(512);
        b.append("{\"model\":").append(Json.quote(cfg.model()));
        b.append(",\"messages\":[");
        b.append("{\"role\":\"system\",\"content\":").append(Json.quote(systemMessage)).append('}');
        b.append(",{\"role\":\"user\",\"content\":").append(Json.quote(userMessage)).append('}');
        b.append(']');
        if (cfg.maxTokens() > 0) {
            b.append(",\"max_tokens\":").append(cfg.maxTokens());
        }
        if (cfg.temperature() != null) {
            b.append(",\"temperature\":").append(cfg.temperature());
        }
        b.append(",\"stream\":false}");
        return b.toString();
    }

    /** Pulls {@code choices[0].message.content} out of a successful response. */
    private static String extractContent(String responseBody) throws AiException {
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
        Map<String, Object> message = Json.asObject(Json.asObject(choices.get(0)) == null
                ? null : Json.asObject(choices.get(0)).get("message"));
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
