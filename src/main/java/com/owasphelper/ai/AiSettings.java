package com.owasphelper.ai;

import burp.api.montoya.persistence.Preferences;

import java.util.Locale;

/**
 * The AI provider configuration: whether the assistant is on, which provider, the endpoint, API key and
 * model, and request limits. Saved in Burp's user preferences so it survives restarts and applies to
 * every project.
 *
 * <p>The API key is stored in Burp's preferences, which are written to disk in clear text. To avoid
 * saving it, leave the key blank and set the {@code OWASP_HELPER_AI_KEY} environment variable before
 * starting Burp; a blank saved key falls back to that variable.</p>
 *
 * <p>Fields are read from the Swing thread and from the background thread that makes the AI call, so
 * reads and writes are synchronized and callers take an immutable {@link Snapshot} for a request.</p>
 */
public final class AiSettings {

    /** Environment variable used when no key is saved, so the key need not be written to disk. */
    public static final String KEY_ENV_VAR = "OWASP_HELPER_AI_KEY";

    private static final String P_ENABLED = "aiEnabled";
    private static final String P_PROVIDER = "aiProvider";
    private static final String P_BASE_URL = "aiBaseUrl";
    private static final String P_API_KEY = "aiApiKey";
    private static final String P_MODEL = "aiModel";
    private static final String P_MAX_TOKENS = "aiMaxTokens";
    private static final String P_TEMPERATURE = "aiTemperature";
    private static final String P_JSON_MODE = "aiJsonMode";

    /**
     * An immutable copy of the settings for one request, safe to hand to a background thread.
     *
     * @param maxTokens   the reply limit, or 0 to send none and let the provider decide
     * @param temperature the sampling temperature, or null to send none
     */
    public record Snapshot(AiProvider provider, String baseUrl, String apiKey, String model,
                           int maxTokens, Double temperature, boolean jsonMode) {
    }

    private final Preferences preferences;

    private boolean enabled;
    private AiProvider provider = AiProvider.OLLAMA;
    private String baseUrl = AiProvider.OLLAMA.defaultBaseUrl();
    private String apiKey = "";
    private String model = AiProvider.OLLAMA.defaultModel();
    private String maxTokens = AiProvider.OLLAMA.defaultMaxTokens();
    private String temperature = "";
    /** Whether to ask the provider for strict JSON on the JSON tasks; on by default. */
    private boolean jsonMode = true;

    public AiSettings(Preferences preferences) {
        this.preferences = preferences;
        load();
    }

    private synchronized void load() {
        try {
            enabled = "true".equals(pref(P_ENABLED));
            provider = AiProvider.fromName(pref(P_PROVIDER));
            baseUrl = orElse(pref(P_BASE_URL), provider.defaultBaseUrl());
            apiKey = orElse(pref(P_API_KEY), "");
            model = orElse(pref(P_MODEL), provider.defaultModel());
            // Only a value that was never saved gets the default: a saved blank means "send no limit".
            String savedMaxTokens = pref(P_MAX_TOKENS);
            maxTokens = savedMaxTokens == null ? provider.defaultMaxTokens() : savedMaxTokens;
            temperature = orElse(pref(P_TEMPERATURE), "");
            // Default on: only an explicit "false" disables it.
            jsonMode = !"false".equals(pref(P_JSON_MODE));
        } catch (RuntimeException ignored) {
            // unreadable preferences: keep the defaults
        }
    }

    public synchronized boolean isEnabled() {
        return enabled;
    }

    public synchronized AiProvider provider() {
        return provider;
    }

    public synchronized String baseUrl() {
        return baseUrl;
    }

    public synchronized String apiKey() {
        return apiKey;
    }

    public synchronized String model() {
        return model;
    }

    public synchronized String maxTokens() {
        return maxTokens;
    }

    public synchronized String temperature() {
        return temperature;
    }

    public synchronized boolean jsonMode() {
        return jsonMode;
    }

    /** Whether a request can be attempted: the assistant is on and an endpoint and model are set. */
    public synchronized boolean isConfigured() {
        return enabled && !baseUrl.isBlank() && !model.isBlank();
    }

    public synchronized void update(boolean enabled, AiProvider provider, String baseUrl, String apiKey,
                                    String model, String maxTokens, String temperature, boolean jsonMode) {
        this.enabled = enabled;
        this.provider = provider == null ? AiProvider.OPENAI : provider;
        this.baseUrl = baseUrl == null ? "" : baseUrl.trim();
        this.apiKey = apiKey == null ? "" : apiKey.trim();
        this.model = model == null ? "" : model.trim();
        this.maxTokens = maxTokens == null ? "" : maxTokens.trim();
        this.temperature = temperature == null ? "" : temperature.trim();
        this.jsonMode = jsonMode;
        save();
    }

    private void save() {
        try {
            preferences.setString(P_ENABLED, Boolean.toString(enabled));
            preferences.setString(P_PROVIDER, provider.name());
            preferences.setString(P_BASE_URL, baseUrl);
            preferences.setString(P_API_KEY, apiKey);
            preferences.setString(P_MODEL, model);
            preferences.setString(P_MAX_TOKENS, maxTokens);
            preferences.setString(P_TEMPERATURE, temperature);
            preferences.setString(P_JSON_MODE, Boolean.toString(jsonMode));
        } catch (RuntimeException ignored) {
            // the choice still applies to this session even if it can't be persisted
        }
    }

    /** An immutable copy for a request, with the key resolved from the environment if none is saved. */
    public static Snapshot snapshotOf(AiProvider provider, String baseUrl, String apiKey, String model,
                                      String maxTokens, String temperature) {
        return snapshotOf(provider, baseUrl, apiKey, model, maxTokens, temperature, true);
    }

    public static Snapshot snapshotOf(AiProvider provider, String baseUrl, String apiKey, String model,
                                      String maxTokens, String temperature, boolean jsonMode) {
        return new Snapshot(provider, baseUrl == null ? "" : baseUrl.trim(), resolveKey(apiKey),
                model == null ? "" : model.trim(), parseMaxTokens(maxTokens), parseTemperature(temperature),
                jsonMode);
    }

    public synchronized Snapshot snapshot() {
        return snapshotOf(provider, baseUrl, apiKey, model, maxTokens, temperature, jsonMode);
    }

    private static String resolveKey(String apiKey) {
        String key = apiKey == null ? "" : apiKey.trim();
        if (!key.isEmpty()) {
            return key;
        }
        try {
            String env = System.getenv(KEY_ENV_VAR);
            return env == null ? "" : env.trim();
        } catch (SecurityException e) {
            return "";
        }
    }

    /** The reply limit to send: blank, 0, or anything that isn't a positive whole number means none. */
    static int parseMaxTokens(String value) {
        if (value == null || value.isBlank()) {
            return 0;
        }
        try {
            return Math.max(0, Integer.parseInt(value.trim()));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /** The temperature to send, or null for blank or anything that isn't a finite number. */
    static Double parseTemperature(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            double t = Double.parseDouble(value.trim());
            // NaN or Infinity would make the JSON request body invalid.
            return Double.isFinite(t) ? t : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** Why the Max tokens text can't be saved, or null if it is blank or a whole number of 0 or more. */
    public static String maxTokensProblem(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            if (Integer.parseInt(value.trim()) >= 0) {
                return null;
            }
        } catch (NumberFormatException e) {
            // reported below
        }
        return "Max tokens must be a whole number, or blank to let the provider decide.";
    }

    /** Why the Temperature text can't be saved, or null if it is blank or a number from 0 to 2. */
    public static String temperatureProblem(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        Double t = parseTemperature(value);
        if (t != null && t >= 0 && t <= 2) {
            return null;
        }
        return "Temperature must be a number from 0 to 2, or blank to use the provider's default.";
    }

    private String pref(String key) {
        String value = preferences.getString(key);
        return value == null ? null : value;
    }

    private static String orElse(String value, String fallback) {
        return value == null || value.isEmpty() ? fallback : value;
    }

    /** Lower-cases for logging the provider without leaking the key. */
    public synchronized String describe() {
        return provider + " (" + model + ") at " + baseUrl.toLowerCase(Locale.ROOT);
    }
}
