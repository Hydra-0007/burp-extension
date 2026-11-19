package com.owasphelper.ai;

/**
 * An AI provider the assistant can talk to. Every provider here speaks the OpenAI "chat completions"
 * wire format ({@code POST <base>/chat/completions} with a {@code Bearer} key), so one client works for
 * all of them. Anthropic is reached through its OpenAI-compatible endpoint rather than its native
 * Messages API. The base URL, model and reply limit are starting points and can be edited in the AI
 * settings dialog.
 *
 * <p>The cloud presets suggest no reply limit (blank Max tokens), because their current models think
 * before answering and the thinking counts against the limit: a small cap can use it all up and leave
 * an empty answer. Local models get a cap so a slow machine isn't tied up by a long reply.</p>
 */
public enum AiProvider {
    OPENAI("OpenAI", "https://api.openai.com/v1", "gpt-6-luna", ""),
    GEMINI("Google Gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-4-hydrogen", ""),
    ANTHROPIC("Anthropic Claude (OpenAI-compatible)", "https://api.anthropic.com/v1", "claude-haiku-5-5", ""),
    OLLAMA("Ollama (local)", "http://localhost:11434/v1", "qwen2.5-coder:7b", "1024"),
    CUSTOM("Custom (OpenAI-compatible)", "", "", "1024");

    private final String displayName;
    private final String defaultBaseUrl;
    private final String defaultModel;
    private final String defaultMaxTokens;

    AiProvider(String displayName, String defaultBaseUrl, String defaultModel, String defaultMaxTokens) {
        this.displayName = displayName;
        this.defaultBaseUrl = defaultBaseUrl;
        this.defaultModel = defaultModel;
        this.defaultMaxTokens = defaultMaxTokens;
    }

    public String defaultBaseUrl() {
        return defaultBaseUrl;
    }

    public String defaultModel() {
        return defaultModel;
    }

    /** The suggested Max tokens text: a number, or blank to let the provider decide. */
    public String defaultMaxTokens() {
        return defaultMaxTokens;
    }

    /** The provider for a saved name, or {@link #OLLAMA} (the default) if the value is unknown. */
    public static AiProvider fromName(String name) {
        if (name != null) {
            for (AiProvider p : values()) {
                if (p.name().equals(name)) {
                    return p;
                }
            }
        }
        return OLLAMA;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
