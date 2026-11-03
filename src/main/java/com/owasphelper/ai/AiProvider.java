package com.owasphelper.ai;

/**
 * An AI provider the assistant can talk to. Every provider here speaks the OpenAI "chat completions"
 * wire format ({@code POST <base>/chat/completions} with a {@code Bearer} key), so one client works for
 * all of them. Anthropic is reached through its OpenAI-compatible endpoint rather than its native
 * Messages API. The base URL and model are starting points and can be edited in the AI settings dialog.
 */
public enum AiProvider {
    OPENAI("OpenAI", "https://api.openai.com/v1", "gpt-4o-mini"),
    GEMINI("Google Gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-2.5-flash"),
    ANTHROPIC("Anthropic Claude (OpenAI-compatible)", "https://api.anthropic.com/v1", "claude-3-5-haiku-latest"),
    OLLAMA("Ollama (local)", "http://localhost:11434/v1", "qwen2.5-coder:7b"),
    CUSTOM("Custom (OpenAI-compatible)", "", "");

    private final String displayName;
    private final String defaultBaseUrl;
    private final String defaultModel;

    AiProvider(String displayName, String defaultBaseUrl, String defaultModel) {
        this.displayName = displayName;
        this.defaultBaseUrl = defaultBaseUrl;
        this.defaultModel = defaultModel;
    }

    public String defaultBaseUrl() {
        return defaultBaseUrl;
    }

    public String defaultModel() {
        return defaultModel;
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
