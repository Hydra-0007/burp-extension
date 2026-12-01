package com.owasphelper.ai;

/**
 * One turn in an AI chat: who said it and the text. Only {@link Role#USER} and {@link Role#ASSISTANT}
 * turns are stored in a {@link ChatSession}; the {@link Role#SYSTEM} rules are built fresh for each
 * request and never saved.
 */
public record ChatMessage(Role role, String text) {

    /** The OpenAI chat-completions roles. {@link #wire} is the value sent in the request body. */
    public enum Role {
        USER("user"),
        ASSISTANT("assistant"),
        SYSTEM("system");

        private final String wire;

        Role(String wire) {
            this.wire = wire;
        }

        /** The role name as the chat-completions API expects it. */
        public String wire() {
            return wire;
        }

        /** The role for a saved wire name, or {@link #USER} for anything unknown. */
        public static Role fromWire(String wire) {
            if (wire != null) {
                for (Role r : values()) {
                    if (r.wire.equalsIgnoreCase(wire.trim())) {
                        return r;
                    }
                }
            }
            return USER;
        }
    }

    public ChatMessage {
        if (role == null) {
            role = Role.USER;
        }
        if (text == null) {
            text = "";
        }
    }

    public static ChatMessage user(String text) {
        return new ChatMessage(Role.USER, text);
    }

    public static ChatMessage assistant(String text) {
        return new ChatMessage(Role.ASSISTANT, text);
    }

    public static ChatMessage system(String text) {
        return new ChatMessage(Role.SYSTEM, text);
    }
}
