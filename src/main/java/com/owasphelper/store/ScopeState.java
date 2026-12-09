package com.owasphelper.store;

import com.owasphelper.ai.ChatMessage;

import java.util.List;

/**
 * The saved "AI Scope" analysis read back from the Burp project: the recon report, the redacted
 * attack-surface summary it was built from (the chat's context), and the chat turns.
 *
 * @param report  the recon report text
 * @param summary the redacted attack-surface summary (chat context), may be empty
 * @param chat    the user/assistant turns, oldest first
 */
public record ScopeState(String report, String summary, List<ChatMessage> chat) {
}
