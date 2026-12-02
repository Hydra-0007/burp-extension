---
inclusion: always
---

# AI Chat tab — plan and deferred work

Status: **v1 implemented (PR #19, merged 2026-12-01).** This note records decisions so they
carry across sessions. When work on the AI Chat feature resumes, remind the user about
the **Deferred follow-ups** below before starting.

## Feature

A **per-finding AI chat** in the OWASP Top 10 Helper extension: discuss a selected
finding and its request/response with the user's own AI provider (local Ollama by
default). Read-only — it never sends traffic to the target; requests go to Repeater and
the user decides whether to send them.

## Decisions (agreed with the user)

- **Placement:** a new detail sub-tab **after "AI analysis"** (not a separate Burp suite
  tab). Keeps the change inside `DashboardTab`; the selected table row is the chat's
  context.
- **Persistence:** conversations are **saved in the Burp project**, keyed by the finding's
  row `id`, via `FindingStore` as a new `chat-<id>` child object (alongside `finding-<id>`
  and `evidence-<id>`). Written on the existing single background writer thread; loaded
  lazily when the finding's chat is opened; deleted when the row or all findings are
  cleared; guarded by the `FORMAT` version field (skip unreadable, don't delete).
  - **Burp Community caveat:** no project storage (`store.isAvailable()` is false), so
    chats there are memory-only and lost on reload, same as findings today.

## Approved v1 scope

Tab + per-finding chat; context tick boxes (Finding / Request / Response, redacted via
`Redactor`); multi-message calls through a new `AiClient.chat(cfg, List<ChatMessage>)`;
history trimming that always keeps message 0 (the carried evidence); Stop button (own
busy flag, separate from the whole-list AI task); replies shown HTML-escaped (never as
HTML — the Swing pane would fetch `<img src>`); Send-to-Repeater for any request in a
reply (reusing `restoreRedactedHeaders` + `ensureRequestWellFormed`); quick-question
buttons; Activity log lines naming the model.

## Deferred follow-ups (remind the user about these)

1. **Streaming / live typing** — show the reply as it is written; also avoids the 90s
   request timeout on slow local models for long answers.
2. **"Ask about selected response text"** — use `Editor.selection()` to send only the
   highlighted part of a request/response, getting around the 4,000-char redaction cap.
