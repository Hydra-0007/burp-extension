package com.owasphelper.ui;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.owasphelper.ai.AiClient;
import com.owasphelper.ai.AiException;
import com.owasphelper.ai.AiProvider;
import com.owasphelper.ai.AiSettings;
import com.owasphelper.ai.ChatMessage;
import com.owasphelper.ai.ChatSession;
import com.owasphelper.model.OwaspEdition;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.util.Html;

import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JEditorPane;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.event.ActionEvent;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/**
 * The "AI Chat" detail tab: a conversation with the user's own AI provider about the finding selected in
 * the dashboard, carrying that finding and its (redacted) request and response as context. Read-only — it
 * never sends traffic to the target; a request the AI writes can be sent to Repeater, where the user
 * decides whether to run it.
 *
 * <p>The panel holds no finding state of its own beyond the current target; the conversation lives in a
 * {@link ChatSession} owned by the dashboard row, so switching rows keeps each finding's chat, and the
 * dashboard saves it in the Burp project. Everything the panel can't do itself (check the AI settings,
 * load evidence, send to Repeater, persist the chat, log activity) is delegated to a {@link Host}.</p>
 *
 * <p>All UI runs on the Swing event dispatch thread; each AI call and each evidence read runs on a
 * {@link SwingWorker} background thread.</p>
 */
public final class ChatPanel {

    /** Longest history, in characters, re-sent to the provider each message; smaller for local models. */
    private static final int BUDGET_LOCAL = 6000;
    private static final int BUDGET_CLOUD = 12000;
    private static final int REPEATER_TAB_NAME_LIMIT = 40;

    private static final String EMPTY_PROMPT =
            "<p>Select a finding in the list above to chat about it.</p>";
    private static final String START_PROMPT =
            "<p>Ask a question about this finding below. The finding and its request and response are sent to "
                    + "your configured AI provider so you can discuss it. Use the quick buttons, or type your own "
                    + "question.</p><p style='color:#777;'>The chat only reads; it never sends traffic to the "
                    + "target. A request the AI writes can be sent to Repeater, where you choose whether to run "
                    + "it.</p>";

    /** The dashboard operations the chat panel needs; implemented by {@code DashboardTab}. */
    public interface Host {
        /** True if an AI provider is set up; otherwise offers to open the settings and returns false. */
        boolean ensureAiConfigured();

        /** An immutable copy of the current AI settings for one request. */
        AiSettings.Snapshot aiSnapshot();

        /** Records a line in the Activity log. Safe to call from any thread. */
        void logActivity(String message);

        /** Saves the finding's chat in the Burp project (no-op where there is no project storage). */
        void persistChat(String rowId, ChatSession session);

        /** Reads the finding's saved chat from the project. Called off the Swing thread. */
        List<ChatMessage> loadPersistedChat(String rowId);

        /** Sends a raw request the AI wrote to Repeater, restoring real headers from the evidence. */
        void sendChatRequestToRepeater(Supplier<HttpRequestResponse> evidenceLoader, String rawRequest,
                                       String tabName);

        /** A parent component for dialogs. */
        Component dialogParent();
    }

    private final Host host;
    private final JPanel root;
    private final JLabel aboutLabel = new JLabel(" ");
    private final JLabel modelLabel = new JLabel(" ");
    private final JCheckBox includeFinding = new JCheckBox("Finding", true);
    private final JCheckBox includeRequest = new JCheckBox("Request", true);
    private final JCheckBox includeResponse = new JCheckBox("Response", true);
    private final JButton clearChatButton = new JButton("Clear chat");
    private final JEditorPane transcript = new JEditorPane();
    private final JScrollPane transcriptScroll;
    private final JTextArea input = new JTextArea(2, 40);
    private final JButton sendButton = new JButton("Send");
    private final JButton stopButton = new JButton("Stop");
    private final JButton sendToRepeaterButton = new JButton("Send request to Repeater");

    /** Set true only while an AI reply is in flight, so a second send waits and Stop is offered. */
    private final AtomicBoolean busy = new AtomicBoolean();
    private volatile SwingWorker<String, Void> worker;
    /** Set when the extension unloads, so a finishing reply isn't rendered into a dead UI. */
    private volatile boolean unloaded;

    // ---- the current target (the selected dashboard row) ----
    private String rowId;
    private OwaspFinding finding;
    private String host0;
    private String url;
    private OwaspEdition edition;
    private ChatSession session;
    private Supplier<HttpRequestResponse> evidenceLoader;
    /** The last raw HTTP request found in an AI reply, enabling "Send request to Repeater". */
    private String lastAiRequest;
    /**
     * True when the chat is about an ad-hoc request the user sent from Burp's right-click menu, rather than a
     * dashboard finding. Then there is no finding, the "Finding" context box is off, and nothing is persisted.
     */
    private boolean adHoc;

    public ChatPanel(Host host) {
        this.host = host;

        transcript.setEditable(false);
        transcript.setContentType("text/html");
        transcript.setText(wrapHtml(EMPTY_PROMPT));
        transcriptScroll = new JScrollPane(transcript);

        root = new JPanel(new BorderLayout(6, 6));
        root.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));
        root.add(header(), BorderLayout.NORTH);
        root.add(transcriptScroll, BorderLayout.CENTER);
        root.add(south(), BorderLayout.SOUTH);

        setEnabled(false);
    }

    private JPanel header() {
        // The label shows the finding name and URL, which can come from the target or the AI: never render
        // them as HTML, even if one ever starts with "<html>".
        aboutLabel.putClientProperty("html.disable", Boolean.TRUE);
        JPanel sendOptions = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        sendOptions.add(new JLabel("Send to AI:"));
        sendOptions.add(includeFinding);
        sendOptions.add(includeRequest);
        sendOptions.add(includeResponse);
        includeFinding.setToolTipText("Include the finding (issue, severity, detail) in the context sent to the AI");
        includeRequest.setToolTipText("Include the redacted request in the context sent to the AI");
        includeResponse.setToolTipText("Include the redacted response in the context sent to the AI");

        clearChatButton.setToolTipText("Delete this finding's conversation (does not affect the finding)");
        clearChatButton.addActionListener(e -> clearChat());

        JPanel optionsRow = new JPanel(new BorderLayout());
        optionsRow.add(sendOptions, BorderLayout.WEST);
        JPanel east = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        modelLabel.setForeground(new java.awt.Color(0x55, 0x55, 0x55));
        east.add(modelLabel);
        east.add(clearChatButton);
        optionsRow.add(east, BorderLayout.EAST);

        JPanel top = new JPanel(new BorderLayout(0, 4));
        aboutLabel.setBorder(BorderFactory.createEmptyBorder(0, 2, 0, 0));
        top.add(aboutLabel, BorderLayout.NORTH);
        top.add(optionsRow, BorderLayout.SOUTH);
        return top;
    }

    private JPanel south() {
        JPanel quick = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        quick.add(quickButton("Is it real?",
                "Is this finding a true positive or a false positive, and why? Judge only from the evidence."));
        quick.add(quickButton("How to confirm",
                "Give me the exact steps to confirm this by hand in Burp Repeater."));
        quick.add(quickButton("Test request",
                "Build one complete raw HTTP request I can paste into Burp Repeater to confirm this. "
                        + "Put the whole request in a fenced code block and keep the original Host."));
        quick.add(quickButton("Impact",
                "If this finding is real, what is the realistic security impact and how severe is it?"));
        quick.add(quickButton("Fix", "What is the concrete fix for this issue?"));
        quick.add(quickButton("Report",
                "Write a short, professional write-up of this finding suitable for a client report."));

        input.setLineWrap(true);
        input.setWrapStyleWord(true);
        input.setToolTipText("Type a question. Enter sends; Shift+Enter adds a new line.");
        bindEnterToSend();
        JScrollPane inputScroll = new JScrollPane(input);

        sendButton.setToolTipText("Send your question to the AI provider");
        sendButton.addActionListener(e -> onSend());
        stopButton.setToolTipText("Stop the reply in progress");
        stopButton.setVisible(false);
        stopButton.addActionListener(e -> stop());
        sendToRepeaterButton.setToolTipText("Open the request from the latest AI reply in Burp Repeater");
        sendToRepeaterButton.setEnabled(false);
        sendToRepeaterButton.addActionListener(e -> sendLastRequestToRepeater());

        Box buttons = Box.createVerticalBox();
        JPanel sendRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        sendRow.add(stopButton);
        sendRow.add(sendButton);
        buttons.add(sendRow);

        JPanel inputRow = new JPanel(new BorderLayout(6, 0));
        inputRow.add(inputScroll, BorderLayout.CENTER);
        inputRow.add(buttons, BorderLayout.EAST);

        JPanel repeaterRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        repeaterRow.add(sendToRepeaterButton);

        JPanel bottom = new JPanel(new BorderLayout(0, 4));
        bottom.add(quick, BorderLayout.NORTH);
        bottom.add(inputRow, BorderLayout.CENTER);
        bottom.add(repeaterRow, BorderLayout.SOUTH);
        return bottom;
    }

    private JButton quickButton(String label, String prompt) {
        JButton b = new JButton(label);
        b.setToolTipText(prompt);
        b.addActionListener(e -> send(prompt));
        return b;
    }

    private void bindEnterToSend() {
        input.getInputMap().put(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0), "chat-send");
        input.getInputMap().put(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, InputEvent.SHIFT_DOWN_MASK), "chat-newline");
        input.getActionMap().put("chat-send", new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                onSend();
            }
        });
        input.getActionMap().put("chat-newline", new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                input.insert("\n", input.getCaretPosition());
            }
        });
    }

    /** The component to add as the "AI Chat" detail tab. */
    public Component uiComponent() {
        return root;
    }

    // ---- target selection, from DashboardTab.showDetails ----

    /** Shows the chat for the selected finding, loading any saved conversation once, off the Swing thread. */
    public void showFinding(String rowId, OwaspFinding finding, String host0, String url, OwaspEdition edition,
                            ChatSession session, Supplier<HttpRequestResponse> evidenceLoader) {
        this.adHoc = false;
        this.rowId = rowId;
        this.finding = finding;
        this.host0 = host0;
        this.url = url;
        this.edition = edition;
        this.session = session;
        this.evidenceLoader = evidenceLoader;
        this.lastAiRequest = null;
        sendToRepeaterButton.setEnabled(false);
        aboutLabel.setText("About: " + finding.name() + (url == null || url.isEmpty() ? "" : "  \u00b7  " + url));
        setModelLabel();
        setEnabled(true);

        if (session.isLoadedFromProject() || session.isEmpty()) {
            if (!session.isLoadedFromProject()) {
                loadPersistedThenRender(session, rowId);
            } else {
                renderTranscript();
            }
        } else {
            renderTranscript();
        }
    }

    /**
     * Shows an ad-hoc chat about a request the user sent from Burp's right-click menu (not a dashboard
     * finding). The request and its response are the conversation's context; the finding box is off and the
     * chat is memory-only. Each call starts a fresh conversation about the given request.
     */
    public void showRequest(String label, String url, OwaspEdition edition, ChatSession session,
                            Supplier<HttpRequestResponse> evidenceLoader) {
        this.adHoc = true;
        this.rowId = null;
        this.finding = null;
        this.host0 = "";
        this.url = url;
        this.edition = edition;
        this.session = session;
        this.evidenceLoader = evidenceLoader;
        this.lastAiRequest = null;
        sendToRepeaterButton.setEnabled(false);
        aboutLabel.setText("About request: " + (label == null ? "" : label));
        setModelLabel();
        setEnabled(true);
        // There is no finding to send, so turn that context box off and leave Request/Response on.
        includeFinding.setSelected(false);
        includeFinding.setEnabled(false);
        renderTranscript();
    }

    /** Clears the panel when no finding is selected. */
    public void clearTarget() {
        this.adHoc = false;
        this.rowId = null;
        this.finding = null;
        this.session = null;
        this.evidenceLoader = null;
        this.lastAiRequest = null;
        aboutLabel.setText(" ");
        modelLabel.setText(" ");
        sendToRepeaterButton.setEnabled(false);
        setEnabled(false);
        transcript.setText(wrapHtml(EMPTY_PROMPT));
        transcript.setCaretPosition(0);
    }

    private void loadPersistedThenRender(ChatSession target, String id) {
        renderTranscript();
        new SwingWorker<List<ChatMessage>, Void>() {
            @Override
            protected List<ChatMessage> doInBackground() {
                return host.loadPersistedChat(id);
            }

            @Override
            protected void done() {
                if (unloaded || target.isLoadedFromProject()) {
                    return;
                }
                try {
                    List<ChatMessage> saved = get();
                    if (target.isEmpty() && saved != null && !saved.isEmpty()) {
                        target.restoreTurns(saved);
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException | CancellationException e) {
                    // no saved chat, or it couldn't be read; start fresh
                } finally {
                    target.markLoadedFromProject();
                    if (session == target) {
                        renderTranscript();
                    }
                }
            }
        }.execute();
    }

    // ---- sending ----

    private void onSend() {
        send(input.getText());
    }

    private void send(String question) {
        if (session == null || (finding == null && !adHoc)) {
            return;
        }
        String text = question == null ? "" : question.strip();
        if (text.isEmpty()) {
            return;
        }
        // A saved conversation is read from the project in the background (see loadPersistedThenRender). Until
        // that finishes, the session looks empty; adding a question and persisting now would overwrite the
        // saved chat before it is restored. Only block this brief window: an empty, not-yet-loaded session.
        if (session.isEmpty() && !session.isLoadedFromProject()) {
            JOptionPane.showMessageDialog(host.dialogParent(),
                    "Still loading this finding's saved conversation. Try again in a moment.", "AI Chat",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        if (!host.ensureAiConfigured()) {
            return;
        }
        if (!busy.compareAndSet(false, true)) {
            JOptionPane.showMessageDialog(host.dialogParent(),
                    "A reply is still coming. Wait for it, or press Stop.", "AI Chat",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        session.addUser(text);
        host.persistChat(rowId, session); // keep the question even if the reply fails
        input.setText("");
        lastAiRequest = null;
        sendToRepeaterButton.setEnabled(false);
        renderTranscript();
        setBusyUi(true);

        final AiSettings.Snapshot cfg = host.aiSnapshot();
        final ChatSession s = session;
        final String id = rowId;
        final OwaspFinding f = finding;
        final OwaspEdition ed = edition;
        final String h = host0;
        final String u = url;
        final boolean inclF = includeFinding.isSelected();
        final boolean inclReq = includeRequest.isSelected();
        final boolean inclResp = includeResponse.isSelected();
        final Supplier<HttpRequestResponse> loader = evidenceLoader;
        // The finding is null for an ad-hoc request chat, so log by the URL instead of a finding name.
        final String subject = f != null ? f.name() : (u == null || u.isBlank() ? "a request" : u);
        host.logActivity("AI chat: question sent to " + cfg.model() + " about \"" + subject + "\".");

        worker = new SwingWorker<>() {
            @Override
            protected String doInBackground() throws AiException {
                if (!s.isContextLoaded()) {
                    // Reads a restored finding's request/response from the project; off the EDT on purpose.
                    s.ensureContext(loader == null ? null : loader.get());
                }
                String contextBlock = s.contextBlock(f, ed, h, u, inclF, inclReq, inclResp);
                return AiClient.chat(cfg, s.buildMessages(contextBlock, budgetFor(cfg)));
            }

            @Override
            protected void done() {
                busy.set(false);
                setBusyUi(false);
                // The reply belongs to session s even if the user has since selected another finding, so
                // store and save it either way, keyed by its own row id; only the on-screen redraw is skipped
                // when s is no longer the finding being shown (or the extension is unloading).
                boolean showing = !unloaded && session == s;
                try {
                    String reply = get();
                    s.addAssistant(reply);
                    host.persistChat(id, s);
                    host.logActivity("AI chat: reply received about \"" + subject + "\".");
                    if (showing) {
                        renderTranscript();
                    }
                } catch (CancellationException ex) {
                    host.logActivity("AI chat: reply cancelled about \"" + subject + "\".");
                    if (showing) {
                        renderTranscript();
                    }
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException ex) {
                    Throwable cause = ex.getCause();
                    String msg = cause == null ? ex.toString()
                            : (cause.getMessage() == null ? cause.toString() : cause.getMessage());
                    host.logActivity("AI chat: request failed about \"" + subject + "\": " + msg);
                    if (showing) {
                        renderError(msg);
                    }
                }
            }
        };
        worker.execute();
    }

    private void stop() {
        SwingWorker<String, Void> w = worker;
        if (w != null && !w.isDone()) {
            w.cancel(true);
            host.logActivity("AI chat: stop requested.");
        }
    }

    private void clearChat() {
        if (session == null || session.isEmpty()) {
            return;
        }
        if (busy.get()) {
            // A reply is on its way and will be stored into this session when it lands; clearing now would be
            // undone by it. Guard here too, in case the disabled button is somehow bypassed.
            JOptionPane.showMessageDialog(host.dialogParent(),
                    "A reply is still coming. Wait for it, or press Stop, before clearing the chat.",
                    "Clear chat", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        int choice = JOptionPane.showConfirmDialog(host.dialogParent(),
                "Delete this finding's conversation? This can't be undone.", "Clear chat",
                JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        if (choice != JOptionPane.YES_OPTION) {
            return;
        }
        session.clear();
        host.persistChat(rowId, session);
        lastAiRequest = null;
        sendToRepeaterButton.setEnabled(false);
        renderTranscript();
    }

    private void sendLastRequestToRepeater() {
        if (lastAiRequest == null || lastAiRequest.isBlank() || (finding == null && !adHoc)) {
            return;
        }
        String tabName = finding != null ? finding.name() : (url == null || url.isBlank() ? "chat" : url);
        host.sendChatRequestToRepeater(evidenceLoader, lastAiRequest, tabName);
    }

    private static int budgetFor(AiSettings.Snapshot cfg) {
        AiProvider p = cfg.provider();
        return (p == AiProvider.OLLAMA || p == AiProvider.CUSTOM) ? BUDGET_LOCAL : BUDGET_CLOUD;
    }

    // ---- rendering ----

    private void renderTranscript() {
        if (session == null) {
            transcript.setText(wrapHtml(EMPTY_PROMPT));
            transcript.setCaretPosition(0);
            return;
        }
        List<ChatMessage> turns = session.turns();
        if (turns.isEmpty()) {
            transcript.setText(wrapHtml(START_PROMPT));
            transcript.setCaretPosition(0);
            return;
        }
        String foundRequest = null;
        StringBuilder html = new StringBuilder(2048);
        for (ChatMessage m : turns) {
            boolean user = m.role() == ChatMessage.Role.USER;
            String who = user ? "You" : "AI";
            String colour = user ? "#1565c0" : "#2e7d32";
            html.append("<p style='margin:4px 0;'><b style='color:").append(colour).append(";'>")
                    .append(who).append(":</b></p>");
            html.append("<div style='margin:0 0 8px 8px;'>").append(toHtml(m.text())).append("</div>");
            if (!user) {
                String req = extractRequest(m.text());
                if (req != null) {
                    foundRequest = req; // keep the most recent reply's request
                }
            }
        }
        html.append("<hr><p style='color:#777;'>AI answers can be wrong; confirm findings yourself. "
                + "A request the AI writes is sent to Repeater only when you choose, where you decide whether "
                + "to run it.</p>");
        transcript.setText(wrapHtml(html.toString()));
        transcript.setCaretPosition(transcript.getDocument().getLength());

        lastAiRequest = foundRequest;
        sendToRepeaterButton.setEnabled(foundRequest != null && !busy.get());
    }

    private void renderError(String message) {
        List<ChatMessage> turns = session == null ? List.of() : session.turns();
        StringBuilder html = new StringBuilder(1024);
        for (ChatMessage m : turns) {
            boolean user = m.role() == ChatMessage.Role.USER;
            String who = user ? "You" : "AI";
            String colour = user ? "#1565c0" : "#2e7d32";
            html.append("<p style='margin:4px 0;'><b style='color:").append(colour).append(";'>")
                    .append(who).append(":</b></p>");
            html.append("<div style='margin:0 0 8px 8px;'>").append(toHtml(m.text())).append("</div>");
        }
        html.append("<p style='color:#c62828;'><b>The AI request failed.</b></p><p style='color:#c62828;'>")
                .append(Html.escape(message)).append("</p>");
        transcript.setText(wrapHtml(html.toString()));
        transcript.setCaretPosition(transcript.getDocument().getLength());
    }

    private void setModelLabel() {
        try {
            AiSettings.Snapshot cfg = host.aiSnapshot();
            String model = cfg == null ? "" : cfg.model();
            modelLabel.setText(model == null || model.isBlank() ? "AI not configured" : "model: " + model);
        } catch (RuntimeException e) {
            modelLabel.setText(" ");
        }
    }

    private void setEnabled(boolean enabled) {
        includeFinding.setEnabled(enabled);
        includeRequest.setEnabled(enabled);
        includeResponse.setEnabled(enabled);
        clearChatButton.setEnabled(enabled);
        input.setEnabled(enabled);
        sendButton.setEnabled(enabled);
        for (Component c : quickButtonsPanel()) {
            c.setEnabled(enabled);
        }
    }

    private Component[] quickButtonsPanel() {
        // The quick-button row is the NORTH of the SOUTH panel; find it defensively.
        Component south = ((BorderLayout) root.getLayout()).getLayoutComponent(BorderLayout.SOUTH);
        if (south instanceof JComponent sc) {
            Component north = ((BorderLayout) sc.getLayout()).getLayoutComponent(BorderLayout.NORTH);
            if (north instanceof JComponent q) {
                return q.getComponents();
            }
        }
        return new Component[0];
    }

    private void setBusyUi(boolean busyNow) {
        boolean ready = !busyNow && (finding != null || adHoc);
        sendButton.setEnabled(ready);
        stopButton.setVisible(busyNow);
        input.setEnabled(ready);
        // Clearing the conversation while its reply is in flight would race the reply back into the cleared
        // session, so disable it (and the quick-question buttons) until the reply lands.
        clearChatButton.setEnabled(ready);
        for (Component c : quickButtonsPanel()) {
            c.setEnabled(ready);
        }
        if (busyNow) {
            sendToRepeaterButton.setEnabled(false);
        }
    }

    /** Stops an in-flight reply when the extension unloads. */
    public void shutdown() {
        unloaded = true;
        SwingWorker<String, Void> w = worker;
        if (w != null) {
            w.cancel(true);
        }
    }

    // ---- text helpers ----

    /**
     * Turns a reply into safe HTML: everything is escaped (the editor pane would otherwise fetch remote
     * {@code <img>} resources named by the AI or by hidden text in the evidence), and fenced code blocks
     * become {@code <pre>} blocks.
     */
    public static String toHtml(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String[] parts = text.split("```", -1);
        StringBuilder sb = new StringBuilder(text.length() + 64);
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            boolean fenced = i % 2 == 1 && i < parts.length - 1; // balanced fences only
            if (fenced) {
                sb.append("<pre style='white-space:pre-wrap; background:#f3f3f3; padding:6px; "
                        + "border:1px solid #ddd;'>").append(Html.escape(stripFenceLanguage(part))).append("</pre>");
            } else {
                sb.append(Html.escape(part).replace("\n", "<br>"));
            }
        }
        return sb.toString();
    }

    /** Drops an opening fence's language tag (e.g. {@code http}) on its own first line. */
    private static String stripFenceLanguage(String block) {
        int nl = block.indexOf('\n');
        if (nl < 0) {
            return block;
        }
        String firstLine = block.substring(0, nl).trim();
        if (firstLine.matches("[A-Za-z0-9+#_.-]*")) {
            return block.substring(nl + 1);
        }
        return block;
    }

    /** The first fenced block that looks like a raw HTTP request, or null. */
    public static String extractRequest(String text) {
        if (text == null) {
            return null;
        }
        String[] parts = text.split("```", -1);
        for (int i = 1; i < parts.length - 1; i += 2) {
            String block = stripFenceLanguage(parts[i]).strip();
            if (block.matches("(?s)^[A-Z]+ \\S+ HTTP/\\d.*")) {
                return block;
            }
        }
        return null;
    }

    private static String wrapHtml(String inner) {
        return "<html><body style='font-family:sans-serif; margin:6px;'>" + inner + "</body></html>";
    }
}
