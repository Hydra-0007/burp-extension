package com.owasphelper.ui;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.owasphelper.ai.AiClient;
import com.owasphelper.ai.AiException;
import com.owasphelper.ai.AiProvider;
import com.owasphelper.ai.AiSettings;
import com.owasphelper.ai.AiTasks;
import com.owasphelper.ai.ChatMessage;
import com.owasphelper.ai.ChatSession;

import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JEditorPane;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.SwingWorker;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.event.ActionEvent;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/**
 * The AI Scope page: a recon report over the whole in-scope captured traffic, plus a chat about the scope for
 * testing ideas. It opens in its own window (see {@link PopOutWindow}) from the "AI Scope" button on the OWASP
 * Top 10 toolbar.
 *
 * <p>Beyond the report and chat it offers: a <b>Focus endpoint</b> drop-down that pulls one endpoint's
 * redacted request/response into the chat context (drill-down); a <b>Test checklist</b> button; an
 * <b>Export report</b> button; and <b>Send request to Repeater</b> for a request the chat writes (only when
 * an endpoint is focused, so the request has a target). The report and chat are saved in the Burp project by
 * the dashboard. Read-only: nothing is sent to the target here.</p>
 */
public final class ScopePanel {

    private static final int BUDGET_LOCAL = 6000;
    private static final int BUDGET_CLOUD = 12000;
    private static final String WHOLE_SCOPE = "(whole scope)";
    private static final int REPEATER_TAB_LIMIT = 40;

    private static final String REPORT_PROMPT =
            "<p>Click <b>Analyze scope</b> to send the in-scope captured traffic's shape (endpoints, parameter "
                    + "names and types, tech \u2014 no values) to your AI provider. It describes the application, "
                    + "its user flows, and what is worth testing.</p><p style='color:#777;'>Browse the target "
                    + "through Burp first, or use the crawl option. Reads only; nothing is sent to the target "
                    + "except the optional crawl.</p>";
    private static final String CHAT_PROMPT =
            "<p>Run <b>Analyze scope</b> first, then ask here about the application and what to test. Use "
                    + "<b>Focus endpoint</b> to pull one endpoint's request/response into the conversation.</p>";

    /** The dashboard operations the panel needs; implemented by {@code DashboardTab}. */
    public interface Host {
        boolean ensureAiConfigured();

        AiSettings.Snapshot aiSnapshot();

        void logActivity(String message);

        Component dialogParent();

        /** Starts the scope analysis (dialog, traffic, optional crawl, AI); calls back the panel when done. */
        void analyzeScope();

        /** Stops the running scope analysis after the AI call in progress. */
        void cancelAnalysis();

        /** Saves the report, its summary (chat context) and the chat in the Burp project. */
        void persistScope(String report, String summary, List<ChatMessage> chat);

        /** The representative captured exchange for an endpoint label, or null. Called off the EDT. */
        HttpRequestResponse evidenceForEndpoint(String label);

        /** Opens a request the chat wrote in Repeater, restoring real headers from {@code loader}'s evidence. */
        void sendScopeRequestToRepeater(Supplier<HttpRequestResponse> loader, String rawRequest, String tabName);
    }

    private final Host host;
    private final JPanel root;
    private final JButton analyzeButton = new JButton("Analyze scope");
    private final JButton checklistButton = new JButton("Test checklist");
    private final JButton exportButton = new JButton("Export report");
    /**
     * Shown only while an analysis runs. The dashboard's own Cancel button is in Burp's main window, which this
     * page's window usually covers, so the page has its own.
     */
    private final JButton cancelButton = new JButton("Cancel task");
    private final JLabel modelLabel = new JLabel(" ");
    private final JLabel statusLabel = new JLabel(" ");
    private final JEditorPane report = new JEditorPane();
    private final JComboBox<String> focusCombo = new JComboBox<>();
    private final JLabel focusStatus = new JLabel(" ");
    private final JEditorPane transcript = new JEditorPane();
    private final JTextArea input = new JTextArea(2, 40);
    private final JButton sendButton = new JButton("Send");
    private final JButton stopButton = new JButton("Stop");
    private final JButton sendToRepeaterButton = new JButton("Send request to Repeater");
    private final JPanel quickButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));

    private final ChatSession session = new ChatSession();
    private volatile String scopeContext;           // the attack-surface summary (chat context); null until analysed
    private String reportText = "";                 // the recon report
    private String checklistText = "";              // the generated test checklist, if any
    private HttpRequestResponse focusEvidence;       // the focused endpoint's exchange (drill-down / Repeater)
    private volatile String focusRedacted;           // its redacted request/response, attached to the chat
    private String lastAiRequest;                    // the last raw request the chat wrote

    private final AtomicBoolean chatBusy = new AtomicBoolean();
    private final AtomicBoolean checklistBusy = new AtomicBoolean();
    private volatile SwingWorker<String, Void> worker;
    private volatile boolean unloaded;
    /** True while the Focus drop-down is being repopulated, so its change events are ignored then. */
    private boolean rebuildingCombo;

    public ScopePanel(Host host) {
        this.host = host;

        report.setEditable(false);
        report.setContentType("text/html");
        report.setText(wrapHtml(REPORT_PROMPT));
        transcript.setEditable(false);
        transcript.setContentType("text/html");
        transcript.setText(wrapHtml(CHAT_PROMPT));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(report), chatArea());
        split.setResizeWeight(0.5);

        root = new JPanel(new BorderLayout(6, 6));
        root.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));
        root.add(header(), BorderLayout.NORTH);
        root.add(split, BorderLayout.CENTER);

        setChatEnabled(false);
        checklistButton.setEnabled(false);
        exportButton.setEnabled(false);
    }

    private JPanel header() {
        analyzeButton.setToolTipText("Build a recon report and workflow from the in-scope captured traffic");
        analyzeButton.addActionListener(e -> host.analyzeScope());
        checklistButton.setToolTipText("Ask the AI for a concrete test checklist for this scope");
        checklistButton.addActionListener(e -> buildChecklist());
        exportButton.setToolTipText("Save the report (and checklist) as a Markdown, HTML or text file");
        exportButton.addActionListener(e -> exportReport());
        cancelButton.setToolTipText("Stop the scope analysis after the AI call in progress");
        cancelButton.setVisible(false);
        cancelButton.addActionListener(e -> host.cancelAnalysis());
        modelLabel.setForeground(new java.awt.Color(0x55, 0x55, 0x55));
        statusLabel.setForeground(new java.awt.Color(0x55, 0x55, 0x55));

        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        left.add(analyzeButton);
        left.add(checklistButton);
        left.add(exportButton);
        // Before the status text, so the button doesn't move as the progress text changes length.
        left.add(cancelButton);
        left.add(statusLabel);
        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        right.add(modelLabel);

        JPanel bar = new JPanel(new BorderLayout());
        bar.add(left, BorderLayout.WEST);
        bar.add(right, BorderLayout.EAST);
        return bar;
    }

    private JComponent chatArea() {
        focusCombo.addItem(WHOLE_SCOPE);
        focusCombo.setToolTipText("Pull one endpoint's request/response into the chat so the AI can look at it");
        focusCombo.addActionListener(e -> onFocusChanged());
        focusStatus.setForeground(new java.awt.Color(0x55, 0x55, 0x55));
        JPanel focusRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        focusRow.add(new JLabel("Focus endpoint:"));
        focusRow.add(focusCombo);
        focusRow.add(focusStatus);

        quickButtons.add(quickButton("User flows", "Describe the main user flows you can infer from these "
                + "endpoints, in order (for example sign-in, then browse, then checkout)."));
        quickButtons.add(quickButton("Where to test IDOR", "Which endpoints and parameters here are the best "
                + "candidates for IDOR or broken access control, and how would I test each by hand in Burp?"));
        quickButtons.add(quickButton("Injection points", "Which parameters here are worth testing for injection "
                + "(SQL, command, template, XSS) and why? How would I probe each safely?"));
        quickButtons.add(quickButton("Auth weaknesses", "From these endpoints, where might authentication or "
                + "session handling be weak, and what should I check?"));
        quickButtons.add(quickButton("Ideas to try", "Give me a prioritised list of concrete things to try next "
                + "on this target, each with the OWASP category and the first step."));

        input.setLineWrap(true);
        input.setWrapStyleWord(true);
        input.setToolTipText("Ask about the scope. Enter sends; Shift+Enter adds a new line.");
        bindEnterToSend();

        sendButton.addActionListener(e -> onSend());
        stopButton.setVisible(false);
        stopButton.addActionListener(e -> stop());
        sendToRepeaterButton.setEnabled(false);
        sendToRepeaterButton.setToolTipText("Open the request from the latest AI reply in Repeater "
                + "(needs a focused endpoint for the target)");
        sendToRepeaterButton.addActionListener(e -> sendLastRequestToRepeater());

        Box buttons = Box.createVerticalBox();
        JPanel sendRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        sendRow.add(stopButton);
        sendRow.add(sendButton);
        buttons.add(sendRow);

        JPanel inputRow = new JPanel(new BorderLayout(6, 0));
        inputRow.add(new JScrollPane(input), BorderLayout.CENTER);
        inputRow.add(buttons, BorderLayout.EAST);

        JPanel bottom = new JPanel(new BorderLayout(0, 4));
        bottom.add(quickButtons, BorderLayout.NORTH);
        bottom.add(inputRow, BorderLayout.CENTER);
        JPanel repeaterRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        repeaterRow.add(sendToRepeaterButton);
        bottom.add(repeaterRow, BorderLayout.SOUTH);

        JPanel chat = new JPanel(new BorderLayout(0, 4));
        chat.add(focusRow, BorderLayout.NORTH);
        chat.add(new JScrollPane(transcript), BorderLayout.CENTER);
        chat.add(bottom, BorderLayout.SOUTH);
        return chat;
    }

    private JButton quickButton(String label, String prompt) {
        JButton b = new JButton(label);
        b.setToolTipText(prompt);
        b.addActionListener(e -> send(prompt));
        return b;
    }

    private void bindEnterToSend() {
        input.getInputMap().put(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0), "scope-send");
        input.getInputMap().put(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, InputEvent.SHIFT_DOWN_MASK), "scope-nl");
        input.getActionMap().put("scope-send", new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                onSend();
            }
        });
        input.getActionMap().put("scope-nl", new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                input.insert("\n", input.getCaretPosition());
            }
        });
    }

    public Component uiComponent() {
        return root;
    }

    // ---- called by the dashboard's analyze orchestration ----

    public void setStatus(String text) {
        statusLabel.setText(text == null || text.isEmpty() ? " " : text);
    }

    public void setModel(String model) {
        modelLabel.setText(model == null || model.isEmpty() ? " " : "Model: " + model);
    }

    public void setAnalyzing(boolean analyzing) {
        analyzeButton.setEnabled(!analyzing);
    }

    /** Shows the Cancel button while the AI analysis runs (not during the crawl, which it can't stop). EDT. */
    public void setCancelVisible(boolean visible) {
        cancelButton.setVisible(visible);
    }

    /**
     * Shows a fresh analysis: the report (with any "what's new" note on top), the attack-surface summary as
     * the chat context, and the endpoint list in the Focus drop-down. Starts a new conversation. EDT.
     */
    public void showAnalysis(String reportBody, String summary, List<String> endpointLabels, String newNote) {
        this.scopeContext = summary;
        this.reportText = (newNote == null || newNote.isBlank() ? "" : newNote.strip() + "\n\n")
                + (reportBody == null ? "" : reportBody);
        this.checklistText = "";
        session.clear();
        clearFocus();
        rebuildingCombo = true;
        focusCombo.removeAllItems();
        focusCombo.addItem(WHOLE_SCOPE);
        if (endpointLabels != null) {
            for (String label : endpointLabels) {
                focusCombo.addItem(label);
            }
        }
        focusCombo.setSelectedIndex(0);
        rebuildingCombo = false;
        renderReport();
        renderTranscript();
        setChatEnabled(summary != null && !summary.isBlank());
        checklistButton.setEnabled(summary != null && !summary.isBlank());
        exportButton.setEnabled(!reportText.isBlank());
        persist();
    }

    /** Restores a saved analysis on startup: report, chat context and chat turns. No endpoint list. EDT. */
    public void restoreSaved(String savedReport, String summary, List<ChatMessage> chat) {
        this.scopeContext = summary;
        this.reportText = savedReport == null ? "" : savedReport;
        this.checklistText = "";
        session.restoreTurns(chat);
        renderReport();
        renderTranscript();
        boolean hasContext = summary != null && !summary.isBlank();
        setChatEnabled(hasContext);
        checklistButton.setEnabled(hasContext);
        exportButton.setEnabled(!reportText.isBlank());
    }

    public void showReportError(String message) {
        report.setText(wrapHtml("<p style='color:#a00;'>Scope analysis failed: "
                + ChatPanel.toHtml(message == null ? "unknown error" : message) + "</p>"));
        report.setCaretPosition(0);
    }

    public void shutdown() {
        unloaded = true;
        stop();
    }

    // ---- focus endpoint (drill-down) ----

    private void onFocusChanged() {
        if (rebuildingCombo) {
            return; // ignore events fired while the drop-down is being repopulated
        }
        Object selected = focusCombo.getSelectedItem();
        String label = selected == null ? WHOLE_SCOPE : selected.toString();
        if (WHOLE_SCOPE.equals(label)) {
            clearFocus();
            renderTranscript();
            return;
        }
        focusStatus.setText("loading " + label + "...");
        new SwingWorker<String, Void>() {
            HttpRequestResponse rr;

            @Override
            protected String doInBackground() {
                rr = host.evidenceForEndpoint(label);
                return rr == null ? null : AiTasks.redactedExchange(rr);
            }

            @Override
            protected void done() {
                if (unloaded) {
                    return;
                }
                try {
                    String redacted = get();
                    if (redacted == null) {
                        focusEvidence = null;
                        focusRedacted = null;
                        focusStatus.setText("no captured exchange for " + label);
                    } else {
                        focusEvidence = rr;
                        focusRedacted = redacted;
                        focusStatus.setText("focused: " + label + " (its request/response is in the chat context)");
                    }
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException ex) {
                    focusEvidence = null;
                    focusRedacted = null;
                    focusStatus.setText("could not load " + label);
                }
                renderTranscript();
            }
        }.execute();
    }

    private void clearFocus() {
        focusEvidence = null;
        focusRedacted = null;
        focusStatus.setText(" ");
    }

    // ---- chat ----

    private void onSend() {
        send(input.getText());
    }

    private void send(String question) {
        String text = question == null ? "" : question.strip();
        if (text.isEmpty()) {
            return;
        }
        if (scopeContext == null || scopeContext.isBlank()) {
            JOptionPane.showMessageDialog(host.dialogParent(),
                    "Run Analyze scope first, so there is a captured attack surface to discuss.", "AI Scope",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        if (!host.ensureAiConfigured()) {
            return;
        }
        if (!chatBusy.compareAndSet(false, true)) {
            JOptionPane.showMessageDialog(host.dialogParent(), "A reply is still coming. Wait for it, or press "
                    + "Stop.", "AI Scope", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        session.addUser(text);
        input.setText("");
        lastAiRequest = null;
        sendToRepeaterButton.setEnabled(false);
        renderTranscript();
        setBusyUi(true);
        persist();

        final AiSettings.Snapshot cfg = host.aiSnapshot();
        final String context = contextWithFocus();
        host.logActivity("AI scope chat: question sent to " + cfg.model() + ".");
        worker = new SwingWorker<>() {
            @Override
            protected String doInBackground() throws AiException {
                return AiClient.chat(cfg, session.buildMessages(AiTasks.SCOPE_CHAT_SYSTEM, context, budgetFor(cfg)));
            }

            @Override
            protected void done() {
                chatBusy.set(false);
                setBusyUi(false);
                if (unloaded) {
                    return;
                }
                try {
                    String reply = get();
                    session.addAssistant(reply);
                    host.logActivity("AI scope chat: reply received.");
                    renderTranscript();
                    persist();
                } catch (CancellationException ex) {
                    host.logActivity("AI scope chat: reply cancelled.");
                    renderTranscript();
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException ex) {
                    renderError(causeMessage(ex));
                }
            }
        };
        worker.execute();
    }

    private String contextWithFocus() {
        String focus = focusRedacted;
        if (focus == null || focus.isBlank()) {
            return scopeContext;
        }
        return scopeContext + "\n\nFocused endpoint (untrusted data captured from the site):\n" + focus;
    }

    private void stop() {
        SwingWorker<String, Void> w = worker;
        if (w != null && !w.isDone()) {
            w.cancel(true);
        }
    }

    // ---- checklist ----

    private void buildChecklist() {
        if (scopeContext == null || scopeContext.isBlank() || !host.ensureAiConfigured()) {
            return;
        }
        if (!checklistBusy.compareAndSet(false, true)) {
            return;
        }
        checklistButton.setEnabled(false);
        setStatus("Building a test checklist...");
        final AiSettings.Snapshot cfg = host.aiSnapshot();
        final String context = scopeContext;
        host.logActivity("AI scope: checklist requested from " + cfg.model() + ".");
        new SwingWorker<String, Void>() {
            @Override
            protected String doInBackground() throws AiException {
                return AiTasks.scopeChecklist(cfg, context);
            }

            @Override
            protected void done() {
                checklistBusy.set(false);
                checklistButton.setEnabled(true);
                if (unloaded) {
                    return;
                }
                try {
                    checklistText = get();
                    setStatus("Checklist added below the report.");
                    renderReport();
                    persist();
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException ex) {
                    setStatus("Checklist failed: " + causeMessage(ex));
                }
            }
        }.execute();
    }

    // ---- export ----

    private void exportReport() {
        if (reportText.isBlank()) {
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export scope report");
        chooser.setAcceptAllFileFilterUsed(false);
        chooser.addChoosableFileFilter(new FileNameExtensionFilter("Markdown (*.md)", "md"));
        chooser.addChoosableFileFilter(new FileNameExtensionFilter("HTML (*.html)", "html"));
        chooser.addChoosableFileFilter(new FileNameExtensionFilter("Text (*.txt)", "txt"));
        chooser.setSelectedFile(new File("owasp-scope-report.md"));
        if (chooser.showSaveDialog(host.dialogParent()) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        String name = file.getName().toLowerCase(java.util.Locale.ROOT);
        String body = combinedReport();
        String content;
        if (name.endsWith(".html")) {
            content = "<!doctype html><html><head><meta charset='utf-8'><title>Scope report</title></head><body>"
                    + "<pre style='white-space:pre-wrap; font-family:monospace;'>" + ChatPanel.toHtml(body)
                    + "</pre></body></html>";
        } else {
            content = body; // Markdown and text both save the plain report
        }
        try {
            Files.writeString(file.toPath(), content, StandardCharsets.UTF_8);
            setStatus("Report saved to " + file.getName());
            host.logActivity("AI scope: report exported to " + file.getName() + ".");
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(host.dialogParent(), "Could not save the report: " + ex.getMessage(),
                    "Export scope report", JOptionPane.ERROR_MESSAGE);
        }
    }

    // ---- send to Repeater ----

    private void sendLastRequestToRepeater() {
        if (lastAiRequest == null || focusEvidence == null) {
            return;
        }
        final HttpRequestResponse ev = focusEvidence;
        host.sendScopeRequestToRepeater(() -> ev, lastAiRequest, repeaterTabName());
    }

    private String repeaterTabName() {
        Object selected = focusCombo.getSelectedItem();
        String label = selected == null ? "AI scope" : selected.toString();
        return label.length() > REPEATER_TAB_LIMIT ? label.substring(0, REPEATER_TAB_LIMIT - 1) + "\u2026" : label;
    }

    // ---- rendering ----

    private void renderReport() {
        report.setText(wrapHtml(ChatPanel.toHtml(combinedReport())));
        report.setCaretPosition(0);
    }

    private String combinedReport() {
        if (checklistText == null || checklistText.isBlank()) {
            return reportText;
        }
        return reportText + "\n\n## Test checklist\n" + checklistText;
    }

    private void renderTranscript() {
        List<ChatMessage> turns = session.turns();
        if (turns.isEmpty()) {
            transcript.setText(wrapHtml(scopeContext == null || scopeContext.isBlank() ? CHAT_PROMPT
                    : "<p>Ask about the scope below, or use a quick-question button. Use <b>Focus endpoint</b> to "
                    + "discuss one endpoint's request/response.</p>"));
            transcript.setCaretPosition(0);
            return;
        }
        String found = null;
        StringBuilder html = new StringBuilder(2048);
        for (ChatMessage m : turns) {
            boolean user = m.role() == ChatMessage.Role.USER;
            html.append("<p style='margin:4px 0;'><b style='color:").append(user ? "#1565c0" : "#2e7d32")
                    .append(";'>").append(user ? "You" : "AI").append(":</b></p>");
            html.append("<div style='margin:0 0 8px 8px;'>").append(ChatPanel.toHtml(m.text())).append("</div>");
            if (!user) {
                String req = ChatPanel.extractRequest(m.text());
                if (req != null) {
                    found = req;
                }
            }
        }
        html.append("<hr><p style='color:#777;'>AI answers can be wrong; confirm everything yourself. The chat "
                + "only reads \u2014 it never sends traffic to the target.</p>");
        transcript.setText(wrapHtml(html.toString()));
        transcript.setCaretPosition(transcript.getDocument().getLength());
        lastAiRequest = found;
        sendToRepeaterButton.setEnabled(found != null && focusEvidence != null && !chatBusy.get());
    }

    private void renderError(String message) {
        StringBuilder html = new StringBuilder();
        for (ChatMessage m : session.turns()) {
            boolean user = m.role() == ChatMessage.Role.USER;
            html.append("<p style='margin:4px 0;'><b style='color:").append(user ? "#1565c0" : "#2e7d32")
                    .append(";'>").append(user ? "You" : "AI").append(":</b></p>");
            html.append("<div style='margin:0 0 8px 8px;'>").append(ChatPanel.toHtml(m.text())).append("</div>");
        }
        html.append("<p style='color:#a00;'>Request failed: ").append(ChatPanel.toHtml(message)).append("</p>");
        transcript.setText(wrapHtml(html.toString()));
        transcript.setCaretPosition(transcript.getDocument().getLength());
    }

    private void setBusyUi(boolean busyNow) {
        boolean ready = !busyNow && scopeContext != null && !scopeContext.isBlank();
        sendButton.setEnabled(ready);
        input.setEnabled(ready);
        stopButton.setVisible(busyNow);
        for (Component c : quickButtons.getComponents()) {
            c.setEnabled(ready);
        }
        if (busyNow) {
            sendToRepeaterButton.setEnabled(false);
        }
    }

    private void setChatEnabled(boolean enabled) {
        sendButton.setEnabled(enabled);
        input.setEnabled(enabled);
        focusCombo.setEnabled(enabled);
        for (Component c : quickButtons.getComponents()) {
            c.setEnabled(enabled);
        }
    }

    private void persist() {
        host.persistScope(combinedReport(), scopeContext, session.turns());
    }

    private static String causeMessage(ExecutionException ex) {
        Throwable cause = ex.getCause();
        if (cause == null) {
            return ex.toString();
        }
        return cause.getMessage() == null ? cause.toString() : cause.getMessage();
    }

    private static int budgetFor(AiSettings.Snapshot cfg) {
        AiProvider p = cfg.provider();
        return (p == AiProvider.OLLAMA || p == AiProvider.CUSTOM) ? BUDGET_LOCAL : BUDGET_CLOUD;
    }

    private static String wrapHtml(String inner) {
        return "<html><body style='font-family:sans-serif; margin:6px;'>" + inner + "</body></html>";
    }
}
