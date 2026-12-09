package com.owasphelper.ui;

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
import javax.swing.JComponent;
import javax.swing.JEditorPane;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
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

/**
 * The "AI Scope" detail tab: point the AI at the whole in-scope captured traffic, get a recon report (what
 * the application is, its flows, notable endpoints, and what to test), then chat about the scope to get
 * testing ideas.
 *
 * <p>The report comes from {@link AiTasks#analyzeScope}; the chat is a {@link ChatSession} using the same
 * redacted attack-surface summary as its context. Read-only: nothing is sent to the target here (the
 * optional crawl, which does send traffic, runs through the dashboard's scanner). The orchestration of
 * building the summary and calling the AI lives in the dashboard (a {@link Host}); this panel is the view
 * and the chat.</p>
 *
 * <p>All UI runs on the Swing thread; each AI call runs on a {@link SwingWorker}.</p>
 */
public final class ScopePanel {

    private static final int BUDGET_LOCAL = 6000;
    private static final int BUDGET_CLOUD = 12000;

    private static final String REPORT_PROMPT =
            "<p>Click <b>Analyze scope</b> to send the in-scope captured traffic's shape (endpoints, parameter "
                    + "names, tech \u2014 no values) to your AI provider. It describes the application, its user "
                    + "flows, and what is worth testing.</p><p style='color:#777;'>Browse the target through Burp "
                    + "first so there is traffic to analyse, or use the crawl option. Reads only; nothing is sent "
                    + "to the target except the optional crawl.</p>";
    private static final String CHAT_PROMPT =
            "<p>Run <b>Analyze scope</b> first, then ask here about the application and what to test "
                    + "(for example \u201cwhere would you test for IDOR?\u201d).</p>";

    /** The dashboard operations the panel needs; implemented by {@code DashboardTab}. */
    public interface Host {
        boolean ensureAiConfigured();

        AiSettings.Snapshot aiSnapshot();

        void logActivity(String message);

        Component dialogParent();

        /** Starts the scope analysis (dialog, traffic, optional crawl, AI); calls back the panel when done. */
        void analyzeScope();
    }

    private final Host host;
    private final JPanel root;
    private final JButton analyzeButton = new JButton("Analyze scope");
    private final JLabel modelLabel = new JLabel(" ");
    private final JLabel statusLabel = new JLabel(" ");
    private final JEditorPane report = new JEditorPane();
    private final JEditorPane transcript = new JEditorPane();
    private final JTextArea input = new JTextArea(2, 40);
    private final JButton sendButton = new JButton("Send");
    private final JButton stopButton = new JButton("Stop");
    private final JPanel quickButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));

    private final ChatSession session = new ChatSession();
    /** The redacted attack-surface summary from the last analysis; the chat's context. Null until analysed. */
    private volatile String scopeContext;

    private final AtomicBoolean chatBusy = new AtomicBoolean();
    private volatile SwingWorker<String, Void> worker;
    private volatile boolean unloaded;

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
    }

    private JPanel header() {
        analyzeButton.setToolTipText("Send the in-scope captured traffic's shape to your AI provider for a "
                + "recon report and workflow");
        analyzeButton.addActionListener(e -> host.analyzeScope());
        modelLabel.setForeground(new java.awt.Color(0x55, 0x55, 0x55));
        statusLabel.setForeground(new java.awt.Color(0x55, 0x55, 0x55));

        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        left.add(analyzeButton);
        left.add(statusLabel);
        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        right.add(modelLabel);

        JPanel bar = new JPanel(new BorderLayout());
        bar.add(left, BorderLayout.WEST);
        bar.add(right, BorderLayout.EAST);
        return bar;
    }

    private JComponent chatArea() {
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

        sendButton.setToolTipText("Send your question to the AI provider");
        sendButton.addActionListener(e -> onSend());
        stopButton.setToolTipText("Stop the reply in progress");
        stopButton.setVisible(false);
        stopButton.addActionListener(e -> stop());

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
        bottom.add(inputRow, BorderLayout.SOUTH);

        JPanel chat = new JPanel(new BorderLayout(0, 4));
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

    /** The component to add as the "AI Scope" detail tab. */
    public Component uiComponent() {
        return root;
    }

    // ---- called by the dashboard's analyze orchestration ----

    /** Shows the status line (progress during analysis) and the model name. Call on the EDT. */
    public void setStatus(String text) {
        statusLabel.setText(text == null || text.isEmpty() ? " " : text);
    }

    public void setModel(String model) {
        modelLabel.setText(model == null || model.isEmpty() ? " " : "Model: " + model);
    }

    public void setAnalyzing(boolean analyzing) {
        analyzeButton.setEnabled(!analyzing);
    }

    /**
     * Shows the recon report and makes {@code summary} the chat's context, starting a fresh conversation for
     * this scope. Call on the EDT.
     */
    public void showReport(String reportText, String summary) {
        this.scopeContext = summary;
        session.clear();
        report.setText(wrapHtml(ChatPanel.toHtml(reportText)));
        report.setCaretPosition(0);
        setChatEnabled(summary != null && !summary.isBlank());
        renderTranscript();
    }

    /** Shows an error in the report area (for example a failed AI call). Call on the EDT. */
    public void showReportError(String message) {
        report.setText(wrapHtml("<p style='color:#a00;'>Scope analysis failed: "
                + ChatPanel.toHtml(message == null ? "unknown error" : message) + "</p>"));
        report.setCaretPosition(0);
    }

    public void shutdown() {
        unloaded = true;
        stop();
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
        renderTranscript();
        setBusyUi(true);

        final AiSettings.Snapshot cfg = host.aiSnapshot();
        final String context = scopeContext;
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
                } catch (CancellationException ex) {
                    host.logActivity("AI scope chat: reply cancelled.");
                    renderTranscript();
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException ex) {
                    Throwable cause = ex.getCause();
                    String msg = cause == null ? ex.toString()
                            : (cause.getMessage() == null ? cause.toString() : cause.getMessage());
                    host.logActivity("AI scope chat: request failed: " + msg);
                    renderError(msg);
                }
            }
        };
        worker.execute();
    }

    private void stop() {
        SwingWorker<String, Void> w = worker;
        if (w != null && !w.isDone()) {
            w.cancel(true);
        }
    }

    private void renderTranscript() {
        List<ChatMessage> turns = session.turns();
        if (turns.isEmpty()) {
            transcript.setText(wrapHtml(scopeContext == null || scopeContext.isBlank() ? CHAT_PROMPT
                    : "<p>Ask about the scope below, or use a quick-question button.</p>"));
            transcript.setCaretPosition(0);
            return;
        }
        StringBuilder html = new StringBuilder(2048);
        for (ChatMessage m : turns) {
            boolean user = m.role() == ChatMessage.Role.USER;
            html.append("<p style='margin:4px 0;'><b style='color:").append(user ? "#1565c0" : "#2e7d32")
                    .append(";'>").append(user ? "You" : "AI").append(":</b></p>");
            html.append("<div style='margin:0 0 8px 8px;'>").append(ChatPanel.toHtml(m.text())).append("</div>");
        }
        html.append("<hr><p style='color:#777;'>AI answers can be wrong; confirm everything yourself. The chat "
                + "only reads \u2014 it never sends traffic to the target.</p>");
        transcript.setText(wrapHtml(html.toString()));
        transcript.setCaretPosition(transcript.getDocument().getLength());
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
    }

    private void setChatEnabled(boolean enabled) {
        sendButton.setEnabled(enabled);
        input.setEnabled(enabled);
        for (Component c : quickButtons.getComponents()) {
            c.setEnabled(enabled);
        }
    }

    private static int budgetFor(AiSettings.Snapshot cfg) {
        AiProvider p = cfg.provider();
        return (p == AiProvider.OLLAMA || p == AiProvider.CUSTOM) ? BUDGET_LOCAL : BUDGET_CLOUD;
    }

    private static String wrapHtml(String inner) {
        return "<html><body style='font-family:sans-serif; margin:6px;'>" + inner + "</body></html>";
    }
}
