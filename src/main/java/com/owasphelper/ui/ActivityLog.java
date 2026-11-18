package com.owasphelper.ui;

import javax.swing.JButton;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Font;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.Deque;

/**
 * A simple, timestamped record of the background work the dashboard kicks off, so the user can see what the
 * extension and the AI assistant did and when. It is shown as the "Activity log" detail tab.
 *
 * <p>Only discrete events are logged (a scan or AI task starting, finishing, or failing), not every progress
 * tick, so the log stays readable. AI lines name the model, so the user can see when finding data was sent to
 * a provider. The log is capped at {@link #MAX_LINES} lines and held in memory only; it is not saved.</p>
 *
 * <p>{@link #log} and {@link #clear} are safe to call from any thread; they update the text area on the Swing
 * event dispatch thread.</p>
 */
public final class ActivityLog {

    private static final int MAX_LINES = 500;
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final JPanel root;
    private final JTextArea area;
    private final Deque<String> lines = new ArrayDeque<>();

    public ActivityLog() {
        area = new JTextArea();
        area.setEditable(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));

        JButton clearButton = new JButton("Clear log");
        clearButton.setToolTipText("Empty the activity log (does not affect findings)");
        clearButton.addActionListener(e -> clear());
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        bar.add(clearButton);

        root = new JPanel(new BorderLayout());
        root.add(new JScrollPane(area), BorderLayout.CENTER);
        root.add(bar, BorderLayout.SOUTH);

        log("Activity log started.");
    }

    /** The component to show as the "Activity log" tab. */
    public Component uiComponent() {
        return root;
    }

    /** Appends a timestamped line. Ignores null/blank messages. Safe to call from any thread. */
    public void log(String message) {
        if (message == null || message.isBlank()) {
            return;
        }
        final String line = "[" + LocalTime.now().format(TIME) + "] " + message.strip();
        if (SwingUtilities.isEventDispatchThread()) {
            append(line);
        } else {
            SwingUtilities.invokeLater(() -> append(line));
        }
    }

    private void append(String line) {
        lines.addLast(line);
        while (lines.size() > MAX_LINES) {
            lines.removeFirst();
        }
        area.setText(String.join("\n", lines));
        area.setCaretPosition(area.getDocument().getLength());
    }

    /** Empties the log. Safe to call from any thread. */
    public void clear() {
        if (SwingUtilities.isEventDispatchThread()) {
            doClear();
        } else {
            SwingUtilities.invokeLater(this::doClear);
        }
    }

    private void doClear() {
        lines.clear();
        area.setText("");
    }

    // ---- test helpers (package-private) ----

    String text() {
        return area.getText();
    }

    int lineCount() {
        return lines.size();
    }
}
