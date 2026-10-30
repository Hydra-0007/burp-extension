package com.owasphelper.ui;

import com.owasphelper.model.OwaspFinding;
import com.owasphelper.scan.FindingListener;
import com.owasphelper.util.Html;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JEditorPane;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import java.awt.BorderLayout;
import java.awt.Component;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Suite tab that lists findings live, grouped for a quick OWASP overview.
 * Site-wide findings are de-duplicated per host + category + issue name to keep the view readable;
 * endpoint-specific findings (see {@link OwaspFinding#endpointSpecific()}) per URL path instead, so
 * the same bug on two pages is listed twice.
 * All model mutations happen on the Swing event dispatch thread.
 */
public final class DashboardTab implements FindingListener {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final JPanel root;
    private final FindingTableModel model = new FindingTableModel();
    private final JTable table;
    private final JEditorPane details;
    private final JLabel summary;
    private final Set<String> seen = new HashSet<>();

    public DashboardTab() {
        root = new JPanel(new BorderLayout(8, 8));
        root.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        summary = new JLabel("No findings yet. Browse the target through Burp with passive audit enabled.");
        JButton clear = new JButton("Clear");
        clear.addActionListener(e -> clear());
        JPanel top = new JPanel(new BorderLayout());
        top.add(summary, BorderLayout.CENTER);
        top.add(clear, BorderLayout.EAST);
        root.add(top, BorderLayout.NORTH);

        table = new JTable(model);
        table.setAutoCreateRowSorter(true);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showDetails();
            }
        });

        details = new JEditorPane();
        details.setEditable(false);
        details.setContentType("text/html");
        details.setText(wrapHtml("<p>Select a finding to see details.</p>"));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(table), new JScrollPane(details));
        split.setResizeWeight(0.6);
        root.add(split, BorderLayout.CENTER);
    }

    /** The component to register as a Burp suite tab. */
    public Component getUiComponent() {
        return root;
    }

    @Override
    public void onFinding(OwaspFinding finding, String host, String url) {
        final String safeHost = host == null ? "" : host;
        final String safeUrl = url == null ? "" : url;
        final String scope = finding.endpointSpecific() ? withoutQuery(safeUrl) : "";
        final String key = safeHost + "|" + scope + "|" + finding.category().code() + "|" + finding.name();
        SwingUtilities.invokeLater(() -> {
            if (!seen.add(key)) {
                return;
            }
            model.add(new Row(LocalTime.now().format(TIME_FMT), finding, safeHost, safeUrl));
            updateSummary();
        });
    }

    private void clear() {
        SwingUtilities.invokeLater(() -> {
            seen.clear();
            model.clear();
            details.setText(wrapHtml("<p>Select a finding to see details.</p>"));
            updateSummary();
        });
    }

    private void showDetails() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            return;
        }
        Row r = model.rowAt(table.convertRowIndexToModel(viewRow));
        if (r == null) {
            return;
        }
        OwaspFinding f = r.finding;
        String html = "<h2>" + Html.escape(f.name()) + "</h2>"
                + "<p><b>OWASP category:</b> " + Html.escape(f.category().label()) + "</p>"
                + "<p><b>Severity:</b> " + f.severity().name()
                + " &nbsp; <b>Confidence:</b> " + f.confidence().name() + "</p>"
                + "<p><b>Host:</b> " + Html.escape(r.host) + "<br>"
                + "<b>URL:</b> " + Html.escape(r.url) + "</p>"
                + "<h3>Issue detail</h3>" + f.detail()
                + "<h3>Remediation</h3>" + f.remediation()
                + "<h3>Background</h3>" + f.category().background();
        details.setText(wrapHtml(html));
        details.setCaretPosition(0);
    }

    private void updateSummary() {
        Map<String, Integer> byCategory = new TreeMap<>();
        for (Row r : model.rows()) {
            byCategory.merge(r.finding.category().code(), 1, Integer::sum);
        }
        StringBuilder sb = new StringBuilder("Total findings: ").append(model.getRowCount());
        if (!byCategory.isEmpty()) {
            sb.append("   |   ");
            boolean first = true;
            for (Map.Entry<String, Integer> e : byCategory.entrySet()) {
                if (!first) {
                    sb.append(", ");
                }
                sb.append(e.getKey()).append(": ").append(e.getValue());
                first = false;
            }
        }
        summary.setText(sb.toString());
    }

    /** The URL up to its path, e.g. "https://ex.com/search" for "https://ex.com/search?q=1#top". */
    private static String withoutQuery(String url) {
        int end = url.length();
        for (char c : new char[]{'?', '#'}) {
            int i = url.indexOf(c);
            if (i >= 0 && i < end) {
                end = i;
            }
        }
        return url.substring(0, end);
    }

    private static String wrapHtml(String inner) {
        return "<html><body style='font-family:sans-serif; margin:6px;'>" + inner + "</body></html>";
    }

    private static final class Row {
        final String time;
        final OwaspFinding finding;
        final String host;
        final String url;

        Row(String time, OwaspFinding finding, String host, String url) {
            this.time = time;
            this.finding = finding;
            this.host = host;
            this.url = url;
        }
    }

    @SuppressWarnings("serial") // UI model is never serialized
    private static final class FindingTableModel extends AbstractTableModel {
        private final String[] columns = {"Time", "Severity", "OWASP", "Issue", "Host", "URL"};
        private final List<Row> data = new ArrayList<>();

        void add(Row r) {
            data.add(r);
            int i = data.size() - 1;
            fireTableRowsInserted(i, i);
        }

        void clear() {
            int n = data.size();
            data.clear();
            if (n > 0) {
                fireTableRowsDeleted(0, n - 1);
            }
        }

        Row rowAt(int i) {
            return (i >= 0 && i < data.size()) ? data.get(i) : null;
        }

        List<Row> rows() {
            return data;
        }

        @Override
        public int getRowCount() {
            return data.size();
        }

        @Override
        public int getColumnCount() {
            return columns.length;
        }

        @Override
        public String getColumnName(int c) {
            return columns[c];
        }

        @Override
        public Object getValueAt(int r, int c) {
            Row row = data.get(r);
            switch (c) {
                case 0:
                    return row.time;
                case 1:
                    return row.finding.severity().name();
                case 2:
                    return row.finding.category().code();
                case 3:
                    return row.finding.name();
                case 4:
                    return row.host;
                case 5:
                    return row.url;
                default:
                    return "";
            }
        }
    }
}
