package com.owasphelper.ui;

import burp.api.montoya.scope.Scope;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.scan.FindingListener;
import com.owasphelper.util.Html;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.ButtonGroup;
import javax.swing.JButton;
import javax.swing.JEditorPane;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JToggleButton;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.Component;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * Suite tab that lists findings live, grouped for a quick OWASP overview.
 * Site-wide findings are de-duplicated per host + category + issue name to keep the view readable;
 * endpoint-specific findings (see {@link OwaspFinding#endpointSpecific()}) per URL path instead, so
 * the same bug on two pages is listed twice.
 * The "Show only in-scope" and "Show all websites" buttons filter the list by Burp's target scope,
 * and the filtered list follows scope changes.
 * All model mutations happen on the Swing event dispatch thread.
 */
public final class DashboardTab implements FindingListener {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final String NO_FINDINGS =
            "No findings yet. Browse the target through Burp with passive audit enabled.";
    private static final String SELECT_PROMPT = "<p>Select a finding to see details.</p>";

    private final Scope scope;
    private final JPanel root;
    private final FindingTableModel model = new FindingTableModel();
    private final TableRowSorter<FindingTableModel> sorter = new TableRowSorter<>(model);
    private final RowFilter<FindingTableModel, Integer> inScopeFilter = new RowFilter<>() {
        @Override
        public boolean include(Entry<? extends FindingTableModel, ? extends Integer> entry) {
            Row row = model.rowAt(entry.getIdentifier());
            return row != null && inScope(row);
        }
    };
    private final JTable table;
    private final JEditorPane details;
    private final JLabel summary;
    private final Map<String, Row> rowsByKey = new HashMap<>();
    private boolean inScopeOnly;

    /** @param scope Burp's target scope, used by the "Show only in-scope" filter */
    public DashboardTab(Scope scope) {
        this.scope = Objects.requireNonNull(scope, "scope");
        root = new JPanel(new BorderLayout(8, 8));
        root.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        summary = new JLabel(NO_FINDINGS);

        JToggleButton inScopeButton = new JToggleButton("Show only in-scope");
        inScopeButton.setToolTipText("List only findings for URLs in Burp's target scope");
        inScopeButton.addActionListener(e -> setInScopeOnly(true));
        JToggleButton allButton = new JToggleButton("Show all websites", true);
        allButton.setToolTipText("List findings for every website that passed through Burp");
        allButton.addActionListener(e -> setInScopeOnly(false));
        ButtonGroup filterButtons = new ButtonGroup(); // exactly one of the two is always selected
        filterButtons.add(inScopeButton);
        filterButtons.add(allButton);

        JButton clear = new JButton("Clear");
        clear.addActionListener(e -> clear());

        Box buttons = Box.createHorizontalBox();
        buttons.add(inScopeButton);
        buttons.add(Box.createHorizontalStrut(6));
        buttons.add(allButton);
        buttons.add(Box.createHorizontalStrut(12));
        buttons.add(clear);

        JPanel top = new JPanel(new BorderLayout(8, 0));
        top.add(summary, BorderLayout.CENTER);
        top.add(buttons, BorderLayout.EAST);
        root.add(top, BorderLayout.NORTH);

        table = new JTable(model);
        table.setRowSorter(sorter);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showDetails();
            }
        });

        details = new JEditorPane();
        details.setEditable(false);
        details.setContentType("text/html");
        details.setText(wrapHtml(SELECT_PROMPT));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(table), new JScrollPane(details));
        split.setResizeWeight(0.6);
        root.add(split, BorderLayout.CENTER);

        // Burp calls this when the user, or an extension, edits the target scope.
        scope.registerScopeChangeHandler(change -> SwingUtilities.invokeLater(this::scopeChanged));
    }

    /** The component to register as a Burp suite tab. */
    public Component getUiComponent() {
        return root;
    }

    @Override
    public void onFinding(OwaspFinding finding, String host, String url) {
        final String safeHost = host == null ? "" : host;
        final String safeUrl = url == null ? "" : url;
        final String place = finding.endpointSpecific() ? withoutQuery(safeUrl) : "";
        final String key = safeHost + "|" + place + "|" + finding.category().code() + "|" + finding.name();
        SwingUtilities.invokeLater(() -> {
            Row existing = rowsByKey.get(key);
            if (existing == null) {
                Row row = new Row(LocalTime.now().format(TIME_FMT), finding, safeHost, safeUrl);
                rowsByKey.put(key, row);
                model.add(row);
                updateSummary();
            } else if (!existing.url.equals(safeUrl) && !inScope(existing) && isInScope(safeUrl)) {
                // The row was first seen on an out-of-scope URL (for example the http:// redirect of an
                // in-scope https:// site) and now turns up on an in-scope one. Show that URL instead, so
                // "Show only in-scope" doesn't hide an issue that affects in-scope pages.
                existing.url = safeUrl;
                existing.inScope = Boolean.TRUE;
                fireRowChanged(existing);
                refilter();
                if (selectedRow() == existing) {
                    showDetails();
                }
            }
        });
    }

    /**
     * Tells the table that a row's URL changed. JTable saves a copy of the selection before every model
     * event. After a row update that doesn't re-sort the table, it never uses or discards that copy, so
     * the next sort or filter change restores the outdated copy and can leave the wrong row selected,
     * with the details pane still showing a hidden finding. Updates never move rows here, so there is
     * nothing to restore: skip the copy.
     */
    private void fireRowChanged(Row row) {
        table.setUpdateSelectionOnSort(false);
        try {
            model.rowChanged(row);
        } finally {
            table.setUpdateSelectionOnSort(true);
        }
    }

    private void setInScopeOnly(boolean enabled) {
        if (inScopeOnly == enabled) {
            return;
        }
        inScopeOnly = enabled;
        sorter.setRowFilter(enabled ? inScopeFilter : null);
        updateSummary();
    }

    /** Forgets every cached scope result and filters again. Runs on the EDT. */
    private void scopeChanged() {
        for (Row r : model.rows()) {
            r.inScope = null;
        }
        refilter();
    }

    private void refilter() {
        if (inScopeOnly) {
            sorter.sort(); // re-applies the row filter to every row
        }
        updateSummary();
    }

    /** Whether the row's URL is in scope, asking Burp at most once per row until the scope changes. */
    private boolean inScope(Row row) {
        if (row.inScope == null) {
            row.inScope = isInScope(row.url);
        }
        return row.inScope;
    }

    private boolean isInScope(String url) {
        if (url.isEmpty()) {
            return false;
        }
        try {
            return scope.isInScope(url);
        } catch (RuntimeException e) {
            return false; // Burp could not parse the URL, so it can't be in scope
        }
    }

    private void clear() {
        SwingUtilities.invokeLater(() -> {
            rowsByKey.clear();
            model.clear();
            details.setText(wrapHtml(SELECT_PROMPT));
            updateSummary();
        });
    }

    private Row selectedRow() {
        int viewRow = table.getSelectedRow();
        return viewRow < 0 ? null : model.rowAt(table.convertRowIndexToModel(viewRow));
    }

    private void showDetails() {
        Row r = selectedRow();
        if (r == null) {
            // Nothing selected, for example because "Show only in-scope" just hid the selected finding.
            details.setText(wrapHtml(SELECT_PROMPT));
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

    /** Summarises the rows currently shown, so the counts always match the table. */
    private void updateSummary() {
        int total = model.getRowCount();
        if (total == 0) {
            summary.setText(NO_FINDINGS);
            return;
        }
        int shown = sorter.getViewRowCount();
        StringBuilder sb = new StringBuilder();
        if (inScopeOnly) {
            sb.append("In-scope findings: ").append(shown).append(" of ").append(total);
            if (shown == 0) {
                summary.setText(sb.append(". None of them are on URLs in Burp's target scope.").toString());
                return;
            }
        } else {
            sb.append("Total findings: ").append(total);
        }

        Map<String, Integer> byCategory = new TreeMap<>();
        for (int i = 0; i < shown; i++) {
            Row r = model.rowAt(sorter.convertRowIndexToModel(i));
            if (r != null) {
                byCategory.merge(r.finding.category().code(), 1, Integer::sum);
            }
        }
        sb.append("   |   ");
        boolean first = true;
        for (Map.Entry<String, Integer> e : byCategory.entrySet()) {
            if (!first) {
                sb.append(", ");
            }
            sb.append(e.getKey()).append(": ").append(e.getValue());
            first = false;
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
        /** Where the finding was seen. May switch to an in-scope URL, see {@link #onFinding}. */
        String url;
        /** Burp's scope result for {@link #url}; null until checked, and again after a scope change. */
        Boolean inScope;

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

        void rowChanged(Row r) {
            int i = data.indexOf(r);
            if (i >= 0) {
                fireTableRowsUpdated(i, i);
            }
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
