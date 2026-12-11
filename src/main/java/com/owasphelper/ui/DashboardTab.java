package com.owasphelper.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Marker;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scope.Scope;
import burp.api.montoya.ui.editor.Editor;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import com.owasphelper.ai.AiClient;
import com.owasphelper.ai.AiException;
import com.owasphelper.ai.AiSettings;
import com.owasphelper.ai.AiTasks;
import com.owasphelper.ai.AttackSurface;
import com.owasphelper.ai.ChatMessage;
import com.owasphelper.ai.ChatSession;
import com.owasphelper.ai.FindingPrompt;
import com.owasphelper.model.OwaspEdition;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.report.ReportEntry;
import com.owasphelper.report.ReportFormat;
import com.owasphelper.report.ReportWriter;
import com.owasphelper.scan.AccessControl;
import com.owasphelper.scan.FindingListener;
import com.owasphelper.scan.WebsiteScanner;
import com.owasphelper.settings.CheckSettings;
import com.owasphelper.settings.EditionSetting;
import com.owasphelper.store.FalsePositive;
import com.owasphelper.store.FindingStore;
import com.owasphelper.store.SavedFinding;
import com.owasphelper.store.ScopeState;
import com.owasphelper.util.Html;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.ButtonGroup;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JEditorPane;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JRadioButton;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JToggleButton;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.event.PopupMenuEvent;
import javax.swing.event.PopupMenuListener;
import javax.swing.filechooser.FileFilter;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.HeadlessException;
import java.awt.Point;
import java.awt.Toolkit;
import java.awt.Window;
import java.awt.datatransfer.StringSelection;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

/**
 * Suite tab that lists findings live, grouped for a quick OWASP overview.
 * Site-wide findings are de-duplicated per host + category + issue name to keep the view readable;
 * endpoint-specific findings (see {@link OwaspFinding#endpointSpecific()}) per URL path instead, so
 * the same bug on two pages is listed twice.
 *
 * <p>The tab shows each finding's advisory, request and response, and can send the request to
 * Repeater. Toolbar controls pick the OWASP Top 10 edition, filter the list by Burp's target scope,
 * and export the listed findings as a report.</p>
 *
 * <p>Every row is also saved in the Burp project through a {@link FindingStore}, so the list comes back
 * when the project is reopened. Rows restored that way read their request and response from the project
 * only when they are needed.</p>
 *
 * <p>All model mutations happen on the Swing event dispatch thread (EDT).</p>
 */
public final class DashboardTab implements FindingListener {

    // Includes the date so findings seen on different days sort chronologically and are told apart.
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final String NO_FINDINGS = "No findings yet. Browse the target through Burp.";
    private static final String SELECT_PROMPT = "<p>Select a finding to see details.</p>";
    private static final String AI_PROMPT = "<p>Select a finding, right-click it and choose "
            + "<b>Ask AI about this finding</b>. Set up your own AI provider first from the "
            + "<b>AI \u25be</b> menu.</p>";
    private static final String EXPORT_TITLE = "Export findings";
    private static final int REPEATER_TAB_NAME_LIMIT = 40;
    /** Most findings "Review listed findings" sends to the AI in one run, to bound a slow local model. */
    private static final int AI_REVIEW_LIMIT = 60;
    /** Most captured requests "Find issues in captured traffic" sends to the AI in one run. */
    static final int AI_DISCOVER_LIMIT = 20;

    private final MontoyaApi api;
    private final Scope scope;
    private final EditionSetting edition;
    private final AiSettings aiSettings;
    private final FindingStore store;
    private final JPanel root;
    private final FindingTableModel model;
    private final TableRowSorter<FindingTableModel> sorter;
    private final RowFilter<FindingTableModel, Integer> rowFilter;
    private final JTable table;
    private final JEditorPane advisory;
    private final JEditorPane aiOutput;
    private final JTabbedPane detailTabs;
    private final JScrollPane aiScroll;
    private final ChatPanel chatPanel;
    private final ScopePanel scopePanel;
    /** The window the AI Scope page opens in, from the toolbar's "AI Scope" button. */
    private final PopOutWindow scopeWindow;
    /** A standalone chat about a request the user right-clicked "Send to AI chat" on, in its own window. */
    private final ChatPanel requestChatPanel;
    private final PopOutWindow chatWindow;
    /** True when Burp has a scanner (Professional), so the scope analysis can offer the crawl option. */
    private boolean crawlAvailable;
    /** Most captured in-scope items the scope analysis reads; {@link AttackSurface} then caps endpoints. */
    private static final int SCOPE_TRAFFIC_LIMIT = 400;
    private static final int SCOPE_MAX_ENDPOINTS = 150;
    /** The representative captured exchange per endpoint label from the last scope analysis, for drill-down. */
    private Map<String, HttpRequestResponse> scopeRepresentatives = Map.of();
    /** Endpoint keys from the last scope analysis, to flag what's new on the next run (this session only). */
    private final Set<String> scopePreviousKeys = new HashSet<>();
    private final ActivityLog activityLog = new ActivityLog();
    private final HttpRequestEditor requestViewer;
    private final HttpResponseEditor responseViewer;
    private final HttpRequest emptyRequest;
    private final HttpResponse emptyResponse;
    /** Cleared the first time {@code Editor.setCaretPosition} is missing (Burp before ~2025), to stop retrying. */
    private static volatile boolean caretRevealSupported = true;
    private final JLabel summary;
    private final JMenuItem sendToRepeater = new JMenuItem("Send to Repeater");
    private final JMenuItem copyUrl = new JMenuItem("Copy URL");
    private final JMenuItem askAi = new JMenuItem("Ask AI about this finding");
    private final JMenuItem aiBuildRequest = new JMenuItem("AI: build a test request");
    private final JMenuItem aiSendRequest = new JMenuItem("Send AI test request to Repeater");
    private final JMenuItem markFalsePositive = new JMenuItem("Mark as false positive");
    private final JMenuItem unmarkFalsePositive = new JMenuItem("Not a false positive");
    /**
     * False-positive marks the user made, keyed by finding signature (the same key rows are listed under).
     * Read on scanner threads through {@link #isSuppressed}, written on the EDT, so it is concurrent.
     */
    private final ConcurrentHashMap<String, FalsePositive> falsePositives = new ConcurrentHashMap<>();
    /** When true, rows marked a false positive are shown (greyed) instead of hidden. EDT only. */
    private boolean showFalsePositives;
    /** The second user's session for the access-control check, or null until set. EDT only. */
    private AccessControl.SecondUser secondUser;
    /** Most captured requests one access-control run re-sends, to bound it. */
    private static final int ACCESS_CHECK_LIMIT = 20;
    /** True while a whole-list AI task (review or discovery) runs, so two don't overlap. */
    private final AtomicBoolean aiTaskRunning = new AtomicBoolean();
    /**
     * The leads-per-request number last chosen in the "Find issues in captured traffic" dialog, offered again
     * next time. In memory only, so it is back to the default when the extension reloads. EDT only.
     */
    private int discoverMaxLeads = AiTasks.DEFAULT_MAX_LEADS;
    private final JButton scanCapturedButton = new JButton("Scan captured traffic");
    private final JButton crawlScanButton = new JButton("Crawl & scan site...");
    private final JButton checksButton = new JButton("Checks...");
    private final JLabel scanStatus = new JLabel(" ");
    private final JButton cancelAiButton = new JButton("Cancel task");
    /** The running whole-list AI task (review or discovery), so the Cancel button can stop it. */
    private volatile SwingWorker<?, ?> aiTaskWorker;
    /** Runs the on-demand scans; set by {@link #enableScanning} once the checks exist. */
    private WebsiteScanner webScanner;
    /** Per-check on/off settings and the ids offered in the "Checks..." dialog; set by {@link #enableCheckConfig}. */
    private CheckSettings checkSettings;
    private List<String> configurableCheckIds = List.of();
    private volatile SwingWorker<String, Void> aiWorker;
    private final Map<String, Row> rowsByKey = new HashMap<>();
    /**
     * Rows whose evidence is already on disk: first sightings copied to a temp file, and rows restored from
     * the project. Updated by the scanner threads, so concurrent.
     */
    private final Set<String> keysWithStoredEvidence = ConcurrentHashMap.newKeySet();
    private boolean inScopeOnly;
    /** The row the open right-click menu acts on. */
    private Row menuRow;
    /** Set when the extension unloads, so in-flight AI loops stop instead of running on. */
    private volatile boolean unloaded;

    /**
     * @param api        Burp's API, for the target scope, message viewers, Repeater and dialog parent
     * @param edition    the OWASP Top 10 edition to label findings with
     * @param aiSettings the user's own AI provider configuration for the "Ask AI" action
     * @param store      saves the rows in the Burp project; see {@link #restoreSavedFindings()}
     */
    public DashboardTab(MontoyaApi api, EditionSetting edition, AiSettings aiSettings, FindingStore store) {
        this.api = Objects.requireNonNull(api, "api");
        this.scope = api.scope();
        this.edition = Objects.requireNonNull(edition, "edition");
        this.aiSettings = Objects.requireNonNull(aiSettings, "aiSettings");
        this.store = Objects.requireNonNull(store, "store");
        this.model = new FindingTableModel(edition);
        this.sorter = new TableRowSorter<>(model);
        // Sort the Severity column by risk (High, Medium, Low, Information), not alphabetically.
        this.sorter.setComparator(1, Comparator.comparingInt(v -> severityRank(String.valueOf(v))));
        this.rowFilter = new RowFilter<>() {
            @Override
            public boolean include(Entry<? extends FindingTableModel, ? extends Integer> entry) {
                Row row = model.rowAt(entry.getIdentifier());
                if (row == null) {
                    return false;
                }
                if (row.falsePositive && !showFalsePositives) {
                    return false; // marked a false positive and not currently shown
                }
                return !inScopeOnly || inScope(row);
            }
        };

        root = new JPanel(new BorderLayout(8, 8));
        root.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        summary = new JLabel(NO_FINDINGS);
        root.add(toolbar(), BorderLayout.NORTH);

        table = new JTable(model);
        table.setRowSorter(sorter);
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showDetails();
            }
        });
        table.setComponentPopupMenu(rowMenu());
        sorter.setRowFilter(rowFilter);
        installFalsePositiveRenderer();

        advisory = new JEditorPane();
        advisory.setEditable(false);
        advisory.setContentType("text/html");
        advisory.setText(wrapHtml(SELECT_PROMPT));
        aiOutput = new JEditorPane();
        aiOutput.setEditable(false);
        aiOutput.setContentType("text/html");
        aiOutput.setText(wrapHtml(AI_PROMPT));
        requestViewer = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        responseViewer = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        emptyRequest = HttpRequest.httpRequest("");
        emptyResponse = HttpResponse.httpResponse("");

        aiScroll = new JScrollPane(aiOutput);
        chatPanel = new ChatPanel(new ChatHost());
        scopePanel = new ScopePanel(new ScopeHost());
        // AI Scope is about the whole scope, not the selected finding, so it opens in its own window from the
        // toolbar instead of being one of the detail tabs.
        scopeWindow = new PopOutWindow("AI Scope - OWASP Top 10 Helper", scopePanel.uiComponent(),
                this::dialogParent, this::applyBurpTheme);
        // A separate chat for a request the user right-clicked "Send to AI chat" on. It is not tied to a
        // dashboard finding, so it gets its own ChatPanel and window and is not saved in the project.
        requestChatPanel = new ChatPanel(new RequestChatHost());
        chatWindow = new PopOutWindow("AI Chat - OWASP Top 10 Helper", requestChatPanel.uiComponent(),
                this::dialogParent, this::applyBurpTheme);
        detailTabs = new JTabbedPane();
        detailTabs.addTab("Advisory", new JScrollPane(advisory));
        detailTabs.addTab("Request", requestViewer.uiComponent());
        detailTabs.addTab("Response", responseViewer.uiComponent());
        detailTabs.addTab("AI analysis", aiScroll);
        detailTabs.addTab("AI Chat", chatPanel.uiComponent());
        detailTabs.addTab("Activity log", activityLog.uiComponent());

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), detailTabs);
        split.setResizeWeight(0.5);
        root.add(split, BorderLayout.CENTER);

        // Burp calls this when the user, or an extension, edits the target scope.
        scope.registerScopeChangeHandler(change -> SwingUtilities.invokeLater(this::scopeChanged));
    }

    /** The component to register as a Burp suite tab. */
    public Component getUiComponent() {
        return root;
    }

    // ---- building the UI ----

    private JPanel toolbar() {
        JComboBox<OwaspEdition> editionBox = new JComboBox<>(OwaspEdition.values());
        editionBox.setSelectedItem(edition.get());
        editionBox.setToolTipText("OWASP Top 10 edition used to label findings here and in new Burp issues");
        editionBox.addActionListener(e -> changeEdition((OwaspEdition) editionBox.getSelectedItem()));
        editionBox.setMaximumSize(editionBox.getPreferredSize());

        JToggleButton inScopeButton = new JToggleButton("Show only in-scope");
        inScopeButton.setToolTipText("List only findings for URLs in Burp's target scope");
        inScopeButton.addActionListener(e -> setInScopeOnly(true));
        JToggleButton allButton = new JToggleButton("Show all websites", true);
        allButton.setToolTipText("List findings for every website that passed through Burp");
        allButton.addActionListener(e -> setInScopeOnly(false));
        ButtonGroup filterButtons = new ButtonGroup(); // exactly one of the two is always selected
        filterButtons.add(inScopeButton);
        filterButtons.add(allButton);

        JToggleButton showFpButton = new JToggleButton("Show false positives");
        showFpButton.setToolTipText("Show the findings you marked as false positives (greyed), so you can "
                + "review or restore them");
        showFpButton.addActionListener(e -> setShowFalsePositives(showFpButton.isSelected()));

        // On-demand scanning. Disabled until enableScanning() wires the checks in; the crawl button then
        // stays disabled in Burp Community, which has no scanner.
        scanCapturedButton.setEnabled(false);
        scanCapturedButton.setToolTipText(
                "Re-run the checks over traffic Burp already captured. Sends nothing to the target.");
        scanCapturedButton.addActionListener(e -> scanCaptured());
        crawlScanButton.setEnabled(false);
        crawlScanButton.setToolTipText("Crawl and scan a whole site (Burp Professional)");
        crawlScanButton.addActionListener(e -> crawlScanSite());
        checksButton.setEnabled(false);
        checksButton.setToolTipText("Turn individual checks on or off");
        checksButton.addActionListener(e -> openCheckConfig());

        JButton export = new JButton("Export...");
        export.setToolTipText("Save the listed findings as an HTML, CSV or JSON report");
        export.addActionListener(e -> export());
        JButton aiButton = new JButton("AI \u25be");
        aiButton.setToolTipText("AI assistant: settings, review findings, or find issues (your own provider)");
        JPopupMenu aiMenu = new JPopupMenu();
        JMenuItem aiSettingsItem = new JMenuItem("Settings...");
        aiSettingsItem.setToolTipText("Choose the AI provider and model (local Ollama by default)");
        aiSettingsItem.addActionListener(e -> AiSettingsDialog.open(dialogParent(), aiSettings));
        JMenuItem aiReviewItem = new JMenuItem("Review listed findings");
        aiReviewItem.setToolTipText("Ask the AI whether each listed finding is likely real or a false positive");
        aiReviewItem.addActionListener(e -> reviewListedFindings());
        JMenuItem aiDiscoverItem = new JMenuItem("Find issues in captured traffic");
        aiDiscoverItem.setToolTipText("Ask the AI to read captured requests for issues the checks miss, "
                + "including logic flaws");
        aiDiscoverItem.addActionListener(e -> discoverFromTraffic());
        aiMenu.add(aiSettingsItem);
        aiMenu.addSeparator();
        aiMenu.add(aiReviewItem);
        aiMenu.add(aiDiscoverItem);
        aiButton.addActionListener(e -> aiMenu.show(aiButton, 0, aiButton.getHeight()));

        JButton scopeButton = new JButton("AI Scope");
        scopeButton.setToolTipText("Open the AI Scope page in its own window: a recon report of the in-scope "
                + "traffic and a chat about what to test");
        scopeButton.addActionListener(e -> scopeWindow.show());

        JButton accessButton = new JButton("Access check \u25be");
        accessButton.setToolTipText("Re-send captured requests as a second user to find broken access "
                + "control (IDOR). Sends real traffic.");
        JPopupMenu accessMenu = new JPopupMenu();
        JMenuItem setSecondUser = new JMenuItem("Set second user session...");
        setSecondUser.setToolTipText("Paste a second account's Cookie (and Authorization) header to test with");
        setSecondUser.addActionListener(e -> openSecondUserDialog());
        JMenuItem runAccessCheck = new JMenuItem("Check captured traffic...");
        runAccessCheck.setToolTipText("Re-send captured in-scope requests as the second user and compare the "
                + "responses");
        runAccessCheck.addActionListener(e -> accessCheckFromTraffic());
        accessMenu.add(setSecondUser);
        accessMenu.add(runAccessCheck);
        accessButton.addActionListener(e -> accessMenu.show(accessButton, 0, accessButton.getHeight()));

        JButton clear = new JButton("Clear");
        clear.setToolTipText(store.isAvailable()
                ? "Remove every finding from the list and from the Burp project"
                : "Remove every finding from the list");
        clear.addActionListener(e -> clear());

        Box buttons = Box.createHorizontalBox();
        buttons.add(editionBox);
        buttons.add(Box.createHorizontalStrut(12));
        buttons.add(inScopeButton);
        buttons.add(Box.createHorizontalStrut(6));
        buttons.add(allButton);
        buttons.add(Box.createHorizontalStrut(6));
        buttons.add(showFpButton);
        buttons.add(Box.createHorizontalStrut(12));
        buttons.add(scanCapturedButton);
        buttons.add(Box.createHorizontalStrut(6));
        buttons.add(crawlScanButton);
        buttons.add(Box.createHorizontalStrut(12));
        buttons.add(checksButton);
        buttons.add(Box.createHorizontalStrut(6));
        buttons.add(export);
        buttons.add(Box.createHorizontalStrut(6));
        buttons.add(aiButton);
        buttons.add(Box.createHorizontalStrut(6));
        buttons.add(scopeButton);
        buttons.add(Box.createHorizontalStrut(6));
        buttons.add(accessButton);
        buttons.add(Box.createHorizontalStrut(6));
        buttons.add(clear);

        JPanel top = new JPanel(new BorderLayout(8, 0));
        top.add(summary, BorderLayout.CENTER);
        top.add(buttons, BorderLayout.EAST);

        // A second line under the toolbar for on-demand scan progress; blank when idle. A Cancel button
        // appears at its right only while a cancellable background task (AI or access check) is running.
        scanStatus.setForeground(new java.awt.Color(0x55, 0x55, 0x55));
        cancelAiButton.setVisible(false);
        cancelAiButton.setToolTipText("Stop the running task after the item in progress");
        cancelAiButton.addActionListener(e -> cancelAiTask());
        JPanel statusRow = new JPanel(new BorderLayout(6, 0));
        statusRow.add(scanStatus, BorderLayout.CENTER);
        statusRow.add(cancelAiButton, BorderLayout.EAST);
        JPanel north = new JPanel(new BorderLayout(0, 4));
        north.add(top, BorderLayout.CENTER);
        north.add(statusRow, BorderLayout.SOUTH);
        return north;
    }

    private JPopupMenu rowMenu() {
        JPopupMenu menu = new JPopupMenu();
        sendToRepeater.addActionListener(e -> sendToRepeater(menuRow));
        copyUrl.addActionListener(e -> copyUrl(menuRow));
        askAi.addActionListener(e -> askAi(menuRow));
        aiBuildRequest.addActionListener(e -> buildTestRequest(menuRow));
        aiSendRequest.addActionListener(e -> sendAiTestRequest(menuRow));
        markFalsePositive.addActionListener(e -> markSelectedFalsePositive(selectedRows()));
        unmarkFalsePositive.addActionListener(e -> unmarkSelectedFalsePositive(selectedRows()));
        markFalsePositive.setToolTipText("Hide the selected finding(s), keep them out of reports and new "
                + "scans, and remember that across restarts");
        unmarkFalsePositive.setToolTipText("Treat the selected finding(s) as real again");
        menu.add(sendToRepeater);
        menu.add(copyUrl);
        menu.addSeparator();
        menu.add(askAi);
        menu.add(aiBuildRequest);
        menu.add(aiSendRequest);
        menu.addSeparator();
        menu.add(markFalsePositive);
        menu.add(unmarkFalsePositive);
        menu.addPopupMenuListener(new PopupMenuListener() {
            @Override
            public void popupMenuWillBecomeVisible(PopupMenuEvent e) {
                Point mouse = table.getMousePosition();
                int viewRow = mouse == null ? table.getSelectedRow() : table.rowAtPoint(mouse);
                // Right-clicking a row that isn't selected selects just it; right-clicking one of several
                // already-selected rows keeps the whole selection, so the action applies to all of them.
                if (mouse != null && viewRow >= 0 && !table.isRowSelected(viewRow)) {
                    table.setRowSelectionInterval(viewRow, viewRow);
                }
                menuRow = viewRow >= 0 ? model.rowAt(table.convertRowIndexToModel(viewRow)) : null;

                // The single-row actions act on the row under the cursor (the one clicked).
                sendToRepeater.setEnabled(menuRow != null && hasEvidence(menuRow));
                copyUrl.setEnabled(menuRow != null && !menuRow.url.isEmpty());
                askAi.setEnabled(menuRow != null);
                aiBuildRequest.setEnabled(menuRow != null && hasEvidence(menuRow));
                aiSendRequest.setEnabled(menuRow != null && menuRow.aiTestRequest != null
                        && hasEvidence(menuRow));

                // The false-positive actions act on every selected row: offer "Mark" when some aren't marked,
                // "Not a false positive" when some are, so a mixed selection shows both.
                int toMark = 0;
                int toUnmark = 0;
                for (Row r : selectedRows()) {
                    if (r.falsePositive) {
                        toUnmark++;
                    } else {
                        toMark++;
                    }
                }
                markFalsePositive.setVisible(toMark > 0);
                markFalsePositive.setText(toMark > 1
                        ? "Mark " + toMark + " findings as false positive" : "Mark as false positive");
                unmarkFalsePositive.setVisible(toUnmark > 0);
                unmarkFalsePositive.setText(toUnmark > 1
                        ? "Not false positives (" + toUnmark + ")" : "Not a false positive");
            }

            @Override
            public void popupMenuWillBecomeInvisible(PopupMenuEvent e) {
                // nothing to do; menuRow stays set until the chosen item runs
            }

            @Override
            public void popupMenuCanceled(PopupMenuEvent e) {
                menuRow = null;
            }
        });
        return menu;
    }

    // ---- on-demand scanning ----

    /**
     * Enables the scan buttons once the checks exist. "Scan captured traffic" works in every edition; the
     * crawl/audit button is enabled only when Burp has a scanner (Burp Professional).
     *
     * @param scanner        runs the scans
     * @param crawlAvailable whether Burp's crawler and active audit are available (Burp Professional)
     */
    public void enableScanning(WebsiteScanner scanner, boolean crawlAvailable) {
        this.webScanner = scanner;
        this.crawlAvailable = crawlAvailable;
        SwingUtilities.invokeLater(() -> {
            scanCapturedButton.setEnabled(true);
            crawlScanButton.setEnabled(crawlAvailable);
            if (!crawlAvailable) {
                crawlScanButton.setToolTipText("Crawl and scan a whole site. Needs Burp Professional's scanner; "
                        + "Burp Community has none.");
            }
        });
    }

    /**
     * Enables the "Checks..." button once the check settings exist, so the user can turn individual checks
     * on or off. In Burp Community {@code checkIds} omits the active check, which needs Burp's scanner.
     *
     * @param settings the per-check on/off store
     * @param checkIds the ids to offer, in display order
     */
    public void enableCheckConfig(CheckSettings settings, List<String> checkIds) {
        this.checkSettings = settings;
        this.configurableCheckIds = checkIds == null ? List.of() : List.copyOf(checkIds);
        SwingUtilities.invokeLater(() ->
                checksButton.setEnabled(settings != null && !configurableCheckIds.isEmpty()));
    }

    private void openCheckConfig() {
        if (checkSettings == null || configurableCheckIds.isEmpty()) {
            return;
        }
        CheckConfigDialog.open(dialogParent(), checkSettings, configurableCheckIds);
    }

    /** Option A: re-run the passive checks over the traffic Burp already captured. Sends no new requests. */
    private void scanCaptured() {
        if (webScanner == null) {
            return;
        }
        if (webScanner.isBusy()) {
            JOptionPane.showMessageDialog(dialogParent(), "A scan is already running. Wait for it to finish.",
                    "Scan captured traffic", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JCheckBox inScopeOnlyBox = new JCheckBox("Only requests in Burp's target scope", true);
        Object[] message = {
                "Re-run the passive checks over all HTTP traffic Burp has already captured",
                "(Proxy history and Site map). No new requests are sent to the target.",
                " ",
                inScopeOnlyBox
        };
        int choice = JOptionPane.showConfirmDialog(dialogParent(), message, "Scan captured traffic",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.QUESTION_MESSAGE);
        if (choice != JOptionPane.OK_OPTION) {
            return;
        }
        scanCapturedButton.setEnabled(false);
        setScanStatus("Scanning captured traffic...");
        logActivity("Scan of captured traffic started (" + (inScopeOnlyBox.isSelected()
                ? "in-scope only" : "all sites") + ").");
        webScanner.rescanCaptured(inScopeOnlyBox.isSelected(), uiProgress(scanCapturedButton));
    }

    /** Option B: ask Burp to crawl, and optionally actively audit, a site. Burp Professional only. */
    private void crawlScanSite() {
        if (webScanner == null || webScanner.isBusy()) {
            if (webScanner != null) {
                JOptionPane.showMessageDialog(dialogParent(), "A scan is already running. Wait for it to finish.",
                        "Crawl & scan site", JOptionPane.INFORMATION_MESSAGE);
            }
            return;
        }
        crawlScanButton.setEnabled(false);
        setScanStatus("Reading Burp's site map...");
        // suggestSeedUrl() reads the site map and proxy history, so compute it off the EDT (item: large
        // projects must not freeze Burp), then show the dialog.
        new SwingWorker<String, Void>() {
            @Override
            protected String doInBackground() {
                return webScanner.suggestSeedUrl();
            }

            @Override
            protected void done() {
                setScanStatus(" ");
                String suggestion;
                try {
                    suggestion = get();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    crawlScanButton.setEnabled(true);
                    return;
                } catch (ExecutionException e) {
                    suggestion = "";
                }
                showCrawlDialog(suggestion);
            }
        }.execute();
    }

    /** Shows the crawl dialog (on the EDT); on confirm, routes to the passive or the active path. */
    private void showCrawlDialog(String suggestion) {
        JTextField urlField = new JTextField(suggestion, 28);
        JCheckBox activeBox = new JCheckBox("Also actively audit (sends attack payloads)");
        Object[] message = {
                "Burp crawls the site from this URL. When the crawl settles, this extension runs its passive",
                "checks over everything Burp captured. Only scan targets you own or are authorized to test.",
                " ",
                "Start URL:",
                urlField,
                activeBox
        };
        int choice = JOptionPane.showConfirmDialog(dialogParent(), message, "Crawl & scan site",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
        if (choice != JOptionPane.OK_OPTION) {
            crawlScanButton.setEnabled(true);
            setScanStatus(" ");
            return;
        }
        String url = urlField.getText() == null ? "" : urlField.getText().trim();
        if (url.isEmpty()) {
            crawlScanButton.setEnabled(true);
            JOptionPane.showMessageDialog(dialogParent(), "Enter a start URL.", "Crawl & scan site",
                    JOptionPane.WARNING_MESSAGE);
            return;
        }
        if (activeBox.isSelected()) {
            confirmActiveAuditThenStart(url);
        } else {
            startCrawl(url, false, List.of());
        }
    }

    /**
     * Before an active audit, work out exactly what it will attack (the start URL plus the in-scope site
     * map) off the EDT, then show a confirmation that names the real blast radius rather than one URL.
     */
    private void confirmActiveAuditThenStart(String url) {
        setScanStatus("Sizing the active audit...");
        new SwingWorker<List<HttpRequestResponse>, Void>() {
            @Override
            protected List<HttpRequestResponse> doInBackground() {
                return webScanner.collectActiveAuditSeeds();
            }

            @Override
            protected void done() {
                setScanStatus(" ");
                List<HttpRequestResponse> seeds;
                try {
                    seeds = get();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    crawlScanButton.setEnabled(true);
                    return;
                } catch (ExecutionException e) {
                    seeds = List.of();
                }
                int targets = seeds.size() + 1; // + the start URL (may already be among the seeds)
                boolean seedInScope = isInScope(url);
                Set<String> hosts = WebsiteScanner.distinctHosts(url, seeds);
                String hostSummary = hosts.isEmpty()
                        ? "the target host"
                        : hosts.size() + " host" + (hosts.size() == 1 ? "" : "s") + ": "
                        + (hosts.size() <= 8 ? String.join(", ", hosts)
                        : String.join(", ", new ArrayList<>(hosts).subList(0, 8)) + ", ...");
                String scopeNote = seedInScope
                        ? ""
                        : "\n\nNOTE: the start URL is NOT in Burp's target scope, but it is still attacked "
                        + "because you entered it here. The scope filter only limits the site-map items above.";
                String warning = "Active auditing sends REAL attack payloads.\n\n"
                        + "It will test up to " + targets + " request" + (targets == 1 ? "" : "s") + ":\n"
                        + "  - the start URL: " + url + "\n"
                        + "  - plus " + seeds.size() + " in-scope item" + (seeds.size() == 1 ? "" : "s")
                        + " from Burp's site map\n"
                        + "across " + hostSummary
                        + scopeNote
                        + "\n\nOnly continue if you are authorized to test every one of these. Start the active scan?";
                if (JOptionPane.showConfirmDialog(dialogParent(), warning, "Confirm active scan",
                        JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.YES_OPTION) {
                    crawlScanButton.setEnabled(true);
                    return;
                }
                startCrawl(url, true, seeds);
            }
        }.execute();
    }

    /** Kicks off the crawl (and optional audit) on the scanner's background thread. */
    private void startCrawl(String url, boolean active, List<HttpRequestResponse> auditSeeds) {
        crawlScanButton.setEnabled(false);
        setScanStatus("Starting scan...");
        logActivity("Crawl & scan started from " + url + (active
                ? " with active audit of " + (auditSeeds.size() + 1) + " request(s) (attacks)" : "") + ".");
        webScanner.crawlAndAudit(url, active, auditSeeds, uiProgress(crawlScanButton));
    }

    /** Bridges a scan's progress to the status line and re-enables its button when it finishes. */
    private WebsiteScanner.Progress uiProgress(JButton toReenable) {
        return new WebsiteScanner.Progress() {
            @Override
            public void update(String message) {
                setScanStatus(message);
            }

            @Override
            public void done(String message) {
                SwingUtilities.invokeLater(() -> {
                    scanStatus.setText(message);
                    toReenable.setEnabled(true);
                });
                logActivity(message);
            }
        };
    }

    private void setScanStatus(String text) {
        SwingUtilities.invokeLater(() -> scanStatus.setText(text == null || text.isEmpty() ? " " : text));
    }

    // ---- AI scope analysis (the AI Scope window) ----

    /**
     * The parent for dialogs about the scope analysis: the AI Scope window while it is open, so they appear
     * over it and on its screen, otherwise Burp's main window. EDT.
     */
    private Component scopeDialogParent() {
        Window open = scopeWindow.openWindow();
        return open != null ? open : dialogParent();
    }

    /** Applies Burp's current theme to a component outside Burp's own tabs, such as the AI Scope window. */
    private void applyBurpTheme(Component component) {
        try {
            api.userInterface().applyThemeToComponent(component);
        } catch (RuntimeException | LinkageError e) {
            // this Burp can't theme it; the window still works with the default look
        }
    }

    /** Starts the scope analysis: asks about the crawl option, then builds the summary and the report. EDT. */
    private void analyzeScope() {
        if (!ensureAiConfigured(scopeDialogParent())) {
            return;
        }
        if (webScanner == null) {
            JOptionPane.showMessageDialog(scopeDialogParent(), "Scanning is not ready yet.", "AI Scope",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JRadioButton useCaptured = new JRadioButton(
                "Use already-captured in-scope traffic (sends nothing to the target)", true);
        JRadioButton crawlFirst = new JRadioButton(
                "Crawl the in-scope site first, then analyse (Burp Professional; sends traffic)");
        crawlFirst.setEnabled(crawlAvailable);
        ButtonGroup group = new ButtonGroup();
        group.add(useCaptured);
        group.add(crawlFirst);
        JTextField seedField = new JTextField(30);
        seedField.setEnabled(false);
        seedField.setToolTipText("The URL to start the crawl from, for example https://target.example.com/");
        useCaptured.addActionListener(e -> seedField.setEnabled(false));
        crawlFirst.addActionListener(e -> seedField.setEnabled(true));
        JCheckBox deepBox = new JCheckBox("Deep analysis: analyse each area separately then combine "
                + "(more AI calls, slower; better for big sites)", false);
        List<Object> message = new ArrayList<>();
        message.add("Analyse the in-scope captured traffic with your AI provider to map the site and suggest");
        message.add("what to test. Only the shape (endpoints, parameter names and types, tech) is sent, never "
                + "values.");
        message.add(" ");
        message.add(useCaptured);
        message.add(crawlFirst);
        if (!crawlAvailable) {
            message.add("(Crawl needs Burp Professional's scanner; Burp Community has none.)");
        }
        message.add(labeled("Start URL for crawl:", seedField));
        message.add(" ");
        message.add(deepBox);
        if (JOptionPane.showConfirmDialog(scopeDialogParent(), message.toArray(), "AI Scope analysis",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.QUESTION_MESSAGE) != JOptionPane.OK_OPTION) {
            return;
        }
        boolean crawl = crawlFirst.isSelected();
        String seedUrl = seedField.getText().trim();
        if (crawl && seedUrl.isEmpty()) {
            JOptionPane.showMessageDialog(scopeDialogParent(), "Enter a start URL to crawl from.", "AI Scope",
                    JOptionPane.WARNING_MESSAGE);
            return;
        }
        final boolean deep = deepBox.isSelected();
        scopePanel.setModel(aiSettings.snapshot().model());
        scopePanel.setAnalyzing(true);
        scopeWindow.show(); // already open when started from its Analyze button; brings it to the front
        if (!crawl) {
            startScopeAnalyze(deep);
            return;
        }
        scopePanel.setStatus("Crawling " + seedUrl + "...");
        logActivity("AI scope: crawl started from " + seedUrl + ".");
        // crawlThenNotify sends traffic on its own worker; it runs onSettled only when the crawl settles,
        // and calls done(...) on a failure (then onSettled never runs, so re-enable the button there).
        webScanner.crawlThenNotify(seedUrl, new WebsiteScanner.Progress() {
            @Override
            public void update(String m) {
                scopePanel.setStatus(m);
            }

            @Override
            public void done(String m) {
                SwingUtilities.invokeLater(() -> {
                    scopePanel.setStatus(m);
                    scopePanel.setAnalyzing(false);
                });
                logActivity(m);
            }
        }, () -> SwingUtilities.invokeLater(() -> startScopeAnalyze(deep)));
    }

    /**
     * Reads the in-scope traffic, builds the attack-surface map, and asks the AI for a report: one call over
     * the whole summary, or (deep) one call per functional area then a synthesis. Guarded by
     * {@link #aiTaskRunning} so it can't overlap another AI task and can be cancelled. EDT.
     */
    private void startScopeAnalyze(boolean deep) {
        if (!aiTaskRunning.compareAndSet(false, true)) {
            scopePanel.setAnalyzing(false);
            JOptionPane.showMessageDialog(scopeDialogParent(),
                    "An AI task is already running. Wait for it to finish.", "AI Scope",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        final AiSettings.Snapshot cfg = aiSettings.snapshot();
        scopePanel.setAnalyzing(true);
        scopePanel.setStatus("Reading captured traffic and asking " + cfg.model() + "...");
        logActivity("AI scope analysis started (" + (deep ? "deep, " : "") + "model " + cfg.model() + ").");
        SwingWorker<AttackSurface.Surface, Void> analyzeWorker = new SwingWorker<>() {
            String reportBody;

            @Override
            protected AttackSurface.Surface doInBackground() throws AiException {
                List<HttpRequestResponse> items = webScanner.capturedTraffic(true, SCOPE_TRAFFIC_LIMIT);
                if (items.isEmpty()) {
                    return null; // nothing captured in scope
                }
                AttackSurface.Surface surface = AttackSurface.analyze(items, SCOPE_MAX_ENDPOINTS);
                if (deep && surface.areaSummaries().size() > 1) {
                    List<String> notes = new ArrayList<>();
                    int total = surface.areaSummaries().size();
                    int done = 0;
                    for (Map.Entry<String, String> area : surface.areaSummaries().entrySet()) {
                        if (unloaded || isCancelled()) {
                            break;
                        }
                        final int n = ++done;
                        SwingUtilities.invokeLater(() -> scopePanel.setStatus("Deep analysis: area " + n + " of "
                                + total + " (" + cfg.model() + ")..."));
                        notes.add(AiTasks.analyzeScopeArea(cfg, area.getKey(), area.getValue()));
                    }
                    SwingUtilities.invokeLater(() -> scopePanel.setStatus("Combining the area notes..."));
                    reportBody = AiTasks.synthesizeScope(cfg, notes);
                } else {
                    reportBody = AiTasks.analyzeScope(cfg, surface.summary());
                }
                return surface;
            }

            @Override
            protected void done() {
                aiTaskRunning.set(false);
                finishAiTask();
                scopePanel.setAnalyzing(false);
                scopePanel.setCancelVisible(false);
                try {
                    AttackSurface.Surface surface = get();
                    if (surface == null) {
                        scopePanel.setStatus(" ");
                        scopePanel.showReportError("No in-scope traffic captured. Browse the target through Burp "
                                + "(or use the crawl option), then analyse.");
                        return;
                    }
                    scopeRepresentatives = surface.representatives();
                    String newNote = newEndpointNote(surface.endpointKeys());
                    scopePreviousKeys.clear();
                    scopePreviousKeys.addAll(surface.endpointKeys());
                    scopePanel.showAnalysis(reportBody, surface.summary(), surface.endpointLabels(), newNote);
                    scopePanel.setStatus("Scope analysis complete.");
                    logActivity("AI scope analysis complete (model " + cfg.model() + ").");
                } catch (CancellationException ex) {
                    scopePanel.setStatus("Scope analysis cancelled.");
                    logActivity("AI scope analysis cancelled.");
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException ex) {
                    String msg = causeMessage(ex);
                    scopePanel.setStatus("Scope analysis failed.");
                    scopePanel.showReportError(msg);
                    logActivity("AI scope analysis failed: " + msg);
                }
            }
        };
        startAiTask(analyzeWorker);
        scopePanel.setCancelVisible(true); // the AI Scope window's own Cancel button
        analyzeWorker.execute();
    }

    /** A "what's new" line listing endpoints seen now but not in the previous run, or "" on the first run. */
    private String newEndpointNote(Set<String> currentKeys) {
        if (scopePreviousKeys.isEmpty()) {
            return "";
        }
        List<String> added = new ArrayList<>();
        for (String key : currentKeys) {
            if (!scopePreviousKeys.contains(key)) {
                added.add(key);
            }
        }
        if (added.isEmpty()) {
            return "New since last analysis: none.";
        }
        int shown = Math.min(added.size(), 15);
        String list = String.join(", ", added.subList(0, shown)) + (added.size() > shown ? ", \u2026" : "");
        return "New since last analysis (" + added.size() + "): " + list;
    }

    /** Records one background action in the Activity log tab. Safe to call from any thread. */
    private void logActivity(String message) {
        activityLog.log(message);
    }

    /**
     * Interrupts the running whole-list AI task (review or discovery). The task loops check for interruption
     * between items and an interrupt also aborts the request in flight, so it stops within one item.
     */
    private void cancelAiTask() {
        SwingWorker<?, ?> worker = aiTaskWorker;
        if (worker != null && !worker.isDone()) {
            worker.cancel(true);
            setScanStatus("Cancelling the AI task...");
            logActivity("AI task cancellation requested.");
        }
    }

    /** Marks a whole-list AI task as running: remembers it for Cancel and shows the Cancel button. */
    private void startAiTask(SwingWorker<?, ?> worker) {
        aiTaskWorker = worker;
        SwingUtilities.invokeLater(() -> cancelAiButton.setVisible(true));
    }

    /** Clears the running AI task and hides the Cancel button. Call from the task's done(). */
    private void finishAiTask() {
        aiTaskWorker = null;
        SwingUtilities.invokeLater(() -> cancelAiButton.setVisible(false));
    }

    // ---- findings ----

    /**
     * Lists the findings saved in the Burp project, for example when Burp reopens it. Call this once, before
     * any scan check is registered, so the saved rows are in place before new findings arrive. It reads the
     * project on the calling thread and adds the rows on the EDT.
     *
     * @return how many saved findings are listed
     */
    public int restoreSavedFindings() {
        // Load the false-positive marks first, so a restored finding that was dismissed comes back hidden,
        // and the scan check (registered after this) can suppress those issues from the start.
        for (FalsePositive fp : store.loadFalsePositives()) {
            falsePositives.put(fp.signature(), fp);
        }
        Map<String, SavedFinding> byKey = new LinkedHashMap<>();
        for (SavedFinding saved : store.loadAll()) {
            if (byKey.putIfAbsent(rowKey(saved.finding(), saved.host(), saved.url()), saved) != null) {
                store.delete(saved.id()); // a second copy of a row that is already listed
            }
        }
        // Before any new finding arrives, so a later sighting of a restored row isn't copied to disk again.
        keysWithStoredEvidence.addAll(byKey.keySet());
        SwingUtilities.invokeLater(() -> {
            List<Row> rows = new ArrayList<>(byKey.size());
            for (Map.Entry<String, SavedFinding> e : byKey.entrySet()) {
                SavedFinding saved = e.getValue();
                Row listed = rowsByKey.get(e.getKey());
                if (listed != null) {
                    if (!listed.id.equals(saved.id())) {
                        store.delete(saved.id()); // a new finding got here first and is saved under its own id
                    }
                    continue;
                }
                Row row = new Row(saved.id(), saved.firstSeen(), saved.finding(), saved.host(), saved.url(), null);
                row.evidenceInProject = saved.hasEvidence();
                FalsePositive mark = falsePositives.get(e.getKey());
                if (mark != null) {
                    row.falsePositive = true;
                    row.fpReason = mark.reason();
                    row.fpMarkedAt = mark.markedAt();
                }
                rowsByKey.put(e.getKey(), row);
                rows.add(row);
            }
            model.addAll(rows);
            updateSummary();
        });
        // Restore the last AI Scope report and chat (Burp Pro), so they return when the project reopens.
        ScopeState scope = store.loadScope();
        if (scope != null) {
            SwingUtilities.invokeLater(() -> scopePanel.restoreSaved(scope.report(), scope.summary(), scope.chat()));
        }
        return byKey.size();
    }

    @Override
    public void onFinding(OwaspFinding finding, String host, String url, HttpRequestResponse evidence) {
        final String safeHost = host == null ? "" : host;
        final String safeUrl = url == null ? "" : url;
        final String key = rowKey(finding, safeHost, safeUrl);
        // PortSwigger asks extensions to keep long-lived messages in temp files, not memory. Only a row's
        // first sighting needs a copy; later sightings are nearly always duplicates and are dropped.
        // This runs on the scanner's thread, which keeps the disk write off the EDT.
        final HttpRequestResponse kept =
                evidence != null && keysWithStoredEvidence.add(key) ? storedOnDisk(evidence) : evidence;
        final OffsetDateTime seen = OffsetDateTime.now();
        SwingUtilities.invokeLater(() -> {
            Row existing = rowsByKey.get(key);
            if (existing == null) {
                Row row = new Row(FindingStore.newId(), seen, finding, safeHost, safeUrl, kept);
                FalsePositive mark = falsePositives.get(key);
                if (mark != null) {
                    // Already dismissed on an earlier scan: list it hidden, don't resurface it.
                    row.falsePositive = true;
                    row.fpReason = mark.reason();
                    row.fpMarkedAt = mark.markedAt();
                }
                rowsByKey.put(key, row);
                model.add(row);
                updateSummary();
                save(row);
            } else if (!existing.url.equals(safeUrl) && !inScope(existing) && isInScope(safeUrl)) {
                // The row was first seen on an out-of-scope URL (for example the http:// redirect of an
                // in-scope https:// site) and now turns up on an in-scope one. Show that sighting instead,
                // so "Show only in-scope" doesn't hide an issue that affects in-scope pages.
                existing.finding = finding;
                existing.url = safeUrl;
                existing.evidence = kept;
                existing.evidenceInProject = false; // save() replaces the project's copy with this one
                existing.inScope = Boolean.TRUE;
                save(existing);
                int index = model.indexOf(existing);
                fireRowsChanged(index, index);
                refilter();
                if (selectedRow() == existing) {
                    showDetails();
                }
            }
        });
    }

    private static HttpRequestResponse storedOnDisk(HttpRequestResponse evidence) {
        try {
            HttpRequestResponse copy = evidence.copyToTempFile();
            return copy != null ? copy : evidence;
        } catch (RuntimeException e) {
            return evidence; // for example no space for temp files: keep it in memory instead
        }
    }

    /**
     * The row a finding is listed in: one per host, category and issue name, and for endpoint-specific
     * findings one per URL path as well. AI titles are free text, so they are compared by their words
     * (see {@link AiTasks#titleKey}) and a reworded copy of the same lead doesn't get a row of its own.
     */
    private static String rowKey(OwaspFinding finding, String host, String url) {
        String place = finding.endpointSpecific() ? withoutQuery(url) : "";
        return host + "|" + place + "|" + finding.category().name() + "|" + AiTasks.titleKey(finding.name());
    }

    /** Saves the row in the Burp project, in the background, so it is listed again after a restart. */
    private void save(Row row) {
        store.save(row.id, row.firstSeen, row.host, row.url, row.finding, row.evidence);
    }

    /**
     * Tells the table that rows changed. JTable saves a copy of the selection before every model event.
     * After a row update that doesn't re-sort the table, it never uses or discards that copy, so the
     * next sort or filter change restores the outdated copy and can leave the wrong row selected, with
     * the details still showing a hidden finding. Updates never move rows here, so there is nothing to
     * restore: skip the copy.
     */
    private void fireRowsChanged(int first, int last) {
        if (first < 0 || last < first) {
            return;
        }
        table.setUpdateSelectionOnSort(false);
        try {
            model.fireTableRowsUpdated(first, last);
        } finally {
            table.setUpdateSelectionOnSort(true);
        }
    }

    // ---- OWASP edition ----

    private void changeEdition(OwaspEdition chosen) {
        if (chosen == null || chosen == edition.get()) {
            return;
        }
        edition.set(chosen);
        fireRowsChanged(0, model.getRowCount() - 1);
        sorter.sort(); // the list may be sorted by the OWASP column
        updateSummary();
        if (selectedRow() != null) {
            showDetails();
        }
    }

    // ---- scope filter ----

    private void setInScopeOnly(boolean enabled) {
        if (inScopeOnly == enabled) {
            return;
        }
        inScopeOnly = enabled;
        applyFilter();
    }

    /** Shows or hides the rows marked a false positive. Runs on the EDT. */
    private void setShowFalsePositives(boolean show) {
        if (showFalsePositives == show) {
            return;
        }
        showFalsePositives = show;
        applyFilter();
    }

    /** Forgets every cached scope result and filters again. Runs on the EDT. */
    private void scopeChanged() {
        for (Row r : model.rows()) {
            r.inScope = null;
        }
        refilter();
    }

    private void refilter() {
        applyFilter();
    }

    /** Re-applies the row filter (scope and false-positive visibility) and refreshes the summary. EDT only. */
    private void applyFilter() {
        sorter.setRowFilter(rowFilter); // re-runs the filter over every row
        updateSummary();
    }

    /** Greys the rows marked a false positive, so they stand out when "Show false positives" is on. */
    private void installFalsePositiveRenderer() {
        final DefaultTableCellRenderer base = new DefaultTableCellRenderer();
        table.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public java.awt.Component getTableCellRendererComponent(JTable t, Object value, boolean selected,
                    boolean focused, int viewRow, int viewColumn) {
                java.awt.Component c = base.getTableCellRendererComponent(t, value, selected, focused,
                        viewRow, viewColumn);
                Row row = null;
                try {
                    row = model.rowAt(t.convertRowIndexToModel(viewRow));
                } catch (RuntimeException ignored) {
                    // row index out of range during a model change; fall through with default colours
                }
                if (!selected) {
                    c.setForeground(row != null && row.falsePositive
                            ? java.awt.Color.GRAY : t.getForeground());
                }
                return c;
            }
        });
    }

    /** The project signature a finding is listed and marked under. Mirrors {@link #rowKey}. */
    private static String signatureOf(OwaspFinding finding, String host, String url) {
        return rowKey(finding, host == null ? "" : host, url == null ? "" : url);
    }

    /** True when the user marked this finding a false positive. Called on scanner threads; thread-safe. */
    public boolean isSuppressed(OwaspFinding finding, String host, String url) {
        return falsePositives.containsKey(signatureOf(finding, host, url));
    }

    /**
     * Marks every not-yet-marked row in {@code rows} a false positive: each is hidden from the list, kept
     * out of reports and the AI review, and not re-listed by a later scan or when the project reopens. Asks
     * once for an optional reason, applied to all. Runs on the EDT.
     */
    private void markSelectedFalsePositive(List<Row> rows) {
        List<Row> toMark = new ArrayList<>();
        for (Row r : rows) {
            if (r != null && !r.falsePositive) {
                toMark.add(r);
            }
        }
        if (toMark.isEmpty()) {
            return;
        }
        String prompt = toMark.size() == 1
                ? "Mark \"" + toMark.get(0).finding.name() + "\" as a false positive.\nReason (optional):"
                : "Mark " + toMark.size() + " findings as false positives.\nReason (optional, applied to all):";
        String reason = JOptionPane.showInputDialog(dialogParent(), prompt, "Mark as false positive",
                JOptionPane.QUESTION_MESSAGE);
        if (reason == null) {
            return; // cancelled
        }
        String note = reason.strip();
        OffsetDateTime now = OffsetDateTime.now();
        for (Row row : toMark) {
            String signature = signatureOf(row.finding, row.host, row.url);
            FalsePositive fp = new FalsePositive(signature, note, now, row.host, row.url, row.finding.name());
            falsePositives.put(signature, fp);
            row.falsePositive = true;
            row.fpReason = note;
            row.fpMarkedAt = now;
            store.saveFalsePositive(fp);
        }
        logActivity("Marked " + toMark.size() + " finding" + (toMark.size() == 1 ? "" : "s")
                + " as false positive" + (note.isEmpty() ? "" : " (" + note + ")") + ".");
        applyFilter();
        showDetails();
    }

    /** Removes the false-positive mark from every marked row in {@code rows}, so they are listed again. EDT. */
    private void unmarkSelectedFalsePositive(List<Row> rows) {
        int count = 0;
        for (Row row : rows) {
            if (row == null || !row.falsePositive) {
                continue;
            }
            String signature = signatureOf(row.finding, row.host, row.url);
            falsePositives.remove(signature);
            row.falsePositive = false;
            row.fpReason = null;
            row.fpMarkedAt = null;
            store.deleteFalsePositive(signature);
            count++;
        }
        if (count == 0) {
            return;
        }
        logActivity("Unmarked " + count + " false positive" + (count == 1 ? "" : "s") + ".");
        applyFilter();
        showDetails();
    }

    /** The Row objects for every selected table row, in the table's order. EDT only. */
    private List<Row> selectedRows() {
        List<Row> rows = new ArrayList<>();
        for (int viewRow : table.getSelectedRows()) {
            Row r = model.rowAt(table.convertRowIndexToModel(viewRow));
            if (r != null) {
                rows.add(r);
            }
        }
        return rows;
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

    /** Empties the list and deletes the saved findings from the project, after asking. Runs on the EDT. */
    private void clear() {
        int total = model.getRowCount();
        if (total == 0) {
            return;
        }
        boolean haveMarks = !falsePositives.isEmpty();
        JCheckBox forgetMarks = new JCheckBox("Also forget my " + falsePositives.size()
                + " false-positive mark" + (falsePositives.size() == 1 ? "" : "s"), false);
        List<Object> message = new ArrayList<>();
        message.add("Remove all " + total + (total == 1 ? " finding" : " findings")
                + (store.isAvailable() ? " from the list and from the Burp project?" : " from the list?"));
        message.add("This can't be undone.");
        if (haveMarks) {
            message.add(" ");
            message.add(forgetMarks); // kept by default, so a fresh scan doesn't re-list dismissed findings
        }
        int choice = JOptionPane.showConfirmDialog(dialogParent(), message.toArray(), "Clear findings",
                JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        if (choice != JOptionPane.YES_OPTION) {
            return;
        }
        rowsByKey.clear();
        keysWithStoredEvidence.clear();
        model.clear();
        if (haveMarks && forgetMarks.isSelected()) {
            falsePositives.clear();
            store.deleteAllFalsePositives();
        }
        showDetails();
        updateSummary();
        store.deleteAll();
    }

    // ---- details, Repeater and clipboard ----

    private Row selectedRow() {
        int viewRow = table.getSelectedRow();
        return viewRow < 0 ? null : model.rowAt(table.convertRowIndexToModel(viewRow));
    }

    private void showDetails() {
        Row r = selectedRow();
        if (r == null) {
            // Nothing selected, for example because "Show only in-scope" just hid the selected finding.
            advisory.setText(wrapHtml(SELECT_PROMPT));
            showMessages(null, null);
            chatPanel.clearTarget();
            return;
        }
        OwaspFinding f = r.finding;
        String fpBanner = "";
        if (r.falsePositive) {
            String when = r.fpMarkedAt == null ? "" : " on " + r.fpMarkedAt.format(TIME_FMT);
            String why = r.fpReason == null || r.fpReason.isEmpty() ? "" : ": " + Html.escape(r.fpReason);
            fpBanner = "<p style='color:#a00;'><b>Marked as a false positive" + when + why
                    + ".</b> It is hidden from the list and left out of reports and new scans. Right-click it "
                    + "and choose <b>Not a false positive</b> to restore it.</p>";
        }
        String html = "<h2>" + Html.escape(f.name()) + "</h2>" + fpBanner
                + "<p><b>OWASP category:</b> " + Html.escape(f.category().label(edition.get())) + "</p>"
                + "<p><b>Severity:</b> " + f.severity().name()
                + " &nbsp; <b>Confidence:</b> " + f.confidence().name() + "</p>"
                + "<p><b>Host:</b> " + Html.escape(r.host) + "<br>"
                + "<b>URL:</b> " + Html.escape(r.url) + "</p>"
                + "<h3>Issue detail</h3>" + f.detail()
                + "<h3>Remediation</h3>" + f.remediation()
                + "<h3>Background</h3>" + f.category().background();
        advisory.setText(wrapHtml(html));
        advisory.setCaretPosition(0);

        if (r.evidence != null || !r.evidenceInProject) {
            // In memory already, or there is none: show it straight away.
            showMessages(r.evidence, f);
        } else {
            // Restored row: its request and response live in the project. Read them off the EDT so selecting
            // a row with a large message never freezes Burp (item: large projects).
            showMessages(null, f);
            final Row target = r;
            new SwingWorker<HttpRequestResponse, Void>() {
                @Override
                protected HttpRequestResponse doInBackground() {
                    return store.loadEvidence(target.id);
                }

                @Override
                protected void done() {
                    try {
                        if (selectedRow() == target) { // still the selected row
                            showMessages(get(), f);
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    } catch (ExecutionException | CancellationException e) {
                        // leave the viewers empty; the advisory still shows the finding
                    }
                }
            }.execute();
        }

        // Point the AI Chat tab at this finding. The conversation lives on the row, so switching rows and
        // back keeps it, and it is saved in the Burp project. Evidence is read lazily, off the EDT, by the
        // chat panel through this loader.
        if (r.chatSession == null) {
            r.chatSession = new ChatSession();
        }
        final Row chatRow = r;
        chatPanel.showFinding(r.id, f, r.host, r.url, edition.get(), r.chatSession, () -> evidence(chatRow));
    }

    /**
     * The row's request and response, or null. A restored row reads them from the project each time instead
     * of keeping them in memory.
     */
    private HttpRequestResponse evidence(Row row) {
        if (row.evidence == null && row.evidenceInProject) {
            return store.loadEvidence(row.id);
        }
        return row.evidence;
    }

    private static boolean hasEvidence(Row row) {
        return row.evidence != null || row.evidenceInProject;
    }

    /**
     * Shows the evidence in the Request and Response tabs with the exact spot the finding points at
     * highlighted in the search bar, and scrolls the viewer to that spot so it is visible even far down a
     * long message. Findings about something missing (for example an absent header) carry no marker, so
     * there is nothing to point at.
     */
    private void showMessages(HttpRequestResponse evidence, OwaspFinding f) {
        HttpRequest request = evidence == null ? null : evidence.request();
        HttpResponse response = evidence == null ? null : evidence.response();
        requestViewer.setRequest(request == null ? emptyRequest : request);
        responseViewer.setResponse(response == null ? emptyResponse : response);
        requestViewer.setSearchExpression(
                request == null ? "" : markedText(request.toByteArray(), f.requestMarkers()));
        responseViewer.setSearchExpression(
                response == null ? "" : markedText(response.toByteArray(), f.responseMarkers()));
        // Scroll each viewer to the first marked byte so the highlighted spot is on screen, not just
        // highlighted somewhere out of view.
        if (request != null) {
            revealFirstMarker(requestViewer, f.requestMarkers());
        }
        if (response != null) {
            revealFirstMarker(responseViewer, f.responseMarkers());
        }
    }

    /**
     * Moves the editor's caret to the start of the first marker, which scrolls that spot into view. Best
     * effort: {@code Editor.setCaretPosition} arrived around Burp 2025, so on an older Burp the call is
     * absent; the search-bar highlight still works and we stop trying.
     */
    private void revealFirstMarker(Editor editor, List<Marker> markers) {
        if (!caretRevealSupported || markers == null || markers.isEmpty()) {
            return;
        }
        Range range = markers.get(0).range();
        int start = range == null ? -1 : range.startIndexInclusive();
        if (start < 0) {
            return;
        }
        try {
            editor.setCaretPosition(start);
        } catch (RuntimeException | LinkageError e) {
            // Older Burp has no Editor.setCaretPosition; keep the search-bar highlight and don't retry.
            caretRevealSupported = false;
        }
    }

    /** The text the first marker covers, so the viewer can highlight it; "" if there is no marker. */
    static String markedText(ByteArray message, List<Marker> markers) {
        if (message == null || markers == null || markers.isEmpty()) {
            return "";
        }
        Range range = markers.get(0).range();
        int start = range.startIndexInclusive();
        int end = Math.min(range.endIndexExclusive(), message.length());
        return start >= 0 && start < end ? message.subArray(start, end).toString() : "";
    }

    private void sendToRepeater(Row row) {
        if (row == null) {
            return;
        }
        final Row target = row;
        // A restored row's evidence may be read from the project, so load it off the EDT.
        new SwingWorker<HttpRequestResponse, Void>() {
            @Override
            protected HttpRequestResponse doInBackground() {
                return evidence(target);
            }

            @Override
            protected void done() {
                try {
                    HttpRequestResponse evidence = get();
                    if (evidence == null || evidence.request() == null) {
                        return;
                    }
                    String name = target.finding.name();
                    if (name.length() > REPEATER_TAB_NAME_LIMIT) {
                        name = name.substring(0, REPEATER_TAB_NAME_LIMIT - 3) + "...";
                    }
                    api.repeater().sendToRepeater(evidence.request(), name);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException | CancellationException e) {
                    // couldn't read the saved request; nothing to send
                }
            }
        }.execute();
    }

    private void copyUrl(Row row) {
        if (row == null) {
            return;
        }
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(row.url), null);
        } catch (IllegalStateException | HeadlessException e) {
            // the clipboard is busy or unavailable; nothing useful to do
        }
    }

    // ---- AI assistant ----

    /** Asks the user's configured AI provider to assess the selected finding, off the EDT. */
    private void askAi(Row row) {
        if (row == null) {
            return;
        }
        if (!aiSettings.isConfigured()) {
            int choice = JOptionPane.showConfirmDialog(dialogParent(),
                    "No AI provider is set up yet. Open AI settings now?", "Ask AI",
                    JOptionPane.YES_NO_OPTION, JOptionPane.QUESTION_MESSAGE);
            if (choice == JOptionPane.YES_OPTION) {
                AiSettingsDialog.open(dialogParent(), aiSettings);
            }
            return;
        }
        detailTabs.setSelectedComponent(aiScroll);
        aiOutput.setText(wrapHtml("<h2>" + Html.escape(row.finding.name())
                + "</h2><p><i>Asking the AI provider&hellip;</i></p>"));
        aiOutput.setCaretPosition(0);

        final Row target = row;
        final OwaspFinding finding = row.finding;
        final String host = row.host;
        final String url = row.url;
        final OwaspEdition labels = edition.get();
        final AiSettings.Snapshot cfg = aiSettings.snapshot();
        logActivity("Ask AI about \"" + finding.name() + "\" (sent to " + cfg.model() + ").");
        if (aiWorker != null && !aiWorker.isDone()) {
            aiWorker.cancel(true); // a newer question replaces an in-flight one
        }
        SwingWorker<String, Void> worker = new SwingWorker<>() {
            @Override
            protected String doInBackground() throws AiException {
                // Read a restored row's request/response from the project here, off the EDT, so a large
                // saved message can't freeze Burp.
                HttpRequestResponse evidence = evidence(target);
                return AiClient.complete(cfg, FindingPrompt.systemMessage(),
                        FindingPrompt.userMessage(finding, labels, host, url, evidence));
            }

            @Override
            protected void done() {
                try {
                    renderAi(finding, cfg, get(), null);
                } catch (CancellationException ignored) {
                    // superseded by a newer request
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException e) {
                    renderAi(finding, cfg, null, e.getCause());
                }
            }
        };
        aiWorker = worker;
        worker.execute();
    }

    /** Shows the AI's answer, or the failure, in the AI analysis tab. AI text is escaped before display. */
    private void renderAi(OwaspFinding finding, AiSettings.Snapshot cfg, String answer, Throwable error) {
        StringBuilder html = new StringBuilder();
        html.append("<h2>").append(Html.escape(finding.name())).append("</h2>");
        if (error != null) {
            String message = error.getMessage() == null ? error.toString() : error.getMessage();
            html.append("<p style='color:#c62828;'><b>The AI request failed.</b></p><p>")
                    .append(Html.escape(message)).append("</p>");
            logActivity("AI request failed for \"" + finding.name() + "\": " + message);
        } else {
            html.append("<div style='white-space:pre-wrap;'>")
                    .append(Html.escape(answer).replace("\n", "<br>")).append("</div>");
            logActivity("AI reply received for \"" + finding.name() + "\".");
        }
        html.append("<hr><p style='color:#777;'>Generated by ").append(Html.escape(cfg.model()))
                .append(". AI answers can be wrong; confirm findings yourself.</p>");
        aiOutput.setText(wrapHtml(html.toString()));
        aiOutput.setCaretPosition(0);
    }

    // ---- AI tasks: review, discover, build a test request ----

    /** True if an AI provider is set up; otherwise offers to open the settings and returns false. */
    private boolean ensureAiConfigured() {
        return ensureAiConfigured(dialogParent());
    }

    /** As {@link #ensureAiConfigured()}, with its dialogs opened over {@code parent}. */
    private boolean ensureAiConfigured(Component parent) {
        if (aiSettings.isConfigured()) {
            return true;
        }
        int choice = JOptionPane.showConfirmDialog(parent,
                "No AI provider is set up yet. Open AI settings now?", "AI",
                JOptionPane.YES_NO_OPTION, JOptionPane.QUESTION_MESSAGE);
        if (choice == JOptionPane.YES_OPTION) {
            AiSettingsDialog.open(parent, aiSettings);
        }
        return false;
    }

    /**
     * The rows currently shown, in the table's order (so the scope filter and sort are respected), skipping
     * any marked a false positive, so the AI review never spends a call on a dismissed finding even when
     * "Show false positives" is on.
     */
    private List<Row> listedRows() {
        List<Row> rows = new ArrayList<>();
        for (int i = 0; i < table.getRowCount(); i++) {
            Row r = model.rowAt(table.convertRowIndexToModel(i));
            if (r != null && !r.falsePositive) {
                rows.add(r);
            }
        }
        return rows;
    }

    /** Point 1: ask the AI to triage each listed finding as likely real, likely false positive, or uncertain. */
    private void reviewListedFindings() {
        if (!ensureAiConfigured()) {
            return;
        }
        List<Row> all = listedRows();
        if (all.isEmpty()) {
            JOptionPane.showMessageDialog(dialogParent(), "No findings are listed to review.", "AI review",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        if (!aiTaskRunning.compareAndSet(false, true)) {
            JOptionPane.showMessageDialog(dialogParent(), "An AI task is already running. Wait for it to finish.",
                    "AI review", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        final int cap = Math.min(all.size(), AI_REVIEW_LIMIT);
        final List<Row> rows = new ArrayList<>(all.subList(0, cap));
        final AiSettings.Snapshot cfg = aiSettings.snapshot();
        final OwaspEdition labels = edition.get();
        detailTabs.setSelectedComponent(aiScroll);
        aiOutput.setText(wrapHtml("<p><i>Reviewing " + cap + " finding" + (cap == 1 ? "" : "s") + " with "
                + Html.escape(cfg.model()) + "&hellip; this can be slow on a local model.</i></p>"));
        aiOutput.setCaretPosition(0);
        setScanStatus("AI review: 0 of " + cap + "...");
        logActivity("AI review started: " + cap + " finding" + (cap == 1 ? "" : "s") + " sent to " + cfg.model()
                + ".");
        SwingWorker<Void, Void> reviewWorker = new SwingWorker<>() {
            final int[] counts = new int[AiTasks.Verdict.values().length];
            int errors;
            int reviewed;

            @Override
            protected Void doInBackground() {
                int done = 0;
                for (Row row : rows) {
                    if (unloaded || Thread.currentThread().isInterrupted()) {
                        break; // the extension is unloading or the user cancelled
                    }
                    AiTasks.Review review = null;
                    try {
                        review = AiTasks.review(cfg, row.finding, labels, row.host, row.url, evidence(row));
                    } catch (AiException | RuntimeException | StackOverflowError ex) {
                        if (isCancelled() || Thread.currentThread().isInterrupted()) {
                            break; // cancelled mid-request: don't count it as an error or mark the row
                        }
                        errors++;
                    }
                    done++;
                    reviewed = done;
                    if (review != null) {
                        counts[review.verdict().ordinal()]++;
                    }
                    final AiTasks.Review result = review;
                    final Row target = row;
                    final int fDone = done;
                    SwingUtilities.invokeLater(() -> {
                        if (result != null) {
                            target.aiVerdict = result.verdict().label();
                            target.aiReason = result.reason();
                        } else {
                            target.aiVerdict = "AI error";
                            target.aiReason = "The AI request failed.";
                        }
                        int idx = model.indexOf(target);
                        fireRowsChanged(idx, idx);
                        setScanStatus("AI review: " + fDone + " of " + cap + "...");
                    });
                }
                return null;
            }

            @Override
            protected void done() {
                aiTaskRunning.set(false);
                finishAiTask();
                final String fatal = reportTaskFailure(this, "AI review");
                final int errs = errors;
                final int reviewedCount = reviewed;
                final boolean cancelled = isCancelled();
                final String state = cancelled ? "cancelled" : fatal != null ? "failed" : "complete";
                SwingUtilities.invokeLater(() -> {
                    renderReviewSummary(rows, reviewedCount, cfg, counts, errs);
                    setScanStatus("AI review " + state + ": "
                            + reviewedCount + " of " + cap + " finding" + (cap == 1 ? "" : "s") + " reviewed"
                            + (errs > 0 ? " (" + errs + " failed)" : "")
                            + (fatal != null ? " (stopped: " + fatal + ")" : "") + ".");
                });
                logActivity("AI review " + (cancelled ? "cancelled" : fatal != null ? "failed" : "finished")
                        + ": reviewed " + reviewedCount + " of " + cap
                        + ", likely real " + counts[AiTasks.Verdict.LIKELY_REAL.ordinal()]
                        + ", false positive " + counts[AiTasks.Verdict.LIKELY_FALSE_POSITIVE.ordinal()]
                        + ", uncertain " + counts[AiTasks.Verdict.UNCERTAIN.ordinal()]
                        + (errs > 0 ? ", failed " + errs : "") + ".");
            }
        };
        startAiTask(reviewWorker);
        reviewWorker.execute();
    }

    private void renderReviewSummary(List<Row> rows, int reviewed, AiSettings.Snapshot cfg, int[] counts,
                                     int errors) {
        StringBuilder html = new StringBuilder();
        html.append("<h2>AI review of ").append(reviewed).append(" finding")
                .append(reviewed == 1 ? "" : "s").append("</h2><p>");
        html.append("<b>").append(AiTasks.Verdict.LIKELY_REAL.label()).append(":</b> ")
                .append(counts[AiTasks.Verdict.LIKELY_REAL.ordinal()]).append(" &nbsp; <b>")
                .append(AiTasks.Verdict.LIKELY_FALSE_POSITIVE.label()).append(":</b> ")
                .append(counts[AiTasks.Verdict.LIKELY_FALSE_POSITIVE.ordinal()]).append(" &nbsp; <b>")
                .append(AiTasks.Verdict.UNCERTAIN.label()).append(":</b> ")
                .append(counts[AiTasks.Verdict.UNCERTAIN.ordinal()]);
        if (errors > 0) {
            html.append(" &nbsp; <b>Failed:</b> ").append(errors);
        }
        html.append("</p><p>The <b>AI</b> column shows each verdict. Reasons:</p><ul>");
        for (Row r : rows) {
            if (r.aiVerdict == null) {
                continue;
            }
            html.append("<li><b>").append(Html.escape(r.aiVerdict)).append("</b> &mdash; ")
                    .append(Html.escape(r.finding.name()));
            if (r.aiReason != null && !r.aiReason.isBlank()) {
                html.append("<br><span style='color:#555;'>").append(Html.escape(r.aiReason)).append("</span>");
            }
            html.append("</li>");
        }
        html.append("</ul><hr><p style='color:#777;'>Generated by ").append(Html.escape(cfg.model()))
                .append(". AI answers can be wrong; confirm findings yourself.</p>");
        aiOutput.setText(wrapHtml(html.toString()));
        aiOutput.setCaretPosition(0);
    }

    /** Points 2 and 3: ask the AI to read captured requests for issues the checks miss, including logic flaws. */
    private void discoverFromTraffic() {
        if (!ensureAiConfigured()) {
            return;
        }
        if (webScanner == null) {
            JOptionPane.showMessageDialog(dialogParent(), "Scanning is not ready yet.", "AI find issues",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JCheckBox inScopeOnlyBox = new JCheckBox("Only requests in Burp's target scope", true);
        // Asked every run, starting from the last choice, so the number can be changed each time.
        JSpinner maxLeadsField = new JSpinner(new SpinnerNumberModel(discoverMaxLeads, 1, AiTasks.MAX_LEADS_LIMIT, 1));
        Object[] message = {
                "Send captured requests to your AI provider (local Ollama by default) to look for issues the",
                "fixed checks miss, including possible logic/access-control flaws. Up to " + AI_DISCOVER_LIMIT
                        + " requests are sent,",
                "one at a time, so this can be slow. Leads are added to the list tagged [AI] and marked tentative.",
                " ",
                labeled("Max leads to keep per request (1-" + AiTasks.MAX_LEADS_LIMIT + "):", maxLeadsField),
                "On a local model, raise Max tokens in AI settings if you allow many, so long replies aren't cut off.",
                " ",
                inScopeOnlyBox
        };
        if (JOptionPane.showConfirmDialog(dialogParent(), message, "AI: find issues in captured traffic",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.QUESTION_MESSAGE) != JOptionPane.OK_OPTION) {
            return;
        }
        try {
            maxLeadsField.commitEdit(); // a number typed but not yet committed still counts
        } catch (java.text.ParseException ex) {
            // not a whole number from 1 to the limit: the spinner keeps its last valid value
        }
        final int maxLeads = (Integer) maxLeadsField.getValue();
        discoverMaxLeads = maxLeads;
        if (!aiTaskRunning.compareAndSet(false, true)) {
            JOptionPane.showMessageDialog(dialogParent(), "An AI task is already running. Wait for it to finish.",
                    "AI find issues", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        final boolean inScopeOnly = inScopeOnlyBox.isSelected();
        setScanStatus("Reading captured traffic...");
        // capturedTraffic reads Proxy history and the Site map, so do it off the EDT (item: large projects).
        new SwingWorker<List<HttpRequestResponse>, Void>() {
            @Override
            protected List<HttpRequestResponse> doInBackground() {
                return webScanner.capturedTraffic(inScopeOnly, AI_DISCOVER_LIMIT);
            }

            @Override
            protected void done() {
                List<HttpRequestResponse> items;
                try {
                    items = get();
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    aiTaskRunning.set(false);
                    return;
                } catch (ExecutionException ex) {
                    aiTaskRunning.set(false);
                    setScanStatus(" ");
                    JOptionPane.showMessageDialog(dialogParent(), "Could not read captured traffic: "
                            + causeMessage(ex), "AI find issues", JOptionPane.ERROR_MESSAGE);
                    return;
                }
                if (items.isEmpty()) {
                    aiTaskRunning.set(false);
                    setScanStatus(" ");
                    JOptionPane.showMessageDialog(dialogParent(), "No captured traffic to review.", "AI find issues",
                            JOptionPane.INFORMATION_MESSAGE);
                    return;
                }
                runDiscovery(items, "captured request" + (items.size() == 1 ? "" : "s"), maxLeads);
            }
        }.execute();
    }

    /**
     * Analyzes specific request(s) the user picked from Burp's right-click menu (Proxy history, Repeater,
     * Site map, and so on). Called on the EDT; the AI work runs on a background thread.
     */
    public void analyzeRequests(List<HttpRequestResponse> requests) {
        if (requests == null || requests.isEmpty()) {
            return;
        }
        if (!ensureAiConfigured()) {
            return;
        }
        if (!aiTaskRunning.compareAndSet(false, true)) {
            JOptionPane.showMessageDialog(dialogParent(), "An AI task is already running. Wait for it to finish.",
                    "Analyze request with AI", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        List<HttpRequestResponse> items = requests.size() > AI_DISCOVER_LIMIT
                ? new ArrayList<>(requests.subList(0, AI_DISCOVER_LIMIT))
                : new ArrayList<>(requests);
        runDiscovery(items, "selected request" + (items.size() == 1 ? "" : "s"), AiTasks.DEFAULT_MAX_LEADS);
    }

    /**
     * Analyzes the picked request(s) AND actively tests them: the AI proposes test requests, the extension
     * SENDS them to the target, and the AI judges the responses, adding {@code [AI test]} leads. Unlike
     * {@link #analyzeRequests}, this sends real traffic, so it is scope-gated and confirmed every run.
     * Called on the EDT from the right-click menu.
     */
    public void analyzeAndTestRequests(List<HttpRequestResponse> requests) {
        if (requests == null || requests.isEmpty() || !ensureAiConfigured()) {
            return;
        }
        // Scope is enforced: only in-scope requests are tested.
        List<HttpRequestResponse> inScope = new ArrayList<>();
        for (HttpRequestResponse rr : requests) {
            if (isInScope(urlOf(rr))) {
                inScope.add(rr);
            }
        }
        if (inScope.isEmpty()) {
            JOptionPane.showMessageDialog(dialogParent(),
                    "None of the selected requests are in Burp's target scope, so nothing was tested.\n"
                            + "Add the target to scope (Target > Scope), then try again.",
                    "AI analyze & test", JOptionPane.WARNING_MESSAGE);
            return;
        }
        // Bound the run: the menu promises only the "first N", and each base request costs at least one AI
        // call, so cap the bases the same way read-only analysis does.
        if (inScope.size() > AI_DISCOVER_LIMIT) {
            inScope = new ArrayList<>(inScope.subList(0, AI_DISCOVER_LIMIT));
        }
        if (!aiTaskRunning.compareAndSet(false, true)) {
            JOptionPane.showMessageDialog(dialogParent(), "An AI task is already running. Wait for it to finish.",
                    "AI analyze & test", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        // Ask every run: how many requests may be sent (default 3, editable), and whether destructive
        // methods are allowed. The spinner lets the number be changed each time.
        JSpinner maxField = new JSpinner(new SpinnerNumberModel(3, 1, 50, 1));
        JCheckBox allowDestructive = new JCheckBox(
                "Allow non-GET/POST methods (PUT, DELETE, PATCH, and other state-changing verbs)", false);
        Set<String> hosts = new LinkedHashSet<>();
        for (HttpRequestResponse rr : inScope) {
            String h = hostOf(rr);
            if (!h.isEmpty()) {
                hosts.add(h);
            }
        }
        Object[] message = {
                "The AI will build test requests and SEND them to the target, then judge the responses.",
                "This sends REAL traffic (possible attack payloads). Only test targets you are authorized to test.",
                "Each probe stays on the picked request's method, path and host; only its query, headers and",
                "body can change, so it cannot jump to another endpoint with your session.",
                " ",
                "In scope and will be tested: " + inScope.size() + " request" + (inScope.size() == 1 ? "" : "s")
                        + " on " + (hosts.isEmpty() ? "the target host" : String.join(", ", hosts)) + ".",
                "Sent requests go through Burp and appear in Logger (not in Proxy history).",
                " ",
                labeled("Max requests to send this run:", maxField),
                allowDestructive
        };
        int choice = JOptionPane.showConfirmDialog(dialogParent(), message, "AI: analyze & test (sends traffic)",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
        if (choice != JOptionPane.OK_OPTION) {
            aiTaskRunning.set(false); // acquired above; release since the run was cancelled
            return;
        }
        int maxRequests = (Integer) maxField.getValue();
        runAnalyzeAndTest(inScope, maxRequests, allowDestructive.isSelected());
    }

    /**
     * The analyse-and-test loop, on a background thread. For each in-scope request it asks the AI for probes,
     * sends them (within the run's request budget, scope and method policy), and asks the AI to judge each
     * response. Precondition: {@link #aiTaskRunning} is already set true; this clears it when finished.
     */
    private void runAnalyzeAndTest(List<HttpRequestResponse> items, int maxRequests, boolean destructiveOk) {
        final AiSettings.Snapshot cfg = aiSettings.snapshot();
        final AtomicInteger sent = new AtomicInteger();
        final AtomicInteger found = new AtomicInteger();
        detailTabs.setSelectedComponent(aiScroll);
        aiOutput.setText(wrapHtml("<p><i>Analyzing and testing with " + Html.escape(cfg.model())
                + "&hellip; sending up to " + maxRequests + " request(s) to the target.</i></p>"));
        aiOutput.setCaretPosition(0);
        setScanStatus("AI test: starting...");
        logActivity("AI analyze & test started: up to " + maxRequests + " request(s) to the target, model "
                + cfg.model() + (destructiveOk ? ", destructive methods allowed" : "") + ".");
        SwingWorker<Void, Void> worker = new SwingWorker<>() {
            int errors;
            int skipped;

            @Override
            protected Void doInBackground() {
                int budget = maxRequests;
                for (HttpRequestResponse base : items) {
                    if (budget <= 0 || unloaded || Thread.currentThread().isInterrupted()) {
                        break;
                    }
                    List<AiTasks.Probe> probes;
                    try {
                        probes = AiTasks.proposeTests(cfg, base, budget);
                    } catch (AiException | RuntimeException | StackOverflowError ex) {
                        errors++;
                        continue;
                    }
                    for (AiTasks.Probe probe : probes) {
                        if (budget <= 0 || unloaded || Thread.currentThread().isInterrupted()) {
                            break;
                        }
                        HttpRequestResponse result = sendProbe(base, probe, destructiveOk);
                        if (result == null) {
                            skipped++;
                            continue; // out of scope, blocked method, or send failed (logged in sendProbe)
                        }
                        budget--;
                        sent.incrementAndGet();
                        SwingUtilities.invokeLater(() -> setScanStatus("AI test: sent " + sent.get()
                                + " request(s), " + found.get() + " lead(s)..."));
                        try {
                            AiTasks.TestFinding tf = AiTasks.evaluateTest(cfg, probe.purpose(), result);
                            if (tf != null) {
                                onFinding(AiTasks.toTestFinding(tf, result), hostOf(result), urlOf(result), result);
                                found.incrementAndGet();
                            }
                        } catch (AiException | RuntimeException | StackOverflowError ex) {
                            errors++;
                        }
                    }
                }
                return null;
            }

            @Override
            protected void done() {
                aiTaskRunning.set(false);
                finishAiTask();
                final String fatal = reportTaskFailure(this, "AI analyze & test");
                final boolean cancelled = isCancelled();
                final int errs = errors;
                final int skip = skipped;
                SwingUtilities.invokeLater(() -> {
                    setScanStatus("AI test " + (cancelled ? "cancelled" : fatal != null ? "failed" : "complete")
                            + ": sent " + sent.get()
                            + " request(s), " + found.get() + " lead(s)"
                            + (skip > 0 ? ", " + skip + " skipped" : "") + (errs > 0 ? ", " + errs + " failed" : "")
                            + (fatal != null ? ", stopped: " + fatal : "")
                            + ".");
                    aiOutput.setText(wrapHtml("<h2>AI analyze &amp; test</h2><p>Sent <b>" + sent.get()
                            + "</b> request(s) to the target and added <b>" + found.get() + "</b> lead(s) to the "
                            + "list" + (skip > 0 ? " (" + skip + " skipped: out of scope or blocked method)" : "")
                            + (errs > 0 ? " (" + errs + " failed)" : "") + ".</p>"
                            + "<p style='color:#777;'>Leads are tagged <code>[AI test]</code> and can be wrong; "
                            + "confirm each one. The sent requests are in Burp's Logger.</p>"));
                    aiOutput.setCaretPosition(0);
                });
                logActivity("AI analyze & test " + (cancelled ? "cancelled" : fatal != null ? "failed" : "finished")
                        + ": sent " + sent.get()
                        + ", leads " + found.get() + (skip > 0 ? ", skipped " + skip : "")
                        + (errs > 0 ? ", failed " + errs : "") + ".");
            }
        };
        startAiTask(worker);
        worker.execute();
    }

    /**
     * Builds a probe against the original request's service, enforces scope and the method policy, then sends
     * it through Burp. Returns the sent request/response, or null if it was skipped or failed.
     */
    private HttpRequestResponse sendProbe(HttpRequestResponse base, AiTasks.Probe probe, boolean destructiveOk) {
        try {
            HttpRequest original = requestOf(base);
            if (base.httpService() == null || original == null) {
                return null;
            }
            // The AI saw only redacted evidence, so restore real auth headers and query values, then make the
            // request well-formed (CRLF, terminated headers) so it doesn't hang the way the Repeater send did.
            String raw = AiTasks.ensureRequestWellFormed(AiTasks.restoreRedactedValues(probe.rawRequest(), base));
            HttpRequest request = HttpRequest.httpRequest(base.httpService(), raw);
            // The AI only ever saw redacted evidence, so a restored request's body can differ in length
            // from whatever Content-Length the AI copied from the original (for example when a password it
            // could not see stays "[redacted]"). Resync Content-Length to the real body, or the server reads
            // too many or too few bytes and the request hangs.
            request = withSyncedContentLength(request);
            // Keep the probe on the original endpoint: the AI may change query, headers and body, but not the
            // verb, the path or the Host. The AI reads the target's response first, so target-controlled text
            // could otherwise steer it to a different, dangerous path (for example POST /account/delete) that
            // carries the restored session, or to another virtual host on the same server through a changed
            // Host header. Pinning all three keeps a probe to the request the user actually picked.
            request = constrainToOriginalEndpoint(request, original);
            String url = request.url();
            if (url == null || !isInScope(url)) {
                logActivity("AI test skipped (out of scope): " + probe.purpose());
                return null;
            }
            if (!destructiveOk && !isSafeMethodByDefault(request.method())) {
                logActivity("AI test skipped (blocked " + request.method() + " method): " + probe.purpose());
                return null;
            }
            logActivity("AI test sending " + request.method() + " " + url + " \u2014 " + probe.purpose());
            return api.http().sendRequest(request);
        } catch (RuntimeException e) {
            logActivity("AI test request could not be sent: " + e.getMessage());
            return null;
        }
    }

    /**
     * Pins an AI-written probe to the endpoint of the request the user picked: the original method, the
     * original path (the AI's query string is kept, since query fuzzing is a legitimate probe) and the
     * original {@code Host} header. This stops a prompt-injected AI from turning a read into a write, from
     * jumping to an unrelated path with the restored session, or from redirecting the request to another
     * virtual host on the same server. The network destination is already fixed to {@code base.httpService()}
     * by the caller; this fixes what the server sees.
     */
    private static HttpRequest constrainToOriginalEndpoint(HttpRequest aiRequest, HttpRequest original) {
        HttpRequest r = aiRequest;
        String method = original.method();
        if (method != null && !method.isEmpty()) {
            r = r.withMethod(method);
        }
        String aiPath = r.path() == null ? "" : r.path();
        int q = aiPath.indexOf('?');
        String aiQuery = q >= 0 ? aiPath.substring(q) : "";
        String originalPath = original.path() == null ? "" : original.path();
        int oq = originalPath.indexOf('?');
        String originalPathNoQuery = oq >= 0 ? originalPath.substring(0, oq) : originalPath;
        if (!originalPathNoQuery.isEmpty()) {
            r = r.withPath(originalPathNoQuery + aiQuery);
        }
        String host = com.owasphelper.util.Http.headerValue(original.headers(), "Host");
        if (host == null || host.isBlank()) {
            host = original.httpService() != null ? original.httpService().host() : null;
        }
        if (host != null && !host.isBlank()) {
            r = r.withUpdatedHeader("Host", host.trim());
        }
        return r;
    }

    /**
     * Returns the request with {@code Content-Length} recomputed from its body, so a probe whose body the
     * AI changed (or could not un-redact) is sent with a matching length. Only touches a request that
     * carries a body or already declares a {@code Content-Length}, so a plain GET is left untouched.
     */
    private static HttpRequest withSyncedContentLength(HttpRequest request) {
        try {
            boolean hasBody = request.body() != null && request.body().length() > 0;
            if (hasBody || request.hasHeader("Content-Length")) {
                return request.withBody(request.body());
            }
        } catch (RuntimeException e) {
            // couldn't inspect or rebuild the request: send it as-is
        }
        return request;
    }

    /**
     * Methods allowed without the "destructive methods" opt-in. An allow-list, not a block-list, so unusual
     * or WebDAV methods (PUT, DELETE, PATCH, MOVE, PROPPATCH, ...) are all blocked by default, not just the
     * three named in the dialog. GET/HEAD/OPTIONS are safe; POST is included because it is how most forms
     * (login, search) are tested, and the whole run is already scope-gated and confirmed.
     */
    private static boolean isSafeMethodByDefault(String method) {
        if (method == null) {
            return false;
        }
        switch (method.toUpperCase(Locale.ROOT)) {
            case "GET":
            case "HEAD":
            case "OPTIONS":
            case "POST":
                return true;
            default:
                return false;
        }
    }

    // ---- two-user access-control check (sends traffic) ----

    /** Prompts for the second user's Cookie and Authorization header values. Kept in memory only. EDT. */
    private void openSecondUserDialog() {
        JTextArea cookie = new JTextArea(3, 34);
        cookie.setLineWrap(true);
        cookie.setWrapStyleWord(false);
        JTextField authorization = new JTextField(34);
        if (secondUser != null) {
            cookie.setText(secondUser.cookie() == null ? "" : secondUser.cookie());
            authorization.setText(secondUser.authorization() == null ? "" : secondUser.authorization());
        }
        JButton testButton = new JButton("Test session (sends 2 requests)");
        testButton.setToolTipText("Re-send one captured logged-in request with this session, and without it, "
                + "to check the session is valid before you run the whole check");
        JLabel testStatus = new JLabel(" ");
        testButton.addActionListener(e -> testSecondUserSession(
                new AccessControl.SecondUser(cookie.getText().trim(), authorization.getText().trim()), testStatus));
        Object[] message = {
                "Paste a SECOND account's session. The access check re-sends captured requests with it to see",
                "whether that user can reach the first user's data (broken access control / IDOR).",
                "It is kept in memory only (never saved) and used only when you run the check.",
                " ",
                "Cookie header value (for example \"session=...; prefs=...\"):",
                new JScrollPane(cookie),
                "Authorization header value (optional, for example \"Bearer eyJ...\"):",
                authorization,
                " ",
                testButton,
                testStatus,
        };
        int choice = JOptionPane.showConfirmDialog(dialogParent(), message, "Second user session",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (choice != JOptionPane.OK_OPTION) {
            return;
        }
        AccessControl.SecondUser candidate =
                new AccessControl.SecondUser(cookie.getText().trim(), authorization.getText().trim());
        if (candidate.isEmpty()) {
            secondUser = null;
            JOptionPane.showMessageDialog(dialogParent(), "No session entered, so the second user is cleared.",
                    "Second user session", JOptionPane.INFORMATION_MESSAGE);
        } else {
            secondUser = candidate;
            logActivity("Second user session set for the access-control check.");
        }
    }

    /**
     * Checks the entered session is valid before a whole run, by re-sending one captured, in-scope,
     * logged-in GET with the session and again with no session, and comparing (see
     * {@link AccessControl#checkSession}). Updates {@code status} with the verdict. Sends two requests, so it
     * runs off the EDT and is scope-gated like the full check.
     */
    private void testSecondUserSession(AccessControl.SecondUser candidate, JLabel status) {
        if (candidate.isEmpty()) {
            status.setText("Enter a Cookie or Authorization value first.");
            return;
        }
        if (webScanner == null) {
            status.setText("Scanning is not ready yet.");
            return;
        }
        if (!aiTaskRunning.compareAndSet(false, true)) {
            status.setText("A task is already running. Wait for it to finish.");
            return;
        }
        status.setText("Testing the session...");
        new SwingWorker<AccessControl.SessionStatus, Void>() {
            String note = "";

            @Override
            protected AccessControl.SessionStatus doInBackground() {
                HttpRequestResponse base = firstAuthenticatedReadOnly();
                if (base == null) {
                    note = "no-request";
                    return null;
                }
                HttpRequest request = requestOf(base);
                HttpRequestResponse withSession = sendModified(base, AccessControl.asSecondUser(request, candidate));
                if (withSession == null || withSession.response() == null) {
                    note = "no-response";
                    return null;
                }
                HttpRequestResponse noSession = sendModified(base, AccessControl.asNoAuth(request));
                HttpResponse noResp = noSession == null ? null : noSession.response();
                return AccessControl.checkSession(withSession.response(), noResp);
            }

            @Override
            protected void done() {
                aiTaskRunning.set(false);
                AccessControl.SessionStatus result;
                try {
                    result = get();
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    return;
                } catch (ExecutionException ex) {
                    status.setText("Test failed: " + causeMessage(ex));
                    return;
                }
                if ("no-request".equals(note)) {
                    status.setText("No in-scope logged-in request captured yet. Browse the target first.");
                } else if ("no-response".equals(note) || result == null) {
                    status.setText("Couldn't send the test request (out of scope or a network error).");
                } else if (result == AccessControl.SessionStatus.ACTIVE) {
                    status.setText("Session looks ACTIVE (logged in). Good to run.");
                } else if (result == AccessControl.SessionStatus.INVALID) {
                    status.setText("Session looks INVALID or EXPIRED (login/denied). Re-copy the cookie.");
                } else {
                    status.setText("Couldn't tell (the test page may be public). "
                            + "Browse a page that needs login, then test again.");
                }
                logActivity("Second user session test: "
                        + ("no-request".equals(note) ? "no logged-in request to test"
                        : "no-response".equals(note) || result == null ? "could not send"
                        : result.name().toLowerCase(Locale.ROOT)) + ".");
            }
        }.execute();
    }

    /** The first captured, in-scope, logged-in GET/HEAD/OPTIONS exchange, for the session test, or null. */
    private HttpRequestResponse firstAuthenticatedReadOnly() {
        for (HttpRequestResponse rr : webScanner.capturedTraffic(true, ACCESS_CHECK_LIMIT)) {
            HttpRequest request = requestOf(rr);
            if (request != null && responseOf(rr) != null && AccessControl.hasAuth(request)
                    && AccessControl.isReadOnlyMethod(methodOf(request))) {
                return rr;
            }
        }
        return null;
    }

    /**
     * Runs the access-control check over captured in-scope traffic: re-sends each authenticated request as the
     * second user (and optionally with no session) and compares the responses. Sends real traffic, so it is
     * scope-gated and confirmed. EDT.
     */
    private void accessCheckFromTraffic() {
        if (webScanner == null) {
            JOptionPane.showMessageDialog(dialogParent(), "Scanning is not ready yet.", "Access check",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        if (secondUser == null || secondUser.isEmpty()) {
            openSecondUserDialog();
            if (secondUser == null || secondUser.isEmpty()) {
                return; // still no session
            }
        }
        JCheckBox alsoNoAuthBox = new JCheckBox("Also test with no session (find missing authentication)", true);
        JCheckBox allowStateChangingBox =
                new JCheckBox("Also re-send POST and other methods (may change data)", false);
        Object[] message = {
                "Re-send captured requests that carried a session, as the second user, and compare responses.",
                "This sends REAL traffic to the target. Only test targets you are authorized to test.",
                " ",
                "Only in-scope requests that were authenticated are tested, GET/HEAD/OPTIONS unless you allow more.",
                "When the second user sees the same page, the request is also sent with no session to rule out a",
                "public page, so public pages are not reported as broken access control.",
                "Up to " + ACCESS_CHECK_LIMIT + " requests are tested; sent requests appear in Burp's Logger.",
                " ",
                alsoNoAuthBox,
                allowStateChangingBox,
        };
        if (JOptionPane.showConfirmDialog(dialogParent(), message, "Access check (sends traffic)",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) {
            return;
        }
        if (!aiTaskRunning.compareAndSet(false, true)) {
            JOptionPane.showMessageDialog(dialogParent(), "A task is already running. Wait for it to finish.",
                    "Access check", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        final boolean alsoNoAuth = alsoNoAuthBox.isSelected();
        final boolean allowStateChanging = allowStateChangingBox.isSelected();
        final AccessControl.SecondUser user = secondUser;
        setScanStatus("Reading captured traffic...");
        new SwingWorker<List<HttpRequestResponse>, Void>() {
            @Override
            protected List<HttpRequestResponse> doInBackground() {
                return webScanner.capturedTraffic(true, ACCESS_CHECK_LIMIT); // in-scope only; sending is gated too
            }

            @Override
            protected void done() {
                List<HttpRequestResponse> items;
                try {
                    items = get();
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    aiTaskRunning.set(false);
                    return;
                } catch (ExecutionException ex) {
                    aiTaskRunning.set(false);
                    setScanStatus(" ");
                    JOptionPane.showMessageDialog(dialogParent(), "Could not read captured traffic: "
                            + causeMessage(ex), "Access check", JOptionPane.ERROR_MESSAGE);
                    return;
                }
                if (items.isEmpty()) {
                    aiTaskRunning.set(false);
                    setScanStatus(" ");
                    JOptionPane.showMessageDialog(dialogParent(),
                            "No in-scope captured traffic to test. Browse the target through Burp and add it to "
                                    + "Burp's target scope first.", "Access check", JOptionPane.INFORMATION_MESSAGE);
                    return;
                }
                runAccessCheck(items, user, alsoNoAuth, allowStateChanging);
            }
        }.execute();
    }

    /**
     * The access-control loop, on a background thread. For each authenticated in-scope request it re-sends
     * the request as the second user (and optionally with no session) and turns a match into a finding.
     * Precondition: {@link #aiTaskRunning} is already true; this clears it when finished. Starts on the EDT.
     */
    private void runAccessCheck(List<HttpRequestResponse> items, AccessControl.SecondUser user,
                                boolean alsoNoAuth, boolean allowStateChanging) {
        final AtomicInteger tested = new AtomicInteger();
        final AtomicInteger found = new AtomicInteger();
        detailTabs.setSelectedComponent(aiScroll);
        aiOutput.setText(wrapHtml("<p><i>Access-control check: re-sending up to " + items.size()
                + " request(s) as a second user" + (alsoNoAuth ? " and with no session" : "") + "&hellip;</i></p>"));
        aiOutput.setCaretPosition(0);
        setScanStatus("Access check: starting...");
        logActivity("Access-control check started: up to " + items.size() + " request(s)"
                + (alsoNoAuth ? ", with the no-session test" : "")
                + (allowStateChanging ? ", state-changing methods allowed" : "") + ".");
        SwingWorker<Void, Void> worker = new SwingWorker<>() {
            int skipped;
            int errors;
            int secondUserTested;   // second-user re-sends that returned a response
            int secondUserBlocked;  // of those, how many the server refused (a sign the session is dead)

            @Override
            protected Void doInBackground() {
                for (HttpRequestResponse base : items) {
                    if (unloaded || Thread.currentThread().isInterrupted()) {
                        break;
                    }
                    HttpRequest request = requestOf(base);
                    HttpResponse original = responseOf(base);
                    if (request == null || original == null || !AccessControl.hasAuth(request)) {
                        skipped++;
                        continue; // not an authenticated request, so access control can't be tested on it
                    }
                    if (!allowStateChanging && !AccessControl.isReadOnlyMethod(methodOf(request))) {
                        skipped++;
                        continue;
                    }

                    // No-session probe. Sent when the user asked for the missing-authentication test; either
                    // way its response tells a public endpoint (served to anyone) from a protected one, which
                    // gates the second-user finding below. null until it has been sent; then TRUE/FALSE.
                    Boolean publicEndpoint = null;
                    if (alsoNoAuth) {
                        HttpRequestResponse noSessionSent = sendModified(base, AccessControl.asNoAuth(request));
                        if (noSessionSent != null && noSessionSent.response() != null) {
                            tested.incrementAndGet();
                            publicEndpoint =
                                    AccessControl.servedWithoutSession(original, noSessionSent.response());
                            // A no-session response that carries the first user's data is missing authentication.
                            report(base, original, noSessionSent, true);
                        }
                    }

                    // Second user: re-send with their session and compare.
                    HttpRequestResponse secondUserSent =
                            sendModified(base, AccessControl.asSecondUser(request, user));
                    if (secondUserSent == null || secondUserSent.response() == null) {
                        skipped++;
                    } else {
                        tested.incrementAndGet();
                        // Track whether the second user's requests are all being refused, which usually means
                        // the session is expired rather than that access control is working.
                        secondUserTested++;
                        if (AccessControl.isBlocked(secondUserSent.response(), original)) {
                            secondUserBlocked++;
                        }
                        AccessControl.Result result;
                        try {
                            result = AccessControl.assess(original, secondUserSent.response());
                        } catch (RuntimeException ex) {
                            result = AccessControl.Result.NONE;
                            errors++;
                        }
                        if (result != AccessControl.Result.NONE) {
                            // A second user seeing the same data is broken access control only if an anonymous
                            // client could NOT. Confirm the endpoint isn't simply public before reporting; send
                            // the no-session probe now if the missing-auth test above didn't already.
                            if (publicEndpoint == null) {
                                HttpRequestResponse ns = sendModified(base, AccessControl.asNoAuth(request));
                                if (ns != null && ns.response() != null) {
                                    tested.incrementAndGet();
                                    publicEndpoint = AccessControl.servedWithoutSession(original, ns.response());
                                } else {
                                    publicEndpoint = Boolean.FALSE; // can't check: don't hide a possible issue
                                }
                            }
                            if (Boolean.TRUE.equals(publicEndpoint)) {
                                logActivity("Access check: " + urlOf(base) + " is served without a session "
                                        + "(public), so the second user's matching response is not a finding.");
                            } else {
                                try {
                                    onFinding(AccessControl.finding(false, result, original,
                                                    secondUserSent.response()),
                                            hostOf(base), urlOf(base), secondUserSent);
                                    found.incrementAndGet();
                                } catch (RuntimeException ex) {
                                    errors++;
                                }
                            }
                        }
                    }

                    SwingUtilities.invokeLater(() -> setScanStatus("Access check: re-sent " + tested.get()
                            + " request(s), " + found.get() + " finding(s)..."));
                }
                return null;
            }

            /** Lists a finding when a re-sent response matched the first user's. {@code missingAuth} picks A07. */
            private void report(HttpRequestResponse base, HttpResponse original, HttpRequestResponse sent,
                                boolean missingAuth) {
                try {
                    AccessControl.Result result = AccessControl.assess(original, sent.response());
                    if (result != AccessControl.Result.NONE) {
                        onFinding(AccessControl.finding(missingAuth, result, original, sent.response()),
                                hostOf(base), urlOf(base), sent);
                        found.incrementAndGet();
                    }
                } catch (RuntimeException ex) {
                    errors++;
                }
            }

            @Override
            protected void done() {
                aiTaskRunning.set(false);
                finishAiTask();
                final String fatal = reportTaskFailure(this, "Access-control check");
                final boolean cancelled = isCancelled();
                final int t = tested.get();
                final int f = found.get();
                final int sk = skipped;
                final int er = errors;
                // Every second-user request refused usually means the session is dead, though a well-locked
                // app can also refuse everything; word it as a caution, not a verdict.
                final boolean sessionMaybeExpired = secondUserTested >= 2 && secondUserBlocked == secondUserTested;
                final String state = cancelled ? "cancelled" : fatal != null ? "failed" : "complete";
                SwingUtilities.invokeLater(() -> {
                    setScanStatus("Access check " + state + ": re-sent " + t + " request(s), " + f
                            + " finding(s)" + (sk > 0 ? ", " + sk + " skipped" : "")
                            + (er > 0 ? ", " + er + " failed" : "")
                            + (sessionMaybeExpired ? " - second user's session may be expired" : "")
                            + (fatal != null ? ", stopped: " + fatal : "") + ".");
                    String warning = sessionMaybeExpired
                            ? "<p style='color:#a00;'><b>Every request re-sent as the second user was refused "
                            + "(login or denied).</b> That is expected if the app enforces access control "
                            + "everywhere, but it can also mean the second user's session is expired, in which "
                            + "case real issues were missed. Use <b>Test session</b> in <b>Set second user "
                            + "session...</b> to check the cookie, then run again.</p>"
                            : "";
                    aiOutput.setText(wrapHtml("<h2>Access-control check</h2>" + warning + "<p>Re-sent <b>" + t
                            + "</b> request(s)" + (alsoNoAuth ? " (as a second user and with no session)" : "")
                            + " and added <b>" + f + "</b> finding(s)"
                            + (sk > 0 ? " (" + sk + " skipped: no session, blocked method, or out of scope)" : "")
                            + (er > 0 ? " (" + er + " failed)" : "") + ".</p>"
                            + "<p style='color:#777;'>Findings are tagged <code>[access check]</code>. A "
                            + "\"possible\" one needs you to compare the two responses by hand. The re-sent "
                            + "requests are in Burp's Logger.</p>"));
                    aiOutput.setCaretPosition(0);
                    if (sessionMaybeExpired) {
                        JOptionPane.showMessageDialog(dialogParent(),
                                "Every request re-sent as the second user was refused (login or denied).\n"
                                        + "This often means the second user's session is expired, so real "
                                        + "issues may have been missed.\n"
                                        + "Use Access check > Set second user session... > Test session to "
                                        + "check the cookie, then run again.\n"
                                        + "(If the app simply enforces access control everywhere, this is "
                                        + "expected and you can ignore it.)",
                                "Access check - second user session may be expired",
                                JOptionPane.WARNING_MESSAGE);
                    }
                });
                logActivity("Access-control check " + (cancelled ? "cancelled" : fatal != null ? "failed"
                        : "finished") + ": re-sent " + t + ", findings " + f
                        + (sk > 0 ? ", skipped " + sk : "") + (er > 0 ? ", failed " + er : "") + ".");
            }
        };
        startAiTask(worker);
        worker.execute();
    }

    /**
     * Sends a modified request through Burp against the original's service, enforcing scope. Returns the sent
     * request/response, or null if it was out of scope or the send failed.
     */
    private HttpRequestResponse sendModified(HttpRequestResponse base, HttpRequest modified) {
        try {
            HttpRequest request = modified;
            if (base.httpService() != null) {
                request = request.withService(base.httpService());
            }
            String url = request.url();
            if (url == null || !isInScope(url)) {
                logActivity("Access check skipped (out of scope).");
                return null;
            }
            logActivity("Access check sending " + methodOf(request) + " " + url + ".");
            return api.http().sendRequest(request);
        } catch (RuntimeException e) {
            logActivity("Access check request could not be sent: " + e.getMessage());
            return null;
        }
    }

    private static HttpRequest requestOf(HttpRequestResponse rr) {
        try {
            return rr == null ? null : rr.request();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static HttpResponse responseOf(HttpRequestResponse rr) {
        try {
            return rr == null ? null : rr.response();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String methodOf(HttpRequest request) {
        try {
            return request == null || request.method() == null ? "" : request.method();
        } catch (RuntimeException e) {
            return "";
        }
    }

    /** A label and a field on one line, for a JOptionPane message. */
    private static JPanel labeled(String label, Component field) {
        JPanel p = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.LEFT, 4, 0));
        p.add(new JLabel(label));
        p.add(field);
        return p;
    }

    /**
     * Shared AI discovery run for "find issues in captured traffic" and the right-click "analyze request",
     * keeping at most {@code maxLeads} leads from each request.
     * Precondition: {@link #aiTaskRunning} is already set true by the caller; this clears it when finished.
     * Call on the EDT.
     */
    private void runDiscovery(List<HttpRequestResponse> items, String source, int maxLeads) {
        final AiSettings.Snapshot cfg = aiSettings.snapshot();
        final AtomicInteger added = new AtomicInteger();
        final List<String> foundIssues = Collections.synchronizedList(new ArrayList<>());
        final String perRequest = "up to " + maxLeads + " lead" + (maxLeads == 1 ? "" : "s") + " per request";
        detailTabs.setSelectedComponent(aiScroll);
        aiOutput.setText(wrapHtml("<p><i>Analyzing " + items.size() + " " + source + " with "
                + Html.escape(cfg.model()) + ", keeping " + perRequest + "&hellip;</i></p>"));
        aiOutput.setCaretPosition(0);
        setScanStatus("AI analysis: 0 of " + items.size() + "...");
        logActivity("AI analysis started: " + items.size() + " " + source + " sent to " + cfg.model() + ", "
                + perRequest + ".");
        SwingWorker<Void, Void> discoveryWorker = new SwingWorker<>() {
            int errors;

            @Override
            protected Void doInBackground() {
                int done = 0;
                for (HttpRequestResponse rr : items) {
                    if (unloaded || Thread.currentThread().isInterrupted()) {
                        break; // the extension is unloading or the user cancelled
                    }
                    try {
                        for (AiTasks.Lead lead : AiTasks.discover(cfg, rr, maxLeads)) {
                            OwaspFinding finding = AiTasks.toFinding(lead, rr);
                            onFinding(finding, hostOf(rr), urlOf(rr), rr);
                            foundIssues.add(finding.name());
                            added.incrementAndGet();
                        }
                    } catch (AiException | RuntimeException | StackOverflowError ex) {
                        errors++;
                    }
                    done++;
                    final int fDone = done;
                    SwingUtilities.invokeLater(() -> setScanStatus("AI analysis: " + fDone + " of " + items.size()
                            + "...  leads: " + added.get()));
                }
                return null;
            }

            @Override
            protected void done() {
                aiTaskRunning.set(false);
                finishAiTask();
                final String fatal = reportTaskFailure(this, "AI analysis");
                final int errs = errors;
                final boolean cancelled = isCancelled();
                final String state = cancelled ? "cancelled" : fatal != null ? "failed" : "complete";
                SwingUtilities.invokeLater(() -> {
                    renderDiscoverySummary(items.size(), source, foundIssues, errs);
                    setScanStatus("AI analysis " + state + ": "
                            + added.get() + " lead" + (added.get() == 1 ? "" : "s") + " added"
                            + (fatal != null ? " (stopped: " + fatal + ")" : "") + ".");
                });
                logActivity("AI analysis " + (cancelled ? "cancelled" : fatal != null ? "failed" : "finished") + ": "
                        + added.get() + " lead" + (added.get() == 1 ? "" : "s")
                        + " added" + (errs > 0 ? ", " + errs + " failed" : "") + ".");
            }
        };
        startAiTask(discoveryWorker);
        discoveryWorker.execute();
    }

    private void renderDiscoverySummary(int count, String source, List<String> issues, int errors) {
        StringBuilder html = new StringBuilder();
        html.append("<h2>AI analysis</h2><p>Reviewed ").append(count).append(' ').append(Html.escape(source))
                .append(" and added <b>").append(issues.size()).append("</b> lead")
                .append(issues.size() == 1 ? "" : "s").append(" to the list")
                .append(errors > 0 ? " (" + errors + " failed)" : "").append(".</p>");
        if (!issues.isEmpty()) {
            html.append("<ul>");
            int shown = 0;
            synchronized (issues) {
                for (String name : issues) {
                    if (shown++ >= 30) {
                        html.append("<li>&hellip;</li>");
                        break;
                    }
                    html.append("<li>").append(Html.escape(name)).append("</li>");
                }
            }
            html.append("</ul>");
        }
        html.append("<p style='color:#777;'>Leads are tagged <code>[AI]</code> and are tentative; confirm each "
                + "one yourself. Each lead quotes the request or response text it rests on, highlighted in the "
                + "viewers. Leads without such a quote, leads about what the built-in checks already report "
                + "(security headers, HSTS, cookie flags, CORS, version banners) and \"nothing found\" notes "
                + "are left out. Use <b>AI: build a test request</b> on a lead to get a request for "
                + "Repeater.</p>");
        aiOutput.setText(wrapHtml(html.toString()));
        aiOutput.setCaretPosition(0);
    }

    /** Point 4: ask the AI to build a raw HTTP request that would confirm the selected finding. */
    private void buildTestRequest(Row row) {
        if (row == null || !ensureAiConfigured()) {
            return;
        }
        if (!hasEvidence(row)) {
            JOptionPane.showMessageDialog(dialogParent(), "This finding has no saved request to base a test on.",
                    "AI test request", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        final Row target = row;
        final OwaspFinding finding = row.finding;
        final String host = row.host;
        final String url = row.url;
        final OwaspEdition labels = edition.get();
        final AiSettings.Snapshot cfg = aiSettings.snapshot();
        detailTabs.setSelectedComponent(aiScroll);
        aiOutput.setText(wrapHtml("<h2>" + Html.escape(finding.name()) + "</h2><p><i>Building a test request with "
                + Html.escape(cfg.model()) + "&hellip;</i></p>"));
        aiOutput.setCaretPosition(0);
        logActivity("AI build test request for \"" + finding.name() + "\" (sent to " + cfg.model() + ").");
        new SwingWorker<String, Void>() {
            @Override
            protected String doInBackground() throws AiException {
                // Read a restored row's evidence off the EDT (it may live in the project file).
                HttpRequestResponse ev = evidence(target);
                if (ev == null || ev.request() == null) {
                    throw new AiException("This finding has no saved request to base a test on.");
                }
                return AiTasks.testRequest(cfg, finding, labels, host, url, ev);
            }

            @Override
            protected void done() {
                try {
                    String request = get();
                    target.aiTestRequest = request;
                    String html = "<h2>" + Html.escape(finding.name()) + "</h2>"
                            + "<p>Suggested request to confirm this finding. Right-click the finding and choose "
                            + "<b>Send AI test request to Repeater</b> to open it there.</p>"
                            + "<pre style='white-space:pre-wrap; background:#f3f3f3; padding:6px;'>"
                            + Html.escape(request) + "</pre>"
                            + "<p style='color:#777;'>Any <code>[redacted]</code> <code>Cookie</code> or "
                            + "<code>Authorization</code> header, and any <code>[redacted]</code> query-string "
                            + "value, is restored from the original request when you send it. The body can still "
                            + "be redacted or truncated, so check it first.</p>"
                            + "<hr><p style='color:#777;'>Generated by " + Html.escape(cfg.model())
                            + ". Review it before sending, and only test targets you are authorized to test.</p>";
                    aiOutput.setText(wrapHtml(html));
                    aiOutput.setCaretPosition(0);
                    logActivity("AI test request ready for \"" + finding.name() + "\".");
                } catch (CancellationException ignored) {
                    // superseded
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException e) {
                    Throwable cause = e.getCause();
                    String msg = cause == null ? e.toString()
                            : (cause.getMessage() == null ? cause.toString() : cause.getMessage());
                    aiOutput.setText(wrapHtml("<h2>" + Html.escape(finding.name())
                            + "</h2><p style='color:#c62828;'><b>Could not build a test request.</b></p><p>"
                            + Html.escape(msg) + "</p>"));
                    aiOutput.setCaretPosition(0);
                    logActivity("AI test request failed for \"" + finding.name() + "\": " + msg);
                }
            }
        }.execute();
    }

    /** Point 4: send the request the AI built for a finding to Burp's Repeater. */
    private void sendAiTestRequest(Row row) {
        if (row == null || row.aiTestRequest == null || row.aiTestRequest.isBlank()) {
            JOptionPane.showMessageDialog(dialogParent(), "Build a test request first (AI: build a test request).",
                    "Send AI test request", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        final Row target = row;
        // A restored row's evidence may be read from the project, so load it off the EDT, then build and
        // send on the EDT in done().
        new SwingWorker<HttpRequestResponse, Void>() {
            @Override
            protected HttpRequestResponse doInBackground() {
                return evidence(target);
            }

            @Override
            protected void done() {
                HttpRequestResponse ev;
                try {
                    ev = get();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                } catch (ExecutionException | CancellationException e) {
                    ev = null;
                }
                if (ev == null || ev.httpService() == null) {
                    JOptionPane.showMessageDialog(dialogParent(),
                            "No target service is known for this finding, so the request can't be sent.",
                            "Send AI test request", JOptionPane.INFORMATION_MESSAGE);
                    return;
                }
                try {
                    // The AI only saw redacted evidence, so its request carries "[redacted]" for Cookie,
                    // Authorization, sensitive query values and similar. Put the real values back, or the test
                    // runs unauthenticated. ensureRequestWellFormed guarantees the blank line that ends the
                    // headers, so Repeater doesn't hang waiting for more and return "408 Request Timeout".
                    String raw = AiTasks.ensureRequestWellFormed(
                            AiTasks.restoreRedactedValues(target.aiTestRequest, ev));
                    HttpRequest request = HttpRequest.httpRequest(ev.httpService(), raw);
                    String name = target.finding.name();
                    if (name.length() > REPEATER_TAB_NAME_LIMIT - 4) {
                        name = name.substring(0, REPEATER_TAB_NAME_LIMIT - 7) + "...";
                    }
                    api.repeater().sendToRepeater(request, "AI " + name);
                    logActivity("Sent AI test request to Repeater for \"" + target.finding.name() + "\".");
                } catch (RuntimeException e) {
                    JOptionPane.showMessageDialog(dialogParent(), "Could not build the request to send: "
                            + e.getMessage(), "Send AI test request", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private static String causeMessage(ExecutionException ex) {
        Throwable cause = ex.getCause();
        if (cause == null) {
            return ex.toString();
        }
        return cause.getMessage() == null ? cause.toString() : cause.getMessage();
    }

    /**
     * Surfaces a throwable that ended a background AI task without being caught per item, so a crash can't
     * leave the status line reporting success. Logs it and returns a short message, or null when the task
     * finished normally or was cancelled. Call from the worker's own {@code done()}, passing the worker.
     */
    private String reportTaskFailure(SwingWorker<Void, Void> worker, String taskName) {
        try {
            worker.get();
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (CancellationException e) {
            return null; // the user cancelled; the loops already stopped between items
        } catch (ExecutionException e) {
            String message = causeMessage(e);
            logActivity(taskName + " stopped unexpectedly: " + message);
            return message;
        }
    }

    /** Risk order for the Severity column: High, Medium, Low, Information, then anything else. */
    private static int severityRank(String severityName) {
        if (severityName == null) {
            return 4;
        }
        switch (severityName) {
            case "HIGH":
                return 0;
            case "MEDIUM":
                return 1;
            case "LOW":
                return 2;
            case "INFORMATION":
                return 3;
            default:
                return 4;
        }
    }

    /**
     * Stops in-flight AI work when the extension unloads. Called from an unloading handler; cancels the
     * single "Ask AI" worker and sets a flag the review/discovery loops check between items.
     */
    public void shutdown() {
        unloaded = true;
        SwingWorker<String, Void> worker = aiWorker;
        if (worker != null) {
            worker.cancel(true);
        }
        SwingWorker<?, ?> task = aiTaskWorker;
        if (task != null) {
            task.cancel(true);
        }
        chatPanel.shutdown();
        scopePanel.shutdown();
        requestChatPanel.shutdown();
        // Burp removes its own tabs on unload, but not a window the extension opened.
        scopeWindow.dispose();
        chatWindow.dispose();
    }

    private static String hostOf(HttpRequestResponse rr) {
        try {
            return rr.httpService() != null ? rr.httpService().host() : "";
        } catch (RuntimeException e) {
            return "";
        }
    }

    private static String urlOf(HttpRequestResponse rr) {
        try {
            return rr.request() != null && rr.request().url() != null ? rr.request().url() : "";
        } catch (RuntimeException e) {
            return "";
        }
    }

    // ---- export ----

    private void export() {
        List<ReportEntry> entries = listedEntries();
        Component parent = dialogParent();
        if (entries.isEmpty()) {
            JOptionPane.showMessageDialog(parent, "There are no findings to export.", EXPORT_TITLE,
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export OWASP Top 10 findings");
        chooser.setAcceptAllFileFilterUsed(false);
        Map<FileFilter, ReportFormat> formats = new LinkedHashMap<>();
        for (ReportFormat f : ReportFormat.values()) {
            FileNameExtensionFilter filter =
                    new FileNameExtensionFilter(f.description() + " (*." + f.extension() + ")", f.extension());
            formats.put(filter, f);
            chooser.addChoosableFileFilter(filter);
        }
        chooser.setFileFilter(formats.keySet().iterator().next());
        // No extension yet: the chosen file type adds one, unless the user types their own.
        chooser.setSelectedFile(new File("owasp-top10-findings-" + LocalDate.now()));
        if (chooser.showSaveDialog(parent) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        ReportFormat format = ReportFormat.forFileName(file.getName());
        if (format == null) {
            format = formats.getOrDefault(chooser.getFileFilter(), ReportFormat.HTML);
            file = new File(file.getPath() + "." + format.extension());
        }
        if (file.exists() && JOptionPane.showConfirmDialog(parent, file.getName() + " already exists. Replace it?",
                EXPORT_TITLE, JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.YES_OPTION) {
            return;
        }
        writeReport(file, format, entries, edition.get(), inScopeOnly ? "In-scope findings only" : "All websites",
                parent);
    }

    /** Writes the report on a background thread, so a slow disk can't freeze Burp. */
    private static void writeReport(File file, ReportFormat format, List<ReportEntry> entries, OwaspEdition labels,
                                    String shown, Component parent) {
        new SwingWorker<Void, Void>() {
            @Override
            protected Void doInBackground() throws IOException {
                String report = ReportWriter.write(format, entries, labels, shown, OffsetDateTime.now());
                Files.writeString(file.toPath(), report, StandardCharsets.UTF_8);
                return null;
            }

            @Override
            protected void done() {
                try {
                    get();
                    JOptionPane.showMessageDialog(parent, "Exported " + entries.size()
                                    + (entries.size() == 1 ? " finding to " : " findings to ") + file.getPath(),
                            EXPORT_TITLE, JOptionPane.INFORMATION_MESSAGE);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException e) {
                    JOptionPane.showMessageDialog(parent, "Could not export the findings: " + e.getCause().getMessage(),
                            EXPORT_TITLE, JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    /**
     * The findings currently listed, in the table's order, so an export matches what the user sees, but
     * never the ones marked a false positive, so a dismissed finding stays out of every report even if it
     * is being shown.
     */
    private List<ReportEntry> listedEntries() {
        List<ReportEntry> entries = new ArrayList<>();
        for (int i = 0; i < table.getRowCount(); i++) {
            Row r = model.rowAt(table.convertRowIndexToModel(i));
            if (r != null && !r.falsePositive) {
                entries.add(new ReportEntry(r.finding, r.host, r.url, r.firstSeen));
            }
        }
        return entries;
    }

    /** Burp's main window, so dialogs open on the right monitor. */
    private Component dialogParent() {
        try {
            return api.userInterface().swingUtils().suiteFrame();
        } catch (RuntimeException e) {
            return root;
        }
    }

    // ---- summary ----

    /** Summarises the rows currently shown, so the counts always match the table. */
    private void updateSummary() {
        int total = model.getRowCount();
        if (total == 0) {
            summary.setText(NO_FINDINGS);
            return;
        }
        int shown = sorter.getViewRowCount();
        int fpCount = 0;
        for (Row r : model.rows()) {
            if (r.falsePositive) {
                fpCount++;
            }
        }
        int active = total - fpCount;
        String fpNote = fpCount == 0 ? ""
                : " (" + fpCount + (showFalsePositives ? " shown as" : "") + " false positive"
                        + (fpCount == 1 ? "" : "s") + (showFalsePositives ? "" : ", hidden") + ")";
        StringBuilder sb = new StringBuilder();
        if (inScopeOnly) {
            sb.append("In-scope findings: ").append(shown).append(" of ").append(active).append(fpNote);
            if (shown == 0) {
                summary.setText(sb.append(". None of them are on URLs in Burp's target scope.").toString());
                return;
            }
        } else {
            sb.append("Total findings: ").append(active).append(fpNote);
        }

        OwaspEdition labels = edition.get();
        Map<String, Integer> byCategory = new TreeMap<>();
        for (int i = 0; i < shown; i++) {
            Row r = model.rowAt(sorter.convertRowIndexToModel(i));
            if (r != null) {
                byCategory.merge(r.finding.category().code(labels), 1, Integer::sum);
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

    /**
     * Sends a raw request the AI wrote in the chat to Repeater. Loads the finding's evidence off the EDT to
     * recover the target service and to restore the real {@code Cookie}/{@code Authorization} headers and
     * query-string values the AI only saw redacted, and ensures the request is well-formed so Repeater doesn't
     * hang on a missing blank line. Mirrors {@link #sendAiTestRequest(Row)}. Any error is shown over
     * {@code parent}, the window the request was sent from.
     */
    private void sendChatRequestToRepeater(Supplier<HttpRequestResponse> loader, String rawRequest, String tabName,
                                           Component parent) {
        if (rawRequest == null || rawRequest.isBlank()) {
            return;
        }
        new SwingWorker<HttpRequestResponse, Void>() {
            @Override
            protected HttpRequestResponse doInBackground() {
                return loader == null ? null : loader.get();
            }

            @Override
            protected void done() {
                HttpRequestResponse ev;
                try {
                    ev = get();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                } catch (ExecutionException | CancellationException e) {
                    ev = null;
                }
                if (ev == null || ev.httpService() == null) {
                    JOptionPane.showMessageDialog(parent,
                            "No target service is known for this finding, so the request can't be sent.",
                            "Send request to Repeater", JOptionPane.INFORMATION_MESSAGE);
                    return;
                }
                try {
                    String raw = AiTasks.ensureRequestWellFormed(AiTasks.restoreRedactedValues(rawRequest, ev));
                    HttpRequest request = HttpRequest.httpRequest(ev.httpService(), raw);
                    String name = tabName == null || tabName.isBlank() ? "chat" : tabName;
                    if (name.length() > REPEATER_TAB_NAME_LIMIT - 4) {
                        name = name.substring(0, REPEATER_TAB_NAME_LIMIT - 7) + "...";
                    }
                    api.repeater().sendToRepeater(request, "AI " + name);
                    logActivity("Sent AI chat request to Repeater"
                            + (tabName == null || tabName.isBlank() ? "" : " for \"" + tabName + "\"") + ".");
                } catch (RuntimeException e) {
                    JOptionPane.showMessageDialog(parent,
                            "Could not build the request to send: " + e.getMessage(),
                            "Send request to Repeater", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    /**
     * Bridges the AI Scope page to the dashboard's AI settings, analysis orchestration and Activity log. Its
     * dialogs open over the AI Scope window.
     */
    private final class ScopeHost implements ScopePanel.Host {
        @Override
        public boolean ensureAiConfigured() {
            return DashboardTab.this.ensureAiConfigured(scopeDialogParent());
        }

        @Override
        public AiSettings.Snapshot aiSnapshot() {
            return aiSettings.snapshot();
        }

        @Override
        public void logActivity(String message) {
            DashboardTab.this.logActivity(message);
        }

        @Override
        public Component dialogParent() {
            return scopeDialogParent();
        }

        @Override
        public void analyzeScope() {
            DashboardTab.this.analyzeScope();
        }

        @Override
        public void cancelAnalysis() {
            cancelAiTask();
        }

        @Override
        public void persistScope(String report, String summary, List<ChatMessage> chat) {
            store.saveScope(report, summary, chat);
        }

        @Override
        public HttpRequestResponse evidenceForEndpoint(String label) {
            return scopeRepresentatives.get(label);
        }

        @Override
        public void sendScopeRequestToRepeater(Supplier<HttpRequestResponse> loader, String rawRequest,
                                               String tabName) {
            sendChatRequestToRepeater(loader, rawRequest, tabName, scopeDialogParent());
        }
    }

    /** Bridges the AI Chat tab to the dashboard's AI settings, project store, Repeater and Activity log. */
    private final class ChatHost implements ChatPanel.Host {
        @Override
        public boolean ensureAiConfigured() {
            return DashboardTab.this.ensureAiConfigured();
        }

        @Override
        public AiSettings.Snapshot aiSnapshot() {
            return aiSettings.snapshot();
        }

        @Override
        public void logActivity(String message) {
            DashboardTab.this.logActivity(message);
        }

        @Override
        public void persistChat(String rowId, ChatSession session) {
            store.saveChat(rowId, session == null ? null : session.turns());
        }

        @Override
        public List<ChatMessage> loadPersistedChat(String rowId) {
            return store.loadChat(rowId);
        }

        @Override
        public void sendChatRequestToRepeater(Supplier<HttpRequestResponse> evidenceLoader, String rawRequest,
                                              String tabName) {
            DashboardTab.this.sendChatRequestToRepeater(evidenceLoader, rawRequest, tabName,
                    DashboardTab.this.dialogParent());
        }

        @Override
        public Component dialogParent() {
            return DashboardTab.this.dialogParent();
        }
    }

    /**
     * Bridges the standalone "Send to AI chat" conversation (its own window) to the dashboard's AI settings,
     * Repeater and Activity log. Unlike {@link ChatHost}, it does <b>not</b> persist: this chat is about an
     * ad-hoc request, not a saved finding, so there is no row to key it under. Its dialogs open over the chat
     * window.
     */
    private final class RequestChatHost implements ChatPanel.Host {
        @Override
        public boolean ensureAiConfigured() {
            return DashboardTab.this.ensureAiConfigured(chatDialogParent());
        }

        @Override
        public AiSettings.Snapshot aiSnapshot() {
            return aiSettings.snapshot();
        }

        @Override
        public void logActivity(String message) {
            DashboardTab.this.logActivity(message);
        }

        @Override
        public void persistChat(String rowId, ChatSession session) {
            // Ad-hoc request chats are memory-only; nothing is written to the project.
        }

        @Override
        public List<ChatMessage> loadPersistedChat(String rowId) {
            return List.of();
        }

        @Override
        public void sendChatRequestToRepeater(Supplier<HttpRequestResponse> evidenceLoader, String rawRequest,
                                              String tabName) {
            DashboardTab.this.sendChatRequestToRepeater(evidenceLoader, rawRequest, tabName, chatDialogParent());
        }

        @Override
        public Component dialogParent() {
            return chatDialogParent();
        }
    }

    /** The AI Chat window while it is open, so its dialogs appear over it; otherwise Burp's main window. EDT. */
    private Component chatDialogParent() {
        Window open = chatWindow.openWindow();
        return open != null ? open : dialogParent();
    }

    /**
     * Opens the standalone AI Chat window on a request the user picked from Burp's right-click menu ("Send to
     * AI chat"), seeded with that request and its response as the conversation's context. Read-only: the chat
     * never sends traffic to the target. The conversation is ad-hoc and not saved in the project. Called on
     * the EDT; the first selected request is used, since a chat is one conversation about one request.
     */
    public void sendRequestsToChat(List<HttpRequestResponse> requests) {
        if (requests == null || requests.isEmpty()) {
            return;
        }
        HttpRequestResponse picked = null;
        for (HttpRequestResponse rr : requests) {
            if (requestOf(rr) != null) {
                picked = rr;
                break;
            }
        }
        if (picked == null) {
            JOptionPane.showMessageDialog(dialogParent(), "The selected item has no request to send to chat.",
                    "Send to AI chat", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        final HttpRequestResponse rr = picked;
        ChatSession session = new ChatSession();
        session.markLoadedFromProject(); // ad-hoc: there is nothing saved to load, so the chat is ready at once
        requestChatPanel.showRequest(requestLabel(rr), urlOf(rr), edition.get(), session, () -> rr);
        chatWindow.show();
        logActivity("Sent a request to AI chat: " + requestLabel(rr) + ".");
    }

    /** A short "METHOD /path" label for a request, for the chat window header and the Activity log. */
    private static String requestLabel(HttpRequestResponse rr) {
        HttpRequest request = requestOf(rr);
        if (request == null) {
            return "request";
        }
        String method = methodOf(request);
        String path;
        try {
            path = request.path() == null ? "" : request.path();
        } catch (RuntimeException e) {
            path = "";
        }
        String label = (method + " " + path).strip();
        if (label.isEmpty()) {
            label = urlOf(rr);
        }
        return label.length() > 60 ? label.substring(0, 59) + "\u2026" : label;
    }

    private static final class Row {
        /** The row's id in the Burp project, see {@link FindingStore}. */
        final String id;
        final OffsetDateTime firstSeen;
        final String host;
        /** The sighting the row shows. These can switch to an in-scope sighting, see {@link #onFinding}. */
        OwaspFinding finding;
        String url;
        /** The request and response the finding was seen in, normally stored in a temp file; may be null. */
        HttpRequestResponse evidence;
        /**
         * True for a restored row whose request and response are only in the project file. {@link #evidence}
         * is null then, and the dashboard reads them from the project when it needs them.
         */
        boolean evidenceInProject;
        /** Burp's scope result for {@link #url}; null until checked, and again after a scope change. */
        Boolean inScope;
        /** True when the user marked this finding a false positive; then it is hidden unless shown. */
        boolean falsePositive;
        /** The note and time of the false-positive mark, for the advisory; null when not marked. */
        String fpReason;
        OffsetDateTime fpMarkedAt;
        /** The AI triage verdict and reason from "Review listed findings"; in memory only, not saved. */
        String aiVerdict;
        String aiReason;
        /** The last raw request the AI built for this finding, for "Send AI test request to Repeater". */
        String aiTestRequest;
        /** This finding's AI Chat conversation; created on first use, saved in the Burp project. */
        ChatSession chatSession;

        Row(String id, OffsetDateTime firstSeen, OwaspFinding finding, String host, String url,
            HttpRequestResponse evidence) {
            this.id = id;
            this.firstSeen = firstSeen;
            this.finding = finding;
            this.host = host;
            this.url = url;
            this.evidence = evidence;
        }
    }

    @SuppressWarnings("serial") // UI model is never serialized
    private static final class FindingTableModel extends AbstractTableModel {
        private final String[] columns = {"Time", "Severity", "AI", "OWASP", "Issue", "Host", "URL"};
        private final List<Row> data = new ArrayList<>();
        private final transient Supplier<OwaspEdition> edition;

        FindingTableModel(Supplier<OwaspEdition> edition) {
            this.edition = edition;
        }

        void add(Row r) {
            data.add(r);
            int i = data.size() - 1;
            fireTableRowsInserted(i, i);
        }

        void addAll(List<Row> rows) {
            if (rows.isEmpty()) {
                return;
            }
            int first = data.size();
            data.addAll(rows);
            fireTableRowsInserted(first, data.size() - 1);
        }

        int indexOf(Row r) {
            return data.indexOf(r);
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
                    return row.firstSeen.format(TIME_FMT);
                case 1:
                    return row.finding.severity().name();
                case 2:
                    return row.aiVerdict == null ? "" : row.aiVerdict;
                case 3:
                    return row.finding.category().code(edition.get());
                case 4:
                    return row.finding.name();
                case 5:
                    return row.host;
                case 6:
                    return row.url;
                default:
                    return "";
            }
        }
    }
}
