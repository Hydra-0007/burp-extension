package com.owasphelper.ui;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Adds an "Analyze request with AI" item to Burp's right-click menu wherever a request is shown (Proxy
 * history, Repeater, Target site map, Logger, and so on). Clicking it hands the selected request(s) to the
 * dashboard's AI analysis, which looks for issues the fixed checks miss and lists any as {@code [AI]} leads.
 *
 * <p>Registered with {@code userInterface().registerContextMenuItemsProvider(...)}. The menu item only
 * appears when the menu is over at least one request.</p>
 */
public final class AiContextMenu implements ContextMenuItemsProvider {

    /** Receives the request(s) the user chose, for AI analysis (read-only) or active testing. */
    public interface Analyzer {
        void analyze(List<HttpRequestResponse> requests);
    }

    private final Analyzer analyzer;
    private final Analyzer tester;
    private final Analyzer chatSender;

    /**
     * @param analyzer   read-only analysis of the picked request(s); sends nothing to the target
     * @param tester     active analyse-and-test; sends AI-built requests to the target (scope-gated, confirmed)
     * @param chatSender opens the picked request in a standalone AI chat (read-only); sends nothing
     */
    public AiContextMenu(Analyzer analyzer, Analyzer tester, Analyzer chatSender) {
        this.analyzer = analyzer;
        this.tester = tester;
        this.chatSender = chatSender;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> requests = selectedRequests(event);
        if (requests.isEmpty()) {
            return List.of();
        }
        int limit = DashboardTab.AI_DISCOVER_LIMIT;
        String countLabel;
        if (requests.size() == 1) {
            countLabel = "request";
        } else if (requests.size() <= limit) {
            countLabel = requests.size() + " requests";
        } else {
            // Only the first `limit` are actually used; say so instead of over-promising.
            countLabel = "first " + limit + " of " + requests.size() + " requests";
        }

        // 1. Read-only analysis (the existing item; sends nothing to the target).
        JMenuItem analyze = new JMenuItem("Analyze " + countLabel + " with AI");
        analyze.setToolTipText("Send the request(s) to your AI provider to look for issues. Sends nothing to the "
                + "target (OWASP Top 10 Helper).");
        analyze.addActionListener(e -> analyzer.analyze(requests));

        // 2. Active analyse-and-test (new): the AI builds test requests and the extension SENDS them.
        JMenuItem test = new JMenuItem("Analyze & test " + countLabel + " with AI (sends traffic)");
        test.setToolTipText("The AI builds test requests and SENDS them to the target (in-scope only, with "
                + "confirmation), then reports what it finds (OWASP Top 10 Helper).");
        test.addActionListener(e -> tester.analyze(requests));

        // 3. Send the request into a standalone AI chat window to discuss it. Read-only; sends nothing.
        JMenuItem chat = new JMenuItem("Send " + (requests.size() == 1 ? "request" : "first request")
                + " to AI chat");
        chat.setToolTipText("Open the request in an AI chat window to discuss it with your AI provider. "
                + "Read-only: sends nothing to the target (OWASP Top 10 Helper).");
        chat.addActionListener(e -> chatSender.analyze(requests));

        return List.of(analyze, test, chat);
    }

    /**
     * The request(s) the menu is over: the selected rows (Proxy history, Site map), or the single message in
     * an open editor (Repeater, Proxy intercept). Entries without a request are skipped.
     */
    static List<HttpRequestResponse> selectedRequests(ContextMenuEvent event) {
        List<HttpRequestResponse> out = new ArrayList<>();
        if (event == null) {
            return out;
        }
        List<HttpRequestResponse> selected = event.selectedRequestResponses();
        if (selected != null && !selected.isEmpty()) {
            for (HttpRequestResponse rr : selected) {
                if (hasRequest(rr)) {
                    out.add(rr);
                }
            }
            return out;
        }
        Optional<MessageEditorHttpRequestResponse> editor = event.messageEditorRequestResponse();
        if (editor.isPresent() && hasRequest(editor.get().requestResponse())) {
            out.add(editor.get().requestResponse());
        }
        return out;
    }

    private static boolean hasRequest(HttpRequestResponse rr) {
        try {
            return rr != null && rr.request() != null;
        } catch (RuntimeException e) {
            return false;
        }
    }
}
