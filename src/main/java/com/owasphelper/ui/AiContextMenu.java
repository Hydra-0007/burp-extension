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

    /** Receives the request(s) the user chose, for AI analysis. */
    public interface Analyzer {
        void analyze(List<HttpRequestResponse> requests);
    }

    private final Analyzer analyzer;

    public AiContextMenu(Analyzer analyzer) {
        this.analyzer = analyzer;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> requests = selectedRequests(event);
        if (requests.isEmpty()) {
            return List.of();
        }
        int limit = DashboardTab.AI_DISCOVER_LIMIT;
        String label;
        if (requests.size() == 1) {
            label = "Analyze request with AI";
        } else if (requests.size() <= limit) {
            label = "Analyze " + requests.size() + " requests with AI";
        } else {
            // Only the first `limit` are actually sent; say so instead of over-promising.
            label = "Analyze first " + limit + " of " + requests.size() + " requests with AI";
        }
        JMenuItem item = new JMenuItem(label);
        item.setToolTipText("Send the request(s) to your AI provider to look for issues (OWASP Top 10 Helper)");
        item.addActionListener(e -> analyzer.analyze(requests));
        return List.of(item);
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
