package com.owasphelper;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.PersistedObject;
import com.owasphelper.scan.Check;
import com.owasphelper.scan.Checks;
import com.owasphelper.scan.CommunityTrafficScanner;
import com.owasphelper.scan.CheckToggle;
import com.owasphelper.scan.OwaspPassiveScanCheck;
import com.owasphelper.scan.ScanCheckRegistration;
import com.owasphelper.scan.WebsiteScanner;
import com.owasphelper.ai.AiSettings;
import com.owasphelper.scan.checks.ActiveReflectedXssCheck;
import com.owasphelper.settings.CheckSettings;
import com.owasphelper.settings.EditionSetting;
import com.owasphelper.store.FindingStore;
import com.owasphelper.ui.AiContextMenu;
import com.owasphelper.ui.DashboardTab;

import java.util.ArrayList;
import java.util.List;

/**
 * Entry point. Registers checks for selected OWASP Top 10 categories and a dashboard suite tab that
 * lists findings live and saves them in the Burp project. Burp Pro runs the checks through its scanner;
 * Burp Community has no scanner, so there the passive checks run on Proxy and Repeater traffic instead.
 */
public class OwaspTop10Extension implements BurpExtension {

    private static final String NAME = "OWASP Top 10 Helper";

    @Override
    public void initialize(MontoyaApi api) {
        // First: Burp files the extension's project data under this name.
        api.extension().setName(NAME);
        Logging logging = api.logging();

        List<Check> checks = Checks.all();
        EditionSetting edition = new EditionSetting(api.persistence().preferences());
        AiSettings aiSettings = new AiSettings(api.persistence().preferences());
        CheckSettings checkSettings = new CheckSettings(api.persistence().preferences());
        BurpSuiteEdition burpEdition = burpEdition(api);
        boolean community = burpEdition == BurpSuiteEdition.COMMUNITY_EDITION;
        // Burp Community has no project files, and copies kept in its in-memory project would only use
        // memory, so findings are saved in Burp Pro only.
        FindingStore store = new FindingStore(community ? null : projectData(api), logging);
        api.extension().registerUnloadingHandler(store::close);

        DashboardTab dashboard = new DashboardTab(api, edition, aiSettings, store);
        // Stop any in-flight AI work when the extension unloads.
        api.extension().registerUnloadingHandler(dashboard::shutdown);
        // Before the checks are registered, so the saved findings are listed before new ones arrive.
        int restored = dashboard.restoreSavedFindings();
        api.userInterface().registerSuiteTab("OWASP Top 10", dashboard.getUiComponent());

        OwaspPassiveScanCheck passiveCheck =
                new OwaspPassiveScanCheck(checks, dashboard, logging, edition, checkSettings);
        // Keep findings the user marked a false positive out of Burp's Issues list on later scans.
        passiveCheck.setFalsePositiveFilter(dashboard::isSuppressed);

        // On-demand scanning from the dashboard buttons. "Scan captured traffic" works everywhere; the
        // crawl/active-audit button needs Burp's scanner, so it is offered in Burp Professional only.
        WebsiteScanner websiteScanner = new WebsiteScanner(api, passiveCheck, logging);
        api.extension().registerUnloadingHandler(websiteScanner::close);
        dashboard.enableScanning(websiteScanner, !community);

        // Let the user turn individual checks on or off from the dashboard. The active check is offered
        // only in Burp Professional, which has the scanner that runs it.
        List<String> configurableChecks = new ArrayList<>();
        for (Check c : checks) {
            configurableChecks.add(c.id());
        }
        if (!community) {
            configurableChecks.add(CheckToggle.ACTIVE_XSS_ID);
        }
        dashboard.enableCheckConfig(checkSettings, configurableChecks);

        // Right-click AI items in Proxy history, Repeater, Site map, and so on: read-only "Analyze request
        // with AI", and the active "Analyze & test ... (sends traffic)" which sends AI-built requests.
        api.userInterface().registerContextMenuItemsProvider(
                new AiContextMenu(dashboard::analyzeRequests, dashboard::analyzeAndTestRequests,
                        dashboard::sendRequestsToChat));

        String scanner;
        if (community) {
            CommunityTrafficScanner.start(api, passiveCheck);
            scanner = "none in Burp Community, so the passive checks run on Proxy and Repeater traffic";
        } else {
            // Active check: only runs during an authorized Burp audit (it sends extra requests).
            ActiveReflectedXssCheck activeCheck =
                    new ActiveReflectedXssCheck(dashboard, logging, edition, checkSettings);
            // Never reference Burp's scanner interfaces here: see ScanCheckRegistration for why.
            scanner = ScanCheckRegistration.register(api, passiveCheck, activeCheck);
        }

        logging.logToOutput("========================================");
        logging.logToOutput(NAME + " loaded");
        logging.logToOutput("Burp edition: " + (burpEdition == null ? "unknown" : burpEdition.displayName()));
        logging.logToOutput("Scanner API: " + scanner);
        logging.logToOutput("Findings are labelled with " + edition.get()
                + ". Change the edition in the 'OWASP Top 10' tab.");
        logging.logToOutput("AI assistant: " + (aiSettings.isEnabled()
                ? "on, using " + aiSettings.describe()
                : "off. Turn it on with the 'AI \u25be' menu on the 'OWASP Top 10' tab."));
        if (community) {
            logging.logToOutput("Saved findings: none. Burp Community has no project files, so the list starts "
                    + "empty each time the extension loads. Export a report to keep it.");
        } else if (!store.isAvailable()) {
            logging.logToOutput("Saved findings: none. Burp's project storage is unavailable, so the list starts "
                    + "empty each time the extension loads.");
        } else {
            logging.logToOutput("Saved findings: " + restored + " restored from the project. New findings are "
                    + "saved in the project as they are found.");
        }
        logging.logToOutput("On-demand scan: 'Scan captured traffic' re-checks Burp's history and site map"
                + (community
                ? "." // Community has no scanner
                : ", and 'Crawl & scan site' runs Burp's crawler and active audit."));
        logging.logToOutput("Right-click a request anywhere in Burp (Proxy history, Repeater, Site map) and "
                + "choose 'Analyze request with AI' to check a specific request with your AI provider.");
        logging.logToOutput("AI Chat: select a finding in the 'OWASP Top 10' tab and open the 'AI Chat' detail tab "
                + "to discuss it, its request and its response with your AI provider. Conversations are saved in "
                + "the Burp project" + (community ? " (not in Burp Community, which has no project storage)." : "."));
        logging.logToOutput("Passive checks: " + checks.size());
        for (Check c : checks) {
            logging.logToOutput("  - " + c.id());
        }
        if (community) {
            logging.logToOutput("Active checks: none. The reflected-xss probe needs Burp Pro's scanner.");
            logging.logToOutput("Tip: browse the target through Burp's proxy. Findings appear in the 'OWASP Top 10' tab.");
        } else {
            logging.logToOutput("Active checks: 1");
            logging.logToOutput("  - reflected-xss (benign canary; runs only during an authorized audit)");
            logging.logToOutput("Tip: enable Scan > Passive audit and add your target to scope, then browse the site. "
                    + "Run an active audit to exercise the reflected-XSS check. "
                    + "Findings appear in the Issues list and the 'OWASP Top 10' tab.");
        }
        logging.logToOutput("========================================");
    }

    /** Burp's edition, or null if this Burp can't report it. */
    private static BurpSuiteEdition burpEdition(MontoyaApi api) {
        try {
            return api.burpSuite().version().edition();
        } catch (RuntimeException | LinkageError e) {
            return null;
        }
    }

    /** The extension's data in the Burp project, or null if Burp can't provide it. */
    private static PersistedObject projectData(MontoyaApi api) {
        try {
            return api.persistence().extensionData();
        } catch (RuntimeException | LinkageError e) {
            api.logging().logToError("OWASP Top 10 Helper can't save findings in the Burp project: " + e);
            return null;
        }
    }
}
