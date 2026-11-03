package com.owasphelper;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.logging.Logging;
import com.owasphelper.scan.Check;
import com.owasphelper.scan.Checks;
import com.owasphelper.scan.CommunityTrafficScanner;
import com.owasphelper.scan.OwaspPassiveScanCheck;
import com.owasphelper.scan.ScanCheckRegistration;
import com.owasphelper.ai.AiSettings;
import com.owasphelper.scan.checks.ActiveReflectedXssCheck;
import com.owasphelper.settings.EditionSetting;
import com.owasphelper.ui.DashboardTab;

import java.util.List;

/**
 * Entry point. Registers checks for selected OWASP Top 10 categories and a dashboard suite tab that
 * lists findings live. Burp Pro runs the checks through its scanner; Burp Community has no scanner, so
 * there the passive checks run on Proxy and Repeater traffic instead.
 */
public class OwaspTop10Extension implements BurpExtension {

    private static final String NAME = "OWASP Top 10 Helper";

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName(NAME);
        Logging logging = api.logging();

        List<Check> checks = Checks.all();
        EditionSetting edition = new EditionSetting(api.persistence().preferences());
        AiSettings aiSettings = new AiSettings(api.persistence().preferences());

        DashboardTab dashboard = new DashboardTab(api, edition, aiSettings);
        api.userInterface().registerSuiteTab("OWASP Top 10", dashboard.getUiComponent());

        OwaspPassiveScanCheck passiveCheck = new OwaspPassiveScanCheck(checks, dashboard, logging, edition);
        BurpSuiteEdition burpEdition = burpEdition(api);
        boolean community = burpEdition == BurpSuiteEdition.COMMUNITY_EDITION;
        String scanner;
        if (community) {
            CommunityTrafficScanner.start(api, passiveCheck);
            scanner = "none in Burp Community, so the passive checks run on Proxy and Repeater traffic";
        } else {
            // Active check: only runs during an authorized Burp audit (it sends extra requests).
            ActiveReflectedXssCheck activeCheck = new ActiveReflectedXssCheck(dashboard, logging, edition);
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
                : "off. Turn it on with the 'AI...' button on the 'OWASP Top 10' tab."));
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
}
