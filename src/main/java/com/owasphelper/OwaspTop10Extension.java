package com.owasphelper;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.logging.Logging;
import com.owasphelper.scan.Check;
import com.owasphelper.scan.Checks;
import com.owasphelper.scan.OwaspPassiveScanCheck;
import com.owasphelper.scan.ScanCheckRegistration;
import com.owasphelper.scan.checks.ActiveReflectedXssCheck;
import com.owasphelper.ui.DashboardTab;

import java.util.List;

/**
 * Entry point. Registers a passive scan check covering selected OWASP Top 10 (2021)
 * categories and a dashboard suite tab that lists findings live.
 */
public class OwaspTop10Extension implements BurpExtension {

    private static final String NAME = "OWASP Top 10 Helper";

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName(NAME);
        Logging logging = api.logging();

        List<Check> checks = Checks.all();

        DashboardTab dashboard = new DashboardTab(api.scope());
        api.userInterface().registerSuiteTab("OWASP Top 10", dashboard.getUiComponent());

        OwaspPassiveScanCheck passiveCheck = new OwaspPassiveScanCheck(checks, dashboard, logging);
        // Active check: only runs during an authorized Burp audit (it sends extra requests).
        ActiveReflectedXssCheck activeCheck = new ActiveReflectedXssCheck(dashboard, logging);
        // Never reference Burp's scanner interfaces here: see ScanCheckRegistration for why.
        String scannerApi = ScanCheckRegistration.register(api, passiveCheck, activeCheck);

        String edition = "Burp Suite";
        boolean professional = false;
        try {
            var version = api.burpSuite().version();
            edition = version.edition().displayName();
            professional = version.edition() == BurpSuiteEdition.PROFESSIONAL;
        } catch (RuntimeException | LinkageError ignored) {
            // version lookup is best-effort for the banner only; never let it break loading
        }

        logging.logToOutput("========================================");
        logging.logToOutput(NAME + " loaded");
        logging.logToOutput("Edition: " + edition);
        logging.logToOutput("Scanner API: " + scannerApi);
        logging.logToOutput("OWASP Top 10 (2021) passive checks: " + checks.size());
        for (Check c : checks) {
            logging.logToOutput("  - " + c.id());
        }
        logging.logToOutput("Active checks: 1");
        logging.logToOutput("  - A03-reflected-xss (benign canary; runs only during an authorized audit)");
        if (!professional) {
            logging.logToOutput("NOTE: automated scanning requires Burp Suite Professional. "
                    + "On Community, scan checks are not invoked automatically.");
        }
        logging.logToOutput("Tip: enable Scan > Passive audit and add your target to scope, then browse the site. "
                + "Run an active audit to exercise the reflected-XSS check. "
                + "Findings appear in the Issues list and the 'OWASP Top 10' tab.");
        logging.logToOutput("========================================");
    }
}
