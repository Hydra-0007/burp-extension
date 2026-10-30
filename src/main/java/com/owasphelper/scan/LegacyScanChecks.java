package com.owasphelper.scan;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.ScanCheck;
import burp.api.montoya.scanner.Scanner;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.owasphelper.scan.checks.ActiveReflectedXssCheck;

/**
 * The older {@code ScanCheck} API, used only on Burp versions before 2025.6, which lack the newer one.
 * See {@link ScanCheckRegistration}.
 */
@SuppressWarnings("deprecation") // deliberate: before Burp 2025.6 this is the only scanner API there is
final class LegacyScanChecks {

    private LegacyScanChecks() {
    }

    static void register(Scanner scanner, Http http, OwaspPassiveScanCheck passive,
                         ActiveReflectedXssCheck active) {
        scanner.registerScanCheck(new ScanCheck() {
            @Override
            public AuditResult activeAudit(HttpRequestResponse baseRequestResponse,
                                           AuditInsertionPoint insertionPoint) {
                // This API passes no scanner Http, so the probe goes through Burp's general HTTP client.
                return active.doCheck(baseRequestResponse, insertionPoint, http);
            }

            @Override
            public AuditResult passiveAudit(HttpRequestResponse baseRequestResponse) {
                return passive.doCheck(baseRequestResponse);
            }

            // Note the order: this older API passes the new issue first, unlike PassiveScanCheck.
            @Override
            public ConsolidationAction consolidateIssues(AuditIssue newIssue, AuditIssue existingIssue) {
                // One callback serves both checks here; both keep one issue per name per URL path.
                return passive.consolidateIssues(existingIssue, newIssue);
            }
        });
    }
}
