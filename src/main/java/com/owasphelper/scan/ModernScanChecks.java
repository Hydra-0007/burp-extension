package com.owasphelper.scan;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.Scanner;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import com.owasphelper.scan.checks.ActiveReflectedXssCheck;

/** Scan check API from Burp 2025.6+. Only loaded when Burp has it; see {@link ScanCheckRegistration}. */
final class ModernScanChecks {

    private ModernScanChecks() {
    }

    static void register(Scanner scanner, OwaspPassiveScanCheck passive, ActiveReflectedXssCheck active) {
        scanner.registerPassiveScanCheck(new PassiveScanCheck() {
            @Override
            public String checkName() {
                return passive.checkName();
            }

            @Override
            public AuditResult doCheck(HttpRequestResponse baseRequestResponse) {
                return passive.doCheck(baseRequestResponse);
            }

            @Override
            public ConsolidationAction consolidateIssues(AuditIssue existingIssue, AuditIssue newIssue) {
                return passive.consolidateIssues(existingIssue, newIssue);
            }
        }, ScanCheckType.PER_REQUEST);

        scanner.registerActiveScanCheck(new ActiveScanCheck() {
            @Override
            public String checkName() {
                return active.checkName();
            }

            @Override
            public AuditResult doCheck(HttpRequestResponse baseRequestResponse, AuditInsertionPoint insertionPoint,
                                       Http http) {
                // This Http belongs to Burp Scanner, so the scan's own settings apply to the probe request.
                return active.doCheck(baseRequestResponse, insertionPoint, http);
            }

            @Override
            public ConsolidationAction consolidateIssues(AuditIssue existingIssue, AuditIssue newIssue) {
                return active.consolidateIssues(existingIssue, newIssue);
            }
        }, ScanCheckType.PER_INSERTION_POINT);
    }
}
