package com.owasphelper.scan;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.owasphelper.model.OwaspEdition;
import com.owasphelper.model.OwaspFinding;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

import static burp.api.montoya.scanner.AuditResult.auditResult;
import static burp.api.montoya.scanner.audit.issues.AuditIssue.auditIssue;

/**
 * Runs every registered {@link Check} against a request/response. Findings go to the dashboard through
 * a {@link FindingListener}, and on Burp Scanner's path they also become Burp audit issues.
 *
 * <p>It deliberately implements no Burp scanner interface: {@link ScanCheckRegistration} adapts it to
 * whichever scanner API the running Burp version has, and {@link CommunityTrafficScanner} calls
 * {@link #analyse} directly on Burp Community, which has no scanner.</p>
 */
public final class OwaspPassiveScanCheck {

    private final List<Check> checks;
    private final FindingListener listener;
    private final Logging logging;
    private final Supplier<OwaspEdition> edition;
    private final CheckToggle toggle;
    /**
     * Keeps findings the user marked a false positive out of Burp's Issues list on later scans; null runs
     * no suppression. Set after construction by the dashboard, read on scanner threads, so it is volatile.
     */
    private volatile FalsePositiveFilter falsePositiveFilter;

    public OwaspPassiveScanCheck(List<Check> checks, FindingListener listener, Logging logging,
                                 Supplier<OwaspEdition> edition) {
        this(checks, listener, logging, edition, null);
    }

    /**
     * @param toggle decides which checks run, or null to run them all (used by the test harness and when
     *               no settings are available)
     */
    public OwaspPassiveScanCheck(List<Check> checks, FindingListener listener, Logging logging,
                                 Supplier<OwaspEdition> edition, CheckToggle toggle) {
        this.checks = checks;
        this.listener = listener;
        this.logging = logging;
        this.edition = edition;
        this.toggle = toggle;
    }

    /** Sets the filter that keeps user-marked false positives out of Burp's Issues list. */
    public void setFalsePositiveFilter(FalsePositiveFilter filter) {
        this.falsePositiveFilter = filter;
    }

    public String checkName() {
        return "OWASP Top 10 Helper";
    }

    /** Burp Scanner's entry point: returns the findings as audit issues and shows them on the dashboard. */
    public AuditResult doCheck(HttpRequestResponse httpRequestResponse) {
        List<AuditIssue> issues = new ArrayList<>();
        OwaspEdition labels = edition.get();
        analyse(httpRequestResponse, (f, url, evidence) -> issues.add(auditIssue(
                f.category().issueName(labels, f.name()),
                f.detail(),
                f.remediation(),
                url,
                f.severity(),
                f.confidence(),
                f.category().background(),
                f.category().remediationBackground(),
                f.severity(),
                evidence)));
        return auditResult(issues);
    }

    /** Runs the checks for traffic Burp Scanner doesn't see. Findings only go to the dashboard. */
    public void analyse(HttpRequestResponse httpRequestResponse) {
        analyse(httpRequestResponse, null);
    }

    public ConsolidationAction consolidateIssues(AuditIssue existingIssue, AuditIssue newIssue) {
        return existingIssue.name().equals(newIssue.name())
                ? ConsolidationAction.KEEP_EXISTING
                : ConsolidationAction.KEEP_BOTH;
    }

    private interface IssueSink {
        void accept(OwaspFinding finding, String url, HttpRequestResponse evidence);
    }

    private void analyse(HttpRequestResponse httpRequestResponse, IssueSink issues) {
        if (httpRequestResponse == null || httpRequestResponse.response() == null) {
            return;
        }

        CheckContext ctx;
        try {
            ctx = CheckContext.build(httpRequestResponse);
        } catch (RuntimeException e) {
            if (logging != null) {
                logging.logToError("Failed to build check context: " + e);
            }
            return;
        }

        for (Check check : checks) {
            if (toggle != null && !toggle.isEnabled(check.id())) {
                continue; // the user turned this check off
            }
            try {
                List<OwaspFinding> findings = check.run(ctx);
                if (findings == null) {
                    continue;
                }
                for (OwaspFinding f : findings) {
                    HttpRequestResponse evidence = httpRequestResponse;
                    if (f.responseMarkers() != null && !f.responseMarkers().isEmpty()) {
                        evidence = evidence.withResponseMarkers(f.responseMarkers());
                    }
                    if (f.requestMarkers() != null && !f.requestMarkers().isEmpty()) {
                        evidence = evidence.withRequestMarkers(f.requestMarkers());
                    }
                    // The dashboard always hears about the finding (so it can list it, even if hidden); only
                    // Burp's Issues list skips a finding the user marked a false positive.
                    FalsePositiveFilter fp = falsePositiveFilter;
                    if (issues != null && (fp == null || !fp.isSuppressed(f, ctx.host, ctx.url))) {
                        issues.accept(f, ctx.url, evidence);
                    }
                    if (listener != null) {
                        try {
                            listener.onFinding(f, ctx.host, ctx.url, evidence);
                        } catch (RuntimeException ignored) {
                            // UI errors must never break scanning
                        }
                    }
                }
            } catch (RuntimeException e) {
                if (logging != null) {
                    logging.logToError("Check '" + check.id() + "' failed: " + e);
                }
            }
        }
    }
}
