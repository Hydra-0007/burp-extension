package com.owasphelper.scan;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.owasphelper.model.OwaspFinding;

import java.util.ArrayList;
import java.util.List;

import static burp.api.montoya.scanner.AuditResult.auditResult;
import static burp.api.montoya.scanner.audit.issues.AuditIssue.auditIssue;

/**
 * Passive scan check that runs every registered {@link Check} against each
 * scanned request/response and converts findings into Burp audit issues. Each
 * finding is also forwarded to the dashboard via a {@link FindingListener}.
 *
 * <p>It deliberately implements no Burp scanner interface: {@link ScanCheckRegistration}
 * adapts it to whichever scanner API the running Burp version has.</p>
 */
public final class OwaspPassiveScanCheck {

    private final List<Check> checks;
    private final FindingListener listener;
    private final Logging logging;

    public OwaspPassiveScanCheck(List<Check> checks, FindingListener listener, Logging logging) {
        this.checks = checks;
        this.listener = listener;
        this.logging = logging;
    }

    public String checkName() {
        return "OWASP Top 10 Helper";
    }

    public AuditResult doCheck(HttpRequestResponse httpRequestResponse) {
        List<AuditIssue> issues = new ArrayList<>();

        if (httpRequestResponse == null || httpRequestResponse.response() == null) {
            return auditResult(issues);
        }

        CheckContext ctx;
        try {
            ctx = CheckContext.build(httpRequestResponse);
        } catch (RuntimeException e) {
            if (logging != null) {
                logging.logToError("Failed to build check context: " + e);
            }
            return auditResult(issues);
        }

        for (Check check : checks) {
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

                    issues.add(auditIssue(
                            f.category().issueName(f.name()),
                            f.detail(),
                            f.remediation(),
                            ctx.url,
                            f.severity(),
                            f.confidence(),
                            f.category().background(),
                            f.category().remediationBackground(),
                            f.severity(),
                            evidence
                    ));

                    if (listener != null) {
                        try {
                            listener.onFinding(f, ctx.host, ctx.url);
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

        return auditResult(issues);
    }

    public ConsolidationAction consolidateIssues(AuditIssue existingIssue, AuditIssue newIssue) {
        return existingIssue.name().equals(newIssue.name())
                ? ConsolidationAction.KEEP_EXISTING
                : ConsolidationAction.KEEP_BOTH;
    }
}
