package com.owasphelper.scan.checks;

import burp.api.montoya.core.Marker;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.owasphelper.model.OwaspCategory;
import com.owasphelper.model.OwaspEdition;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.scan.FindingListener;
import com.owasphelper.util.Html;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.Supplier;

import static burp.api.montoya.core.ByteArray.byteArray;
import static burp.api.montoya.scanner.AuditResult.auditResult;

/**
 * Injection (active): injects a unique, benign marker followed by the characters {@code <"'>} into each
 * insertion point and reports a reflected-XSS issue when the {@code <} character is reflected
 * unencoded in an HTML response. It never injects executable script — it only tests whether output
 * encoding neutralises the dangerous characters.
 *
 * <p>Active checks run only during a Burp audit, which sends extra requests to the target. Run this
 * only against applications you are authorized to test.</p>
 *
 * <p>Like {@link com.owasphelper.scan.OwaspPassiveScanCheck}, it implements no Burp scanner interface;
 * {@link com.owasphelper.scan.ScanCheckRegistration} adapts it to the API the running Burp has.</p>
 */
public final class ActiveReflectedXssCheck {

    private static final String ISSUE_NAME = "Reflected cross-site scripting";
    private static final char[] ALPHANUM = "abcdefghijklmnopqrstuvwxyz0123456789".toCharArray();

    private final FindingListener listener;
    private final Logging logging;
    private final Supplier<OwaspEdition> edition;

    public ActiveReflectedXssCheck(FindingListener listener, Logging logging, Supplier<OwaspEdition> edition) {
        this.listener = listener;
        this.logging = logging;
        this.edition = edition;
    }

    public String checkName() {
        return "OWASP Top 10 Helper: reflected XSS probe";
    }

    public AuditResult doCheck(HttpRequestResponse baseRequestResponse, AuditInsertionPoint insertionPoint, Http http) {
        List<AuditIssue> issues = new ArrayList<>();
        try {
            String canary = "owz" + randomMarker();
            // The canary is immediately followed by characters that must be encoded to be safe.
            String payload = canary + "<\"'>";

            HttpRequest request = insertionPoint.buildHttpRequestWithPayload(byteArray(payload))
                    .withService(baseRequestResponse.httpService());
            HttpRequestResponse checkRr = http.sendRequest(request);

            if (checkRr == null || checkRr.response() == null) {
                return auditResult(issues);
            }

            String body = checkRr.response().bodyToString();
            if (body == null || !body.contains(canary)) {
                return auditResult(issues); // input not reflected
            }

            boolean htmlResponse = isHtml(checkRr.response().headers());
            // A raw '<' after the canary is only exploitable in a context where it can start markup. A raw
            // '<' inside a quoted attribute value (with the quotes encoded) cannot, so require the reflection
            // to be in HTML text context, or in a tag where a quote also survived to break out. This avoids
            // reporting High/Firm XSS for a '<' that the browser treats as literal text.
            boolean exploitable = htmlResponse && isExploitableAngleBracket(body, canary);

            if (exploitable) {
                String url = baseRequestResponse.request().url();
                String pointName = insertionPoint.name() == null ? "" : insertionPoint.name();
                // One issue per insertion point: the name carries the parameter, so consolidateIssues and
                // the dashboard keep a second vulnerable parameter instead of merging it into the first.
                String issueName = ISSUE_NAME + ": " + pointName;
                String detail = "<p>Input placed into the <code>" + Html.escape(pointName)
                        + "</code> insertion point was reflected in the HTML response with the <code>&lt;</code> "
                        + "character left unencoded, indicating a reflected cross-site scripting (XSS) "
                        + "vulnerability.</p>"
                        + "<p>A unique benign marker was injected (<code>" + Html.escape(payload)
                        + "</code>); no script was executed by this check. Confirm the injection context and build a "
                        + "proof-of-concept manually.</p>";
                String remediation = "<p>Apply context-aware output encoding when reflecting user input into HTML, "
                        + "prefer safe templating/auto-escaping, and deploy a strong Content-Security-Policy as "
                        + "defence-in-depth.</p>";

                List<Marker> requestMarkers = toMarkers(insertionPoint.issueHighlights(byteArray(payload)));
                List<Marker> responseMarkers =
                        com.owasphelper.util.Http.markersFor(checkRr.response().toString(), canary, 5);

                HttpRequestResponse evidence = checkRr;
                if (!requestMarkers.isEmpty()) {
                    evidence = evidence.withRequestMarkers(requestMarkers);
                }
                if (!responseMarkers.isEmpty()) {
                    evidence = evidence.withResponseMarkers(responseMarkers);
                }

                issues.add(AuditIssue.auditIssue(
                        OwaspCategory.INJECTION.issueName(edition.get(), issueName),
                        detail,
                        remediation,
                        url,
                        AuditIssueSeverity.HIGH,
                        AuditIssueConfidence.FIRM,
                        OwaspCategory.INJECTION.background(),
                        OwaspCategory.INJECTION.remediationBackground(),
                        AuditIssueSeverity.HIGH,
                        evidence));

                notifyDashboard(issueName, detail, remediation, baseRequestResponse, url, evidence,
                        requestMarkers, responseMarkers);
            }
        } catch (RuntimeException e) {
            if (logging != null) {
                logging.logToError("Active XSS check failed: " + e);
            }
        }
        return auditResult(issues);
    }

    public ConsolidationAction consolidateIssues(AuditIssue existingIssue, AuditIssue newIssue) {
        return existingIssue.name().equals(newIssue.name())
                ? ConsolidationAction.KEEP_EXISTING
                : ConsolidationAction.KEEP_BOTH;
    }

    private void notifyDashboard(String issueName, String detail, String remediation, HttpRequestResponse base,
                                 String url, HttpRequestResponse evidence, List<Marker> requestMarkers,
                                 List<Marker> responseMarkers) {
        if (listener == null) {
            return;
        }
        try {
            OwaspFinding finding = OwaspFinding.of(OwaspCategory.INJECTION, issueName)
                    .severity(AuditIssueSeverity.HIGH)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail(detail)
                    .remediation(remediation)
                    .requestMarkers(requestMarkers)
                    .responseMarkers(responseMarkers)
                    .endpointSpecific()
                    .build();
            String host = base.httpService() != null ? base.httpService().host() : "";
            listener.onFinding(finding, host, url, evidence);
        } catch (RuntimeException ignored) {
            // dashboard notification must never break scanning
        }
    }

    /**
     * True if the canary is followed by a raw {@code <} that could actually start markup. In HTML text
     * context a raw {@code <} can open a tag (for example {@code <script>}). Inside a tag it can only be
     * abused if a quote also survived to break out of the attribute value, so a {@code <} whose
     * surrounding quotes were encoded is treated as non-exploitable.
     */
    private static boolean isExploitableAngleBracket(String body, String canary) {
        int from = 0;
        while (true) {
            int marker = body.indexOf(canary, from);
            if (marker < 0) {
                return false;
            }
            int afterCanary = marker + canary.length();
            if (afterCanary < body.length() && body.charAt(afterCanary) == '<') {
                if (inTextContext(body, marker)) {
                    return true; // raw '<' in text can start a tag
                }
                int afterBracket = afterCanary + 1;
                if (afterBracket < body.length()
                        && (body.charAt(afterBracket) == '"' || body.charAt(afterBracket) == '\'')) {
                    return true; // inside a tag, but a quote survived too -> attribute break-out
                }
            }
            from = marker + 1;
        }
    }

    /** Whether the reflection at {@code idx} sits in HTML text (not inside an open tag). */
    private static boolean inTextContext(String body, int idx) {
        for (int i = idx - 1; i >= 0; i--) {
            char c = body.charAt(i);
            if (c == '>') {
                return true; // the last tag already closed
            }
            if (c == '<') {
                return false; // we are inside an open tag
            }
        }
        return true; // nothing before it: treat as text
    }

    private static boolean isHtml(List<HttpHeader> headers) {
        for (HttpHeader h : headers) {
            if ("Content-Type".equalsIgnoreCase(h.name()) && h.value() != null) {
                return h.value().toLowerCase(Locale.ROOT).contains("text/html");
            }
        }
        return false;
    }

    private static List<Marker> toMarkers(List<Range> ranges) {
        List<Marker> markers = new ArrayList<>();
        if (ranges == null) {
            return markers;
        }
        for (Range r : ranges) {
            markers.add(Marker.marker(r));
        }
        return markers;
    }

    private static String randomMarker() {
        StringBuilder sb = new StringBuilder(8);
        ThreadLocalRandom rnd = ThreadLocalRandom.current();
        for (int i = 0; i < 8; i++) {
            sb.append(ALPHANUM[rnd.nextInt(ALPHANUM.length)]);
        }
        return sb.toString();
    }
}
