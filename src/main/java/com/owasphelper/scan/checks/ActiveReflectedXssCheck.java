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
import com.owasphelper.scan.CheckToggle;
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
    private final CheckToggle toggle;

    public ActiveReflectedXssCheck(FindingListener listener, Logging logging, Supplier<OwaspEdition> edition) {
        this(listener, logging, edition, null);
    }

    /**
     * @param toggle lets the user disable this check at runtime, or null to always run it (test harness)
     */
    public ActiveReflectedXssCheck(FindingListener listener, Logging logging, Supplier<OwaspEdition> edition,
                                   CheckToggle toggle) {
        this.listener = listener;
        this.logging = logging;
        this.edition = edition;
        this.toggle = toggle;
    }

    public String checkName() {
        return "OWASP Top 10 Helper: reflected XSS probe";
    }

    public AuditResult doCheck(HttpRequestResponse baseRequestResponse, AuditInsertionPoint insertionPoint, Http http) {
        List<AuditIssue> issues = new ArrayList<>();
        if (toggle != null && !toggle.isEnabled(CheckToggle.ACTIVE_XSS_ID)) {
            return auditResult(issues); // the user turned the active check off
        }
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
            // Whether the reflection can actually break out depends on where it lands. In HTML text a raw
            // '<' can start a tag; inside a quoted attribute value it is the matching quote that must survive
            // to break out, not the '<'. Decode which of the payload's dangerous characters came back
            // unencoded and judge them against the reflection's context, so a '<' the browser treats as
            // literal text (quotes encoded) is not reported as High/Firm XSS, and a surviving quote that does
            // break out is not missed.
            boolean exploitable = htmlResponse && isExploitableReflection(body, canary);

            if (exploitable) {
                String url = baseRequestResponse.request().url();
                String pointName = insertionPoint.name() == null ? "" : insertionPoint.name();
                // One issue per insertion point: the name carries the parameter, so consolidateIssues and
                // the dashboard keep a second vulnerable parameter instead of merging it into the first.
                String issueName = ISSUE_NAME + ": " + pointName;
                String detail = "<p>Input placed into the <code>" + Html.escape(pointName)
                        + "</code> insertion point was reflected in the HTML response with a dangerous "
                        + "character (<code>&lt;</code>, <code>&quot;</code> or <code>'</code>) left unencoded, "
                        + "so it breaks out of its surrounding context. This indicates a reflected cross-site "
                        + "scripting (XSS) vulnerability.</p>"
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

    /** Where a reflection sits in the HTML, which decides which characters let it break out. */
    private enum Context { TEXT, DOUBLE_QUOTED_ATTR, SINGLE_QUOTED_ATTR, UNQUOTED_TAG }

    /** Which of the payload's dangerous characters came back unencoded, just after the canary. */
    private static final class Reflected {
        boolean rawLt;
        boolean rawQuot;
        boolean rawApos;
        boolean rawGt;
    }

    /**
     * True if any reflection of the canary is in a context where a surviving payload character actually
     * breaks out, so the browser would treat the injection as markup rather than literal text:
     * <ul>
     *   <li>HTML text: a raw {@code <} can start a new tag;</li>
     *   <li>double-quoted attribute: a raw {@code "} closes the value and breaks out;</li>
     *   <li>single-quoted attribute: a raw {@code '} closes the value and breaks out;</li>
     *   <li>unquoted attribute / tag body: a raw {@code >} or {@code <} escapes the tag.</li>
     * </ul>
     */
    private static boolean isExploitableReflection(String body, String canary) {
        int from = 0;
        while (true) {
            int marker = body.indexOf(canary, from);
            if (marker < 0) {
                return false;
            }
            Reflected reflected = readReflectedSuffix(body, marker + canary.length());
            if (isExploitable(classifyContext(body, marker), reflected)) {
                return true;
            }
            from = marker + 1;
        }
    }

    private static boolean isExploitable(Context context, Reflected r) {
        switch (context) {
            case TEXT:
                return r.rawLt;              // a raw '<' can open a tag
            case DOUBLE_QUOTED_ATTR:
                return r.rawQuot;            // only a raw '"' closes a "-delimited value
            case SINGLE_QUOTED_ATTR:
                return r.rawApos;            // only a raw ''' closes a '-delimited value
            case UNQUOTED_TAG:
                return r.rawGt || r.rawLt;   // a raw '>' (or '<') escapes an unquoted attribute / tag body
            default:
                return false;
        }
    }

    /**
     * Reads the reflected payload immediately after the canary and records which of {@code < " ' >}
     * (the injected suffix, in that order) came back raw rather than HTML-encoded. Common entity forms of
     * each character are recognised so an encoded reflection is not mistaken for a raw one.
     */
    private static Reflected readReflectedSuffix(String body, int start) {
        Reflected r = new Reflected();
        boolean[] raw = {false};
        int i = start;
        i = consume(body, i, '<', new String[]{"&lt;", "&#60;", "&#x3c;"}, raw);
        r.rawLt = raw[0];
        i = consume(body, i, '"', new String[]{"&quot;", "&#34;", "&#x22;"}, raw);
        r.rawQuot = raw[0];
        i = consume(body, i, '\'', new String[]{"&#39;", "&apos;", "&#x27;"}, raw);
        r.rawApos = raw[0];
        consume(body, i, '>', new String[]{"&gt;", "&#62;", "&#x3e;"}, raw);
        r.rawGt = raw[0];
        return r;
    }

    /**
     * Consumes the expected character at {@code i}, whether raw or in one of {@code entities}, and reports
     * through {@code raw[0]} whether it was raw. Returns the index after what was consumed; if neither form
     * is present (the character was stripped or substituted) the index is returned unchanged.
     */
    private static int consume(String body, int i, char expected, String[] entities, boolean[] raw) {
        raw[0] = false;
        if (i < 0 || i >= body.length()) {
            return i;
        }
        if (body.charAt(i) == expected) {
            raw[0] = true;
            return i + 1;
        }
        for (String entity : entities) {
            if (body.regionMatches(true, i, entity, 0, entity.length())) {
                return i + entity.length();
            }
        }
        return i;
    }

    /**
     * Classifies where the reflection at {@code idx} sits: HTML text, or inside a tag and, if so, whether
     * the enclosing attribute value is double-quoted, single-quoted, or unquoted. Found by locating the
     * enclosing {@code <} (a {@code >} first means text) and replaying the attribute-quote state up to the
     * reflection.
     */
    private static Context classifyContext(String body, int idx) {
        int tagStart = -1;
        for (int i = idx - 1; i >= 0; i--) {
            char c = body.charAt(i);
            if (c == '>') {
                return Context.TEXT;        // the previous tag already closed
            }
            if (c == '<') {
                tagStart = i;
                break;
            }
        }
        if (tagStart < 0) {
            return Context.TEXT;            // nothing opened a tag before the reflection
        }
        char quote = 0;
        for (int i = tagStart + 1; i < idx; i++) {
            char c = body.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;              // attribute value closed
                }
            } else if (c == '"' || c == '\'') {
                quote = c;                  // attribute value opened
            }
        }
        if (quote == '"') {
            return Context.DOUBLE_QUOTED_ATTR;
        }
        if (quote == '\'') {
            return Context.SINGLE_QUOTED_ATTR;
        }
        return Context.UNQUOTED_TAG;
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
