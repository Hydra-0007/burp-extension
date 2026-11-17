package com.owasphelper.scan;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.CrawlConfiguration;
import burp.api.montoya.scanner.Scanner;
import burp.api.montoya.scanner.audit.Audit;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Runs the checks on demand from the dashboard's buttons, instead of only on live traffic.
 *
 * <p>Two things, deliberately kept apart because they behave very differently:</p>
 * <ul>
 *   <li>{@link #rescanCaptured} re-runs the passive checks over the traffic Burp already has (Proxy
 *       history and Site map). It sends <b>nothing</b> to the target and works in every Burp edition.</li>
 *   <li>{@link #crawlAndAudit} asks Burp's own scanner to crawl a site and, optionally, actively audit
 *       it. That <b>sends traffic</b> (and, with the audit, attack payloads) to the target, so it is
 *       Burp Professional only and guarded by a confirmation in the UI.</li>
 * </ul>
 *
 * <p>Work runs on one background thread so Burp's UI never waits. Findings reach the dashboard through
 * the same {@link FindingListener} the live checks use.</p>
 */
public final class WebsiteScanner {

    /** How far an audit will seed itself from the current site map, to avoid flooding a huge project. */
    private static final int MAX_AUDIT_SEED_ITEMS = 500;

    /** Receives progress text; {@link #done} is called exactly once at the end. */
    public interface Progress {
        void update(String message);

        void done(String message);
    }

    private final MontoyaApi api;
    private final OwaspPassiveScanCheck passiveCheck;
    private final Logging logging;
    private final ExecutorService worker = Executors.newSingleThreadExecutor(runnable -> {
        Thread t = new Thread(runnable, "OWASP Top 10 Helper on-demand scan");
        t.setDaemon(true);
        return t;
    });
    /** True while a re-scan of captured traffic is running, so two don't overlap. */
    private final AtomicBoolean busy = new AtomicBoolean();

    public WebsiteScanner(MontoyaApi api, OwaspPassiveScanCheck passiveCheck, Logging logging) {
        this.api = api;
        this.passiveCheck = passiveCheck;
        this.logging = logging;
    }

    public boolean isBusy() {
        return busy.get();
    }

    // ---- Option A: re-check traffic Burp already captured (no traffic to the target) ----

    /**
     * Re-runs the passive checks over Burp's Proxy history and Site map. New findings appear in the
     * dashboard; duplicates of findings already listed are dropped there.
     *
     * @param inScopeOnly limit to URLs in Burp's target scope
     * @param progress    receives progress text on the calling thread's behalf (not the EDT)
     */
    public void rescanCaptured(boolean inScopeOnly, Progress progress) {
        if (!busy.compareAndSet(false, true)) {
            progress.done("A scan is already running. Wait for it to finish.");
            return;
        }
        try {
            worker.execute(() -> {
                try {
                    List<HttpRequestResponse> items = collectCaptured(inScopeOnly);
                    int total = items.size();
                    if (total == 0) {
                        progress.done(inScopeOnly
                                ? "No in-scope captured traffic to scan. Browse the target through Burp first, "
                                + "or add it to scope."
                                : "No captured traffic to scan. Browse the target through Burp first.");
                        return;
                    }
                    int done = 0;
                    int step = Math.max(1, total / 100);
                    for (HttpRequestResponse rr : items) {
                        try {
                            passiveCheck.analyse(rr);
                        } catch (RuntimeException | StackOverflowError e) {
                            log("A captured request could not be checked: " + e);
                        }
                        done++;
                        if (done % step == 0 || done == total) {
                            progress.update("Scanning captured traffic: " + done + " of " + total + "...");
                        }
                    }
                    progress.done("Scanned " + total + " captured request" + (total == 1 ? "" : "s")
                            + ". New findings are in the list.");
                } catch (RuntimeException | LinkageError e) {
                    log("Scanning captured traffic failed: " + e);
                    progress.done("Scan failed: " + e);
                } finally {
                    busy.set(false);
                }
            });
        } catch (RejectedExecutionException e) {
            busy.set(false); // the extension is unloading
            progress.done("The extension is unloading.");
        }
    }

    /**
     * The captured traffic (Proxy history + Site map), de-duplicated, for callers that want to work through
     * it themselves, for example the AI assistant. Reads the project on the calling thread.
     *
     * @param inScopeOnly limit to URLs in Burp's target scope
     * @param limit       at most this many items (oldest kept first), or all of them if {@code <= 0}
     */
    public List<HttpRequestResponse> capturedTraffic(boolean inScopeOnly, int limit) {
        List<HttpRequestResponse> all = collectCaptured(inScopeOnly);
        if (limit > 0 && all.size() > limit) {
            return new ArrayList<>(all.subList(0, limit));
        }
        return all;
    }

    /** Proxy history + Site map, de-duplicated by method and URL, newest copy of each kept, with a response. */
    private List<HttpRequestResponse> collectCaptured(boolean inScopeOnly) {
        Map<String, HttpRequestResponse> unique = new LinkedHashMap<>();
        try {
            for (ProxyHttpRequestResponse p : api.proxy().history()) {
                // finalRequest()/originalResponse() exist on every supported Montoya; request()/response()
                // were only added later, so they are not used here.
                if (p == null || !p.hasResponse()) {
                    continue;
                }
                add(unique, p.finalRequest(), rrOf(p.finalRequest(), p.originalResponse()), inScopeOnly);
            }
        } catch (RuntimeException | LinkageError e) {
            log("Could not read the Proxy history: " + e);
        }
        try {
            for (HttpRequestResponse rr : api.siteMap().requestResponses()) {
                if (rr == null || rr.response() == null) {
                    continue;
                }
                add(unique, rr.request(), rr, inScopeOnly);
            }
        } catch (RuntimeException | LinkageError e) {
            log("Could not read the Site map: " + e);
        }
        return new ArrayList<>(unique.values());
    }

    private void add(Map<String, HttpRequestResponse> unique, HttpRequest request, HttpRequestResponse rr,
                     boolean inScopeOnly) {
        if (request == null || rr == null) {
            return;
        }
        String url = safeUrl(request);
        if (url.isEmpty() || (inScopeOnly && !inScope(url))) {
            return;
        }
        unique.putIfAbsent(safeMethod(request) + " " + url, rr);
    }

    private HttpRequestResponse rrOf(HttpRequest request, burp.api.montoya.http.message.responses.HttpResponse resp) {
        try {
            return HttpRequestResponse.httpRequestResponse(request, resp);
        } catch (RuntimeException e) {
            return null;
        }
    }

    // ---- Option B: crawl, and optionally actively audit, a site (Burp Pro; sends traffic) ----

    /**
     * Starts a Burp crawl of the site from {@code seedUrl}; the passive checks run on everything it finds.
     * With {@code activeAudit}, also starts an active audit of the seed and the in-scope site map, which
     * sends attack payloads. Burp runs both in its own task engine; progress shows on Burp's Dashboard and
     * findings arrive in the dashboard and the Issues list as the scan proceeds.
     *
     * <p>Burp Professional only; the dashboard enables the button for it. Any failure (for example no
     * scanner in Burp Community) is reported through {@code progress}.</p>
     */
    public void crawlAndAudit(String seedUrl, boolean activeAudit, Progress progress) {
        final String seed = seedUrl == null ? "" : seedUrl.trim();
        if (seed.isEmpty()) {
            progress.done("Enter a start URL first.");
            return;
        }
        try {
            worker.execute(() -> {
                try {
                    Scanner scanner = api.scanner();
                    scanner.startCrawl(CrawlConfiguration.crawlConfiguration(seed));
                    StringBuilder msg = new StringBuilder("Crawl started from ").append(seed).append(".");
                    if (activeAudit) {
                        int queued = startActiveAudit(scanner, seed);
                        msg.append(" Active audit started (").append(queued).append(" request")
                                .append(queued == 1 ? "" : "s").append(" queued); attack payloads are being sent.");
                    }
                    msg.append(" Progress is on Burp's Dashboard; findings appear here and in the Issues list.");
                    progress.done(msg.toString());
                } catch (RuntimeException | LinkageError e) {
                    log("Could not start the crawl/audit: " + e);
                    progress.done("Could not start the scan. Burp's scanner is available in Burp Professional only. ("
                            + e + ")");
                }
            });
        } catch (RejectedExecutionException e) {
            progress.done("The extension is unloading.");
        }
    }

    /** Starts an active audit, seeded with the start URL and the in-scope site map. Returns how many were queued. */
    private int startActiveAudit(Scanner scanner, String seed) {
        Audit audit = scanner.startAudit(
                AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
        int queued = 0;
        try {
            audit.addRequest(HttpRequest.httpRequestFromUrl(seed));
            queued++;
        } catch (RuntimeException e) {
            log("Could not queue the start URL for audit: " + e);
        }
        try {
            for (HttpRequestResponse rr : api.siteMap().requestResponses()) {
                if (queued >= MAX_AUDIT_SEED_ITEMS) {
                    break;
                }
                if (rr == null || rr.request() == null) {
                    continue;
                }
                if (inScope(safeUrl(rr.request()))) {
                    audit.addRequestResponse(rr);
                    queued++;
                }
            }
        } catch (RuntimeException | LinkageError e) {
            log("Could not seed the audit from the Site map: " + e);
        }
        return queued;
    }

    /** A sensible default start URL for the crawl dialog: the origin of the first captured request, or "". */
    public String suggestSeedUrl() {
        try {
            for (HttpRequestResponse rr : api.siteMap().requestResponses()) {
                if (rr != null && rr.request() != null) {
                    String origin = originOf(safeUrl(rr.request()));
                    if (!origin.isEmpty()) {
                        return origin;
                    }
                }
            }
        } catch (RuntimeException | LinkageError ignored) {
            // fall through to the proxy history
        }
        try {
            for (ProxyHttpRequestResponse p : api.proxy().history()) {
                if (p != null && p.finalRequest() != null) {
                    String origin = originOf(safeUrl(p.finalRequest()));
                    if (!origin.isEmpty()) {
                        return origin;
                    }
                }
            }
        } catch (RuntimeException | LinkageError ignored) {
            // no suggestion available
        }
        return "";
    }

    /** Stops the worker thread when the extension unloads. Burp keeps running any scans already started. */
    public void close() {
        worker.shutdownNow();
    }

    // ---- helpers ----

    private boolean inScope(String url) {
        if (url.isEmpty()) {
            return false;
        }
        try {
            return api.scope().isInScope(url);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static String safeUrl(HttpRequest request) {
        try {
            String url = request.url();
            return url == null ? "" : url;
        } catch (RuntimeException e) {
            return "";
        }
    }

    private static String safeMethod(HttpRequest request) {
        try {
            String method = request.method();
            return method == null ? "" : method;
        } catch (RuntimeException e) {
            return "";
        }
    }

    /** The scheme://host[:port] prefix of a URL, or "" if it can't be parsed. */
    private static String originOf(String url) {
        try {
            URI u = URI.create(url);
            if (u.getScheme() == null || u.getHost() == null) {
                return "";
            }
            String origin = u.getScheme().toLowerCase(Locale.ROOT) + "://" + u.getHost();
            return u.getPort() >= 0 ? origin + ":" + u.getPort() : origin;
        } catch (RuntimeException e) {
            return "";
        }
    }

    private void log(String message) {
        if (logging != null) {
            logging.logToError("OWASP Top 10 Helper: " + message);
        }
    }
}
