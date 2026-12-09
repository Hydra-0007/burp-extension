package com.owasphelper.scan;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.Crawl;
import burp.api.montoya.scanner.CrawlConfiguration;
import burp.api.montoya.scanner.Scanner;
import burp.api.montoya.scanner.audit.Audit;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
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

    /** Crawl-settling heuristic: poll the crawl's request count and run the passive checks once it stops. */
    private static final long CRAWL_POLL_MS = 2000;
    private static final int CRAWL_STABLE_POLLS = 4;
    /** If the crawl still reports zero requests after this many polls, give up waiting (bad/unreachable seed). */
    private static final int CRAWL_NO_ACTIVITY_POLLS = 8;
    private static final long MAX_CRAWL_WAIT_MS = 10 * 60 * 1000L;

    /** File extensions whose requests are skipped when picking traffic for AI review (static assets). */
    private static final Set<String> STATIC_ASSET_EXTENSIONS = Set.of(
            "css", "js", "mjs", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "avif",
            "woff", "woff2", "ttf", "otf", "eot", "mp4", "webm", "ogg", "mp3", "wav", "pdf");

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
                        if (Thread.currentThread().isInterrupted()) {
                            progress.done("Scan stopped after " + done + " of " + total
                                    + " (the extension is unloading).");
                            return;
                        }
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
     * it themselves, for example the AI assistant. Reads the project on the calling thread, so call it off
     * the Swing thread.
     *
     * <p>Static assets (images, fonts, CSS, and similar) are dropped, because they rarely carry the kind of
     * logic or access-control issue the AI review looks for, and so are exchanges with little to review
     * (see {@link #hasLittleToReview}). When {@code limit} applies, the items seen most recently are kept
     * (the tail of Proxy history, then the site map), so a review sees recent activity rather than the
     * first pages ever captured.</p>
     *
     * @param inScopeOnly limit to URLs in Burp's target scope
     * @param limit       at most this many items (most recent kept), or all of them if {@code <= 0}
     */
    public List<HttpRequestResponse> capturedTraffic(boolean inScopeOnly, int limit) {
        List<HttpRequestResponse> all = collectCaptured(inScopeOnly);
        List<HttpRequestResponse> interesting = new ArrayList<>(all.size());
        for (HttpRequestResponse rr : all) {
            if (!isStaticAsset(rr) && !hasLittleToReview(rr)) {
                interesting.add(rr);
            }
        }
        // If everything was skipped, fall back to the full list rather than returning nothing.
        List<HttpRequestResponse> pool = interesting.isEmpty() ? all : interesting;
        if (limit > 0 && pool.size() > limit) {
            return new ArrayList<>(pool.subList(pool.size() - limit, pool.size()));
        }
        return pool;
    }

    /** True for requests whose URL names a static asset (by file extension), skipped for AI review. */
    private static boolean isStaticAsset(HttpRequestResponse rr) {
        try {
            if (rr == null || rr.request() == null) {
                return false;
            }
            String ext = extensionOf(rr.request().url());
            return ext != null && STATIC_ASSET_EXTENSIONS.contains(ext);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * True for exchanges with little for the AI to review: {@code OPTIONS} requests (CORS preflights), 3xx
     * answers (redirects and 304 Not Modified) and 404 pages. They carry no application data, so a model
     * asked to list problems in them tends to make one up.
     */
    private static boolean hasLittleToReview(HttpRequestResponse rr) {
        try {
            if (rr == null || rr.request() == null) {
                return false;
            }
            if ("OPTIONS".equalsIgnoreCase(safeMethod(rr.request()))) {
                return true;
            }
            if (rr.response() == null) {
                return false;
            }
            int status = rr.response().statusCode();
            return (status >= 300 && status < 400) || status == 404;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** The lower-case file extension of a URL's path, or null if there is none. */
    private static String extensionOf(String url) {
        if (url == null) {
            return null;
        }
        int end = url.length();
        for (char c : new char[]{'?', '#'}) {
            int i = url.indexOf(c);
            if (i >= 0 && i < end) {
                end = i;
            }
        }
        int lastSlash = url.lastIndexOf('/', end - 1);
        int dot = url.lastIndexOf('.', end - 1);
        if (dot <= lastSlash || dot < 0 || dot + 1 >= end) {
            return null;
        }
        return url.substring(dot + 1, end).toLowerCase(Locale.ROOT);
    }

    /** Proxy history + Site map, de-duplicated by method and URL, newest copy of each kept, with a response. */
    private List<HttpRequestResponse> collectCaptured(boolean inScopeOnly) {
        return collectCaptured(inScopeOnly, null);
    }

    /**
     * As {@link #collectCaptured(boolean)}, but when {@code hostFilter} is non-null only requests to that
     * host (or a subdomain of it) are kept.
     */
    private List<HttpRequestResponse> collectCaptured(boolean inScopeOnly, String hostFilter) {
        Map<String, HttpRequestResponse> unique = new LinkedHashMap<>();
        try {
            for (ProxyHttpRequestResponse p : api.proxy().history()) {
                // finalRequest()/originalResponse() exist on every supported Montoya; request()/response()
                // were only added later, so they are not used here.
                if (p == null || !p.hasResponse()) {
                    continue;
                }
                add(unique, p.finalRequest(), rrOf(p.finalRequest(), p.originalResponse()), inScopeOnly, hostFilter);
            }
        } catch (RuntimeException | LinkageError e) {
            log("Could not read the Proxy history: " + e);
        }
        try {
            for (HttpRequestResponse rr : api.siteMap().requestResponses()) {
                if (rr == null || rr.response() == null) {
                    continue;
                }
                add(unique, rr.request(), rr, inScopeOnly, hostFilter);
            }
        } catch (RuntimeException | LinkageError e) {
            log("Could not read the Site map: " + e);
        }
        return new ArrayList<>(unique.values());
    }

    private void add(Map<String, HttpRequestResponse> unique, HttpRequest request, HttpRequestResponse rr,
                     boolean inScopeOnly, String hostFilter) {
        if (request == null || rr == null) {
            return;
        }
        String url = safeUrl(request);
        if (url.isEmpty() || (inScopeOnly && !inScope(url))) {
            return;
        }
        if (hostFilter != null && !hostMatches(url, hostFilter)) {
            return;
        }
        // Keep the newest copy of each method + URL, and move a re-seen key to the end so iteration order
        // runs oldest-first (Proxy history is oldest-first). A plain put() would leave a re-seen key in its
        // original early position, so "most recent N" would miss a page that was revisited recently.
        String key = safeMethod(request) + " " + url;
        unique.remove(key);
        unique.put(key, rr);
    }

    /** True when the URL's host equals {@code hostFilter} or is a subdomain of it (case-insensitive). */
    private static boolean hostMatches(String url, String hostFilter) {
        String host = hostOfUrl(url).toLowerCase(Locale.ROOT);
        String filter = hostFilter.toLowerCase(Locale.ROOT);
        return !host.isEmpty() && (host.equals(filter) || host.endsWith("." + filter));
    }

    private HttpRequestResponse rrOf(HttpRequest request, burp.api.montoya.http.message.responses.HttpResponse resp) {
        try {
            return HttpRequestResponse.httpRequestResponse(request, resp);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * Starts a Burp crawl from {@code seedUrl} and, once it settles, runs {@code onSettled} (on this
     * scanner's worker thread) so the caller can work over the freshly captured traffic, for example the AI
     * scope analysis. Burp Professional only; the crawl sends traffic. Anything else here only reads.
     *
     * <p>{@code onSettled} should return quickly (for example schedule the real work on another thread), so
     * the scanner's single worker isn't held. {@code progress} receives status text; on a failure or while
     * unloading it gets {@link Progress#done} and {@code onSettled} is not run.</p>
     */
    public void crawlThenNotify(String seedUrl, Progress progress, Runnable onSettled) {
        final String seed = seedUrl == null ? "" : seedUrl.trim();
        if (seed.isEmpty()) {
            progress.done("Enter a start URL first.");
            return;
        }
        if (!busy.compareAndSet(false, true)) {
            progress.done("A scan is already running. Wait for it to finish.");
            return;
        }
        try {
            worker.execute(() -> {
                try {
                    Crawl crawl = api.scanner().startCrawl(CrawlConfiguration.crawlConfiguration(seed));
                    progress.update("Crawl started from " + seed + " (sending traffic)...");
                    if (!waitForCrawlSettle(crawl, progress)) {
                        progress.done("Crawl stopped (the extension is unloading). Burp keeps running the crawl.");
                        return;
                    }
                    progress.update("Crawl settled; analysing the captured traffic...");
                    onSettled.run();
                } catch (RuntimeException | LinkageError e) {
                    log("Could not start the crawl: " + e);
                    progress.done("Could not start the crawl. Burp's scanner is available in Burp Professional "
                            + "only. (" + e + ")");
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
     * Waits for a crawl to settle: polls its request count until it stops rising, the crawl makes no
     * request, this Burp can't report progress, or an overall timeout. Returns true when it settled, false
     * if the thread was interrupted (the extension is unloading). Reads only.
     */
    private boolean waitForCrawlSettle(Crawl crawl, Progress progress) {
        long start = System.nanoTime();
        int last = -1;
        int stable = 0;
        int zeroPolls = 0;
        while (!Thread.currentThread().isInterrupted()
                && (System.nanoTime() - start) < MAX_CRAWL_WAIT_MS * 1_000_000L) {
            try {
                Thread.sleep(CRAWL_POLL_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            int count;
            try {
                count = crawl.requestCount();
            } catch (RuntimeException | LinkageError e) {
                break; // this Burp doesn't report crawl progress; proceed
            }
            if (count <= 0) {
                // The crawl never made a request (unreachable or mistyped seed): don't wait the full timeout.
                if (++zeroPolls >= CRAWL_NO_ACTIVITY_POLLS) {
                    break;
                }
                continue;
            }
            zeroPolls = 0;
            progress.update("Crawling: " + count + " request" + (count == 1 ? "" : "s")
                    + " so far; analysis will run when the crawl settles...");
            if (count == last) {
                if (++stable >= CRAWL_STABLE_POLLS) {
                    break;
                }
            } else {
                stable = 0;
                last = count;
            }
        }
        return !Thread.currentThread().isInterrupted();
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
    public void crawlAndAudit(String seedUrl, boolean activeAudit, List<HttpRequestResponse> auditSeeds,
                              Progress progress) {
        final String seed = seedUrl == null ? "" : seedUrl.trim();
        if (seed.isEmpty()) {
            progress.done("Enter a start URL first.");
            return;
        }
        final List<HttpRequestResponse> seeds = auditSeeds == null ? List.of() : auditSeeds;
        if (!busy.compareAndSet(false, true)) {
            progress.done("A scan is already running. Wait for it to finish.");
            return;
        }
        try {
            worker.execute(() -> {
                try {
                    Scanner scanner = api.scanner();
                    Crawl crawl = scanner.startCrawl(CrawlConfiguration.crawlConfiguration(seed));
                    if (activeAudit) {
                        int queued = startActiveAudit(scanner, seed, seeds);
                        progress.update("Crawl started from " + seed + "; active audit queued " + queued
                                + " request" + (queued == 1 ? "" : "s") + " (attack payloads are being sent).");
                    } else {
                        progress.update("Crawl started from " + seed + ".");
                    }
                    // The Montoya crawl is crawl-only (it runs no checks), so once it settles we run this
                    // extension's passive checks over what Burp captured for the crawled host. See
                    // runPassiveAfterCrawl.
                    runPassiveAfterCrawl(crawl, activeAudit, hostOfUrl(seed), progress);
                } catch (RuntimeException | LinkageError e) {
                    log("Could not start the crawl/audit: " + e);
                    progress.done("Could not start the scan. Burp's scanner is available in Burp Professional only. ("
                            + e + ")");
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
     * The in-scope Site map items that an active audit would attack, capped at {@link #MAX_AUDIT_SEED_ITEMS}.
     * The dashboard calls this (off the Swing thread) so its confirmation dialog can state how many requests
     * the audit will send payloads to, instead of naming only the start URL. The start URL is attacked
     * separately (see {@link #startActiveAudit}); these are the additional in-scope site-map items.
     */
    public List<HttpRequestResponse> collectActiveAuditSeeds() {
        List<HttpRequestResponse> seeds = new ArrayList<>();
        try {
            for (HttpRequestResponse rr : api.siteMap().requestResponses()) {
                if (seeds.size() >= MAX_AUDIT_SEED_ITEMS) {
                    break;
                }
                if (rr == null || rr.request() == null) {
                    continue;
                }
                if (inScope(safeUrl(rr.request()))) {
                    seeds.add(rr);
                }
            }
        } catch (RuntimeException | LinkageError e) {
            log("Could not read the Site map to size the audit: " + e);
        }
        return seeds;
    }

    /** The distinct hosts among audit seeds plus the start URL, for an accurate confirmation prompt. */
    public static Set<String> distinctHosts(String seedUrl, List<HttpRequestResponse> seeds) {
        Set<String> hosts = new LinkedHashSet<>();
        String seedHost = hostOfUrl(seedUrl);
        if (!seedHost.isEmpty()) {
            hosts.add(seedHost);
        }
        if (seeds != null) {
            for (HttpRequestResponse rr : seeds) {
                try {
                    if (rr != null && rr.request() != null) {
                        String h = hostOfUrl(rr.request().url());
                        if (!h.isEmpty()) {
                            hosts.add(h);
                        }
                    }
                } catch (RuntimeException ignored) {
                    // skip an unparseable seed
                }
            }
        }
        return hosts;
    }

    /** Starts an active audit, seeded with the start URL and the pre-collected in-scope items. */
    private int startActiveAudit(Scanner scanner, String seed, List<HttpRequestResponse> seeds) {
        Audit audit = scanner.startAudit(
                AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
        int queued = 0;
        try {
            audit.addRequest(HttpRequest.httpRequestFromUrl(seed));
            queued++;
        } catch (RuntimeException e) {
            log("Could not queue the start URL for audit: " + e);
        }
        for (HttpRequestResponse rr : seeds) {
            if (queued >= MAX_AUDIT_SEED_ITEMS) {
                break;
            }
            try {
                if (rr != null && rr.request() != null) {
                    audit.addRequestResponse(rr);
                    queued++;
                }
            } catch (RuntimeException e) {
                log("Could not queue a Site map item for audit: " + e);
            }
        }
        return queued;
    }

    /**
     * Waits for the crawl to settle, then runs this extension's passive checks over the traffic Burp
     * captured for the crawled host (Proxy history + Site map), so findings from the crawled pages reach
     * the dashboard. The passive re-check drives the dashboard only; Burp's own crawl and active audit are
     * what populate the Issues list.
     *
     * <p>The pass is limited to {@code seedHost} (and its subdomains) so a crawl of one site does not sweep
     * in findings from unrelated browsing already in the history. When the host can't be determined it
     * falls back to all captured traffic.</p>
     *
     * <p>The Montoya API gives no crawl-completion callback, so completion is inferred: the crawl's request
     * count is polled until it stops rising (or an overall timeout). This is a best-effort heuristic; it only
     * reads traffic and never sends anything. Verify the exact behaviour in Burp.</p>
     */
    private void runPassiveAfterCrawl(Crawl crawl, boolean alsoAuditing, String seedHost, Progress progress) {
        if (!waitForCrawlSettle(crawl, progress)) {
            progress.done("Crawl scan stopped (the extension is unloading). Burp keeps running the crawl"
                    + (alsoAuditing ? " and audit." : "."));
            return;
        }

        String hostFilter = seedHost == null || seedHost.isEmpty() ? null : seedHost;
        List<HttpRequestResponse> items = collectCaptured(false, hostFilter);
        int total = items.size();
        int done = 0;
        int step = Math.max(1, total / 100);
        for (HttpRequestResponse rr : items) {
            if (Thread.currentThread().isInterrupted()) {
                break;
            }
            try {
                passiveCheck.analyse(rr);
            } catch (RuntimeException | StackOverflowError e) {
                log("A crawled request could not be checked: " + e);
            }
            done++;
            if (done % step == 0 || done == total) {
                progress.update("Checking crawled pages: " + done + " of " + total + "...");
            }
        }
        progress.done("Crawl finished. Ran the passive checks over " + total + " captured request"
                + (total == 1 ? "" : "s") + (alsoAuditing
                ? ". Burp's active audit continues; its findings arrive in the Issues list."
                : ". New findings are in the list.")
                + " Watch Burp's Dashboard for crawl progress.");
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

    /** The host of a URL, or "" if it can't be parsed. */
    private static String hostOfUrl(String url) {
        if (url == null || url.isEmpty()) {
            return "";
        }
        try {
            String host = URI.create(url).getHost();
            return host == null ? "" : host;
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
