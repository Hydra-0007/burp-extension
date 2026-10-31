package com.owasphelper.scan;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.logging.Logging;

import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Burp Community has no scanner, so Burp never calls the passive scan check there. This runs the same
 * checks on Proxy and Repeater traffic instead. The checks run on background threads, so browsing
 * through Burp isn't slowed down, and the findings go to the dashboard only (Community has no Issues
 * list).
 */
public final class CommunityTrafficScanner implements HttpHandler {

    /** Most message bytes allowed to wait for the checks, so bursts of large downloads can't use up memory. */
    static final int MAX_QUEUED_BYTES = 64 * 1024 * 1024;
    /** Added to each message's body size to account for headers. */
    private static final int HEADER_ALLOWANCE = 8 * 1024;
    private static final int WORKER_THREADS = 2;

    private final OwaspPassiveScanCheck checks;
    private final Logging logging;
    private final ThreadPoolExecutor workers;
    private final Semaphore queuedBytes = new Semaphore(MAX_QUEUED_BYTES);
    private final AtomicLong skipped = new AtomicLong();

    CommunityTrafficScanner(OwaspPassiveScanCheck checks, Logging logging) {
        this.checks = checks;
        this.logging = logging;
        this.workers = new ThreadPoolExecutor(WORKER_THREADS, WORKER_THREADS, 0L, TimeUnit.MILLISECONDS,
                new LinkedBlockingQueue<>(), runnable -> {
                    Thread t = new Thread(runnable, "OWASP Top 10 Helper passive checks");
                    t.setDaemon(true);
                    return t;
                });
    }

    /** Registers with Burp, and stops the worker threads when the extension is unloaded. */
    public static CommunityTrafficScanner start(MontoyaApi api, OwaspPassiveScanCheck checks) {
        CommunityTrafficScanner scanner = new CommunityTrafficScanner(checks, api.logging());
        api.http().registerHttpHandler(scanner);
        api.extension().registerUnloadingHandler(scanner::stop);
        return scanner;
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent requestToBeSent) {
        return RequestToBeSentAction.continueWith(requestToBeSent);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        try {
            if (responseReceived.toolSource().isFromTool(ToolType.PROXY, ToolType.REPEATER)) {
                submit(HttpRequestResponse.httpRequestResponse(responseReceived.initiatingRequest(), responseReceived));
            }
        } catch (RuntimeException e) {
            logging.logToError("OWASP Top 10 Helper could not queue a response for checking: " + e);
        }
        // Never change or delay the traffic itself.
        return ResponseReceivedAction.continueWith(responseReceived);
    }

    /** Queues a message for the checks, or skips it if too many bytes are already waiting. */
    void submit(HttpRequestResponse requestResponse) {
        int cost = cost(requestResponse);
        if (!queuedBytes.tryAcquire(cost)) {
            skippedOne();
            return;
        }
        try {
            workers.execute(() -> {
                try {
                    checks.analyse(requestResponse);
                } catch (RuntimeException | StackOverflowError e) {
                    // Burp doesn't report exceptions from extension threads, so report them here.
                    logging.logToError("OWASP Top 10 Helper passive checks failed: " + e);
                } finally {
                    queuedBytes.release(cost);
                }
            });
        } catch (RejectedExecutionException e) {
            queuedBytes.release(cost); // the extension is unloading
        }
    }

    void stop() {
        workers.shutdownNow();
    }

    private void skippedOne() {
        long n = skipped.incrementAndGet();
        if (n == 1 || n % 1000 == 0) {
            logging.logToOutput("OWASP Top 10 Helper: traffic arrived faster than the passive checks could run, so "
                    + n + " response(s) have been skipped so far.");
        }
    }

    private static int cost(HttpRequestResponse requestResponse) {
        long bytes = HEADER_ALLOWANCE + (long) requestResponse.response().body().length()
                + requestResponse.request().body().length();
        // A message larger than the whole budget still runs, once nothing else is waiting.
        return (int) Math.min(bytes, MAX_QUEUED_BYTES);
    }
}
