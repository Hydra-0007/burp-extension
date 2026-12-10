package com.owasphelper.scan.checks;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.owasphelper.model.OwaspCategory;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.scan.Check;
import com.owasphelper.scan.CheckContext;
import com.owasphelper.util.Http;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Security misconfiguration: detects framework debug pages and diagnostic endpoints that have been left
 * enabled — interactive debuggers, debug error pages and info dumps. They disclose source, configuration,
 * environment variables and absolute paths, and an interactive debugger (Werkzeug) can lead to remote code
 * execution.
 *
 * <p>Each kind is matched by a distinctive multi-token signature, so an ordinary page that merely mentions a
 * framework's name is not flagged. Plain stack traces and SQL errors are left to {@link ErrorMessageCheck};
 * this check is about the debug <em>console/page</em> being on.</p>
 */
public final class DebugPageCheck implements Check {

    @Override
    public String id() {
        return "debug-page";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();
        if (ctx.bodyLower.isEmpty()) {
            return findings;
        }

        if (ctx.isHtml) {
            OwaspFinding page = htmlDebugPage(ctx);
            if (page != null) {
                findings.add(page);
            }
        }
        if (looksLikeActuator(ctx)) {
            findings.add(finding(ctx, "Spring Boot Actuator endpoint exposed", AuditIssueSeverity.MEDIUM,
                    AuditIssueConfidence.TENTATIVE,
                    "<p>The response looks like a Spring Boot Actuator endpoint. Actuator endpoints such as "
                            + "<code>/env</code>, <code>/beans</code>, <code>/mappings</code> and "
                            + "<code>/heapdump</code> can disclose configuration, secrets and the application's "
                            + "internal structure.</p>",
                    "<p>Expose only the Actuator endpoints you need, require authentication for them, and keep "
                            + "sensitive ones (<code>env</code>, <code>heapdump</code>, <code>threaddump</code>) off "
                            + "public interfaces.</p>",
                    "\"_links\""));
        }
        return findings;
    }

    /** The first framework debug page the HTML body matches, or null. One page yields at most one finding. */
    private OwaspFinding htmlDebugPage(CheckContext ctx) {
        String b = ctx.bodyLower;

        // Werkzeug interactive debugger (Flask debug=True): the console can run code, so this is High.
        if (b.contains("werkzeug") && (b.contains("the debugger caught an exception")
                || b.contains("werkzeug debugger") || b.contains("__traceback_hide__")
                || b.contains("pin-container") || b.contains("console-open"))) {
            return finding(ctx, "Werkzeug interactive debugger enabled (Flask debug mode)",
                    AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM,
                    "<p>The response is a Werkzeug interactive debugger page, which Flask serves when "
                            + "<code>debug=True</code>. It exposes the source, local variables and an interactive "
                            + "Python console. If the console PIN is disabled or guessable this allows <b>remote "
                            + "code execution</b>.</p>",
                    "<p>Turn debug mode off in production (<code>app.run(debug=False)</code>, "
                            + "<code>FLASK_DEBUG=0</code>) and never expose the Werkzeug debugger to an untrusted "
                            + "network.</p>",
                    "werkzeug");
        }
        // Django debug page (DEBUG=True).
        if (b.contains("you're seeing this error because you have")
                || (b.contains("django") && b.contains("request method:") && b.contains("exception value:"))) {
            return finding(ctx, "Django debug page enabled (DEBUG=True)",
                    AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM,
                    "<p>The response is a Django debug page, served when <code>DEBUG = True</code>. It discloses "
                            + "the traceback, the project's settings, the installed apps and request metadata.</p>",
                    "<p>Set <code>DEBUG = False</code> in production, configure <code>ALLOWED_HOSTS</code>, and "
                            + "return a generic error page.</p>",
                    "request method:");
        }
        // Laravel Ignition / Whoops error page (APP_DEBUG=true).
        if ((b.contains("ignition") && b.contains("illuminate\\"))
                || (b.contains("whoops") && b.contains("laravel"))) {
            return finding(ctx, "Laravel debug error page enabled (APP_DEBUG=true)",
                    AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM,
                    "<p>The response is a Laravel Ignition/Whoops debug error page, served when "
                            + "<code>APP_DEBUG=true</code>. It discloses the stack trace, the framework version, "
                            + "environment variables and file paths.</p>",
                    "<p>Set <code>APP_DEBUG=false</code> in <code>.env</code> for production and return a generic "
                            + "error page.</p>",
                    "ignition");
        }
        // phpinfo() output.
        if (b.contains("<title>phpinfo()")
                || (b.contains("phpinfo()") && b.contains("php version") && b.contains("configuration"))) {
            return finding(ctx, "phpinfo() output exposed",
                    AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM,
                    "<p>The response is <code>phpinfo()</code> output. It discloses the PHP version, loaded "
                            + "modules, the full configuration, environment variables and absolute file paths, which "
                            + "help an attacker target known vulnerabilities.</p>",
                    "<p>Remove any <code>phpinfo()</code> script from the server and disable it in production.</p>",
                    "phpinfo()");
        }
        return null;
    }

    /** True for a JSON response at an {@code /actuator} path that carries Actuator's HAL {@code _links}. */
    private static boolean looksLikeActuator(CheckContext ctx) {
        String url = ctx.url == null ? "" : ctx.url.toLowerCase(Locale.ROOT);
        return ctx.contentType.contains("json") && url.contains("/actuator")
                && (ctx.bodyLower.contains("\"_links\"") || ctx.bodyLower.contains("\"status\":\"up\""));
    }

    private OwaspFinding finding(CheckContext ctx, String name, AuditIssueSeverity severity,
                                 AuditIssueConfidence confidence, String detail, String remediation,
                                 String marker) {
        return OwaspFinding.of(OwaspCategory.SECURITY_MISCONFIGURATION, name)
                .severity(severity)
                .confidence(confidence)
                .detail(detail)
                .remediation(remediation)
                .responseMarkers(Http.markersForIgnoreCase(ctx.responseString, marker, 3))
                .endpointSpecific()
                .build();
    }
}
