package com.owasphelper.scan.checks;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.owasphelper.model.OwaspCategory;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.scan.Check;
import com.owasphelper.scan.CheckContext;
import com.owasphelper.util.Html;
import com.owasphelper.util.Http;

import java.util.ArrayList;
import java.util.List;

/**
 * A03 / A05: detects database error messages (strong SQL-injection signal) and
 * verbose stack traces in response bodies.
 */
public final class ErrorMessageCheck implements Check {

    private static final String[] SQL_SIGNATURES = {
            "you have an error in your sql syntax",
            "warning: mysql_",
            "mysqli_sql_exception",
            "unclosed quotation mark after the character string",
            "quoted string not properly terminated",
            "ora-00933", "ora-00921", "ora-01756",
            "org.postgresql.util.psqlexception",
            "pg_query()", "pg_exec()",
            "sqlite3::", "sqliteexception",
            "microsoft ole db provider for sql server",
            "odbc sql server driver",
            "system.data.sqlclient.sqlexception",
            "sqlstate["
    };

    private static final String[] TRACE_SIGNATURES = {
            "traceback (most recent call last)",
            "exception in thread",
            "at org.springframework.",
            "at java.base/",
            "system.nullreferenceexception",
            "system.web.httpexception",
            "org.hibernate.",
            "fatal error:"
    };

    @Override
    public String id() {
        return "A03-error-messages";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();
        if (ctx.bodyLower.isEmpty()) {
            return findings;
        }

        String sqlHit = firstHit(ctx.bodyLower, SQL_SIGNATURES);
        if (sqlHit != null) {
            findings.add(OwaspFinding.of(OwaspCategory.A03, "Database error message disclosed")
                    .severity(AuditIssueSeverity.MEDIUM)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>The response body contains a database error signature "
                            + "(<code>" + Html.escape(sqlHit) + "</code>). Verbose SQL errors often indicate that user "
                            + "input reaches a query unsanitised and are a strong signal of SQL injection "
                            + "(OWASP A03).</p>")
                    .remediation("<p>Use parameterised queries / prepared statements, validate input, and return "
                            + "generic error pages while logging details server-side only.</p>")
                    .responseMarkers(Http.markersForIgnoreCase(ctx.responseString, sqlHit, 10))
                    .endpointSpecific()
                    .build());
        }

        String traceHit = firstHit(ctx.bodyLower, TRACE_SIGNATURES);
        if (traceHit != null) {
            findings.add(OwaspFinding.of(OwaspCategory.A05, "Stack trace / verbose error disclosed")
                    .severity(AuditIssueSeverity.LOW)
                    .confidence(AuditIssueConfidence.TENTATIVE)
                    .detail("<p>The response body appears to contain a stack trace or verbose error "
                            + "(<code>" + Html.escape(traceHit) + "</code>). This can leak framework, file-path and "
                            + "logic details useful to an attacker (OWASP A05).</p>")
                    .remediation("<p>Disable debug/verbose errors in production and return generic error pages. Log "
                            + "full diagnostics server-side only.</p>")
                    .responseMarkers(Http.markersForIgnoreCase(ctx.responseString, traceHit, 10))
                    .endpointSpecific()
                    .build());
        }

        return findings;
    }

    private static String firstHit(String bodyLower, String[] signatures) {
        for (String s : signatures) {
            if (bodyLower.contains(s)) {
                return s;
            }
        }
        return null;
    }
}
