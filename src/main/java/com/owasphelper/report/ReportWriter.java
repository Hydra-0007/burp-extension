package com.owasphelper.report;

import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.owasphelper.ai.Redactor;
import com.owasphelper.model.OwaspCategory;
import com.owasphelper.model.OwaspEdition;
import com.owasphelper.model.OwaspFinding;
import com.owasphelper.util.Html;

import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Turns dashboard findings into an HTML, CSV or JSON report. Findings are sorted by OWASP category,
 * then severity, host and URL.
 *
 * <p>Reports never include raw requests or responses, so cookies and tokens from the traffic stay out
 * of the file. Finding text can contain values from the tested site, so the HTML report forbids scripts
 * and CSV cells can't start a spreadsheet formula.</p>
 */
public final class ReportWriter {

    private static final String TOOL = "OWASP Top 10 Helper";
    private static final DateTimeFormatter READABLE = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final DateTimeFormatter READABLE_WITH_ZONE = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm xxx");
    /** ISO 8601 to the second, e.g. "2026-10-31T09:30:00Z". */
    private static final DateTimeFormatter ISO_SECONDS = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ssXXX");

    private ReportWriter() {
    }

    /**
     * @param shown describes which findings were exported, e.g. "All websites"
     */
    public static String write(ReportFormat format, List<ReportEntry> entries, OwaspEdition edition, String shown,
                               OffsetDateTime generated) {
        List<ReportEntry> sorted = new ArrayList<>(entries);
        sorted.sort(Comparator.comparing((ReportEntry e) -> e.finding().category().code(edition))
                .thenComparingInt(e -> severityRank(e.finding().severity()))
                .thenComparing(ReportEntry::host)
                .thenComparing(ReportEntry::url));
        switch (format) {
            case CSV:
                return csv(sorted, edition);
            case JSON:
                return json(sorted, edition, shown, generated);
            case HTML:
            default:
                return html(sorted, edition, shown, generated);
        }
    }

    // ---- HTML ----

    private static final String CSS = "body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:2em auto;"
            + "max-width:70em;padding:0 1em;color:#222;line-height:1.45}"
            + "h1{margin-bottom:.2em}.meta{color:#555}"
            + "table{border-collapse:collapse;margin:.6em 0}th,td{border:1px solid #ccc;padding:.3em .6em;"
            + "text-align:left;vertical-align:top}th{background:#f3f3f3}"
            + ".summary td.n{text-align:right}"
            + "section.category{margin-top:2.2em;border-top:3px solid #333}"
            + ".background{color:#444;font-size:.95em}"
            + "article{border:1px solid #ddd;border-radius:6px;padding:.4em 1em;margin:1em 0}"
            + "article h3{margin:.4em 0}.facts th{width:8em}td.url{word-break:break-all}"
            + ".sev{display:inline-block;padding:0 .5em;border-radius:4px;color:#fff;font-size:.85em}"
            + ".sev-high{background:#c62828}.sev-medium{background:#ef6c00}.sev-low{background:#9e9d24}"
            + ".sev-information{background:#757575}.sev-false_positive{background:#9e9e9e}"
            + "code{background:#f3f3f3;padding:0 .2em}";

    private static String html(List<ReportEntry> entries, OwaspEdition edition, String shown, OffsetDateTime generated) {
        Map<String, List<ReportEntry>> byCode = groupByCode(entries, edition);
        StringBuilder h = new StringBuilder(8192);
        h.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
                // Values from the tested site are escaped, but forbid scripts too in case one ever isn't.
                .append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; ")
                .append("style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n")
                .append("<title>OWASP Top 10 findings</title>\n<style>").append(CSS).append("</style>\n</head>\n<body>\n")
                .append("<h1>OWASP Top 10 findings</h1>\n<p class=\"meta\">")
                .append(entries.size()).append(entries.size() == 1 ? " finding" : " findings")
                .append(", labelled with ").append(Html.escape(edition.toString()))
                .append(". Shown: ").append(Html.escape(shown))
                .append(". Generated ").append(Html.escape(generated.format(READABLE_WITH_ZONE)))
                .append(" by ").append(TOOL).append(".</p>\n");

        h.append("<table class=\"summary\">\n<thead><tr><th>OWASP category</th><th>High</th><th>Medium</th>"
                + "<th>Low</th><th>Information</th><th>Total</th></tr></thead>\n<tbody>\n");
        for (List<ReportEntry> group : byCode.values()) {
            int[] counts = new int[4];
            for (ReportEntry e : group) {
                int rank = severityRank(e.finding().severity());
                if (rank < counts.length) {
                    counts[rank]++;
                }
            }
            h.append("<tr><td>").append(Html.escape(group.get(0).finding().category().label(edition))).append("</td>");
            for (int c : counts) {
                h.append("<td class=\"n\">").append(c).append("</td>");
            }
            h.append("<td class=\"n\">").append(group.size()).append("</td></tr>\n");
        }
        h.append("</tbody>\n</table>\n");

        for (List<ReportEntry> group : byCode.values()) {
            h.append("<section class=\"category\">\n<h2>")
                    .append(Html.escape(group.get(0).finding().category().label(edition))).append("</h2>\n");
            // In the 2021 edition two kinds of finding share A05, so print each one's background once.
            Set<OwaspCategory> kinds = new LinkedHashSet<>();
            for (ReportEntry e : group) {
                kinds.add(e.finding().category());
            }
            h.append("<div class=\"background\">\n");
            for (OwaspCategory kind : kinds) {
                h.append(kind.background()).append('\n').append(kind.remediationBackground()).append('\n');
            }
            h.append("</div>\n");
            for (ReportEntry e : group) {
                OwaspFinding f = e.finding();
                String sev = f.severity().name().toLowerCase(Locale.ROOT);
                h.append("<article>\n<h3><span class=\"sev sev-").append(sev).append("\">")
                        .append(Html.escape(readable(f.severity().name()))).append("</span> ")
                        .append(Html.escape(f.name())).append("</h3>\n<table class=\"facts\">\n")
                        .append(fact("Confidence", readable(f.confidence().name())))
                        .append(fact("Host", e.host()))
                        .append("<tr><th>URL</th><td class=\"url\">")
                        .append(Html.escape(Redactor.redactUrl(e.url()))).append("</td></tr>\n")
                        .append(fact("First seen", e.firstSeen().format(READABLE)))
                        .append("</table>\n")
                        // detail and remediation are the checks' own HTML, with traffic values escaped
                        .append("<h4>Issue detail</h4>\n").append(f.detail()).append('\n')
                        .append("<h4>Remediation</h4>\n").append(f.remediation()).append("\n</article>\n");
            }
            h.append("</section>\n");
        }
        return h.append("</body>\n</html>\n").toString();
    }

    private static String fact(String name, String value) {
        return "<tr><th>" + name + "</th><td>" + Html.escape(value) + "</td></tr>\n";
    }

    // ---- CSV ----

    private static String csv(List<ReportEntry> entries, OwaspEdition edition) {
        StringBuilder c = new StringBuilder(4096);
        row(c, "OWASP", "OWASP category", "Severity", "Confidence", "Issue", "Host", "URL", "First seen",
                "Detail", "Remediation");
        for (ReportEntry e : entries) {
            OwaspFinding f = e.finding();
            row(c, f.category().code(edition), f.category().title(edition), readable(f.severity().name()),
                    readable(f.confidence().name()), f.name(), e.host(), Redactor.redactUrl(e.url()),
                    e.firstSeen().format(READABLE),
                    Html.toPlainText(f.detail()), Html.toPlainText(f.remediation()));
        }
        return c.toString();
    }

    private static void row(StringBuilder c, String... cells) {
        for (int i = 0; i < cells.length; i++) {
            if (i > 0) {
                c.append(',');
            }
            c.append(cell(cells[i]));
        }
        c.append("\r\n"); // RFC 4180
    }

    /** Quotes a CSV value, and stops spreadsheets from running a value that looks like a formula. */
    static String cell(String value) {
        String v = value == null ? "" : value;
        if (!v.isEmpty() && "=+-@\t\r".indexOf(v.charAt(0)) >= 0) {
            v = "'" + v;
        }
        return "\"" + v.replace("\"", "\"\"") + "\"";
    }

    // ---- JSON ----

    private static String json(List<ReportEntry> entries, OwaspEdition edition, String shown, OffsetDateTime generated) {
        StringBuilder j = new StringBuilder(4096);
        j.append("{\n");
        field(j, 1, "tool", TOOL, true);
        field(j, 1, "generated", generated.format(ISO_SECONDS), true);
        field(j, 1, "owaspEdition", edition.year(), true);
        field(j, 1, "shown", shown, true);
        j.append("  \"findingCount\": ").append(entries.size()).append(",\n");
        j.append("  \"findings\": [");
        for (int i = 0; i < entries.size(); i++) {
            ReportEntry e = entries.get(i);
            OwaspFinding f = e.finding();
            j.append(i == 0 ? "\n" : ",\n").append("    {\n");
            field(j, 3, "owasp", f.category().code(edition), true);
            field(j, 3, "owaspCategory", f.category().title(edition), true);
            field(j, 3, "severity", readable(f.severity().name()), true);
            field(j, 3, "confidence", readable(f.confidence().name()), true);
            field(j, 3, "issue", f.name(), true);
            field(j, 3, "host", e.host(), true);
            field(j, 3, "url", Redactor.redactUrl(e.url()), true);
            field(j, 3, "firstSeen", e.firstSeen().format(ISO_SECONDS), true);
            field(j, 3, "detail", Html.toPlainText(f.detail()), true);
            field(j, 3, "remediation", Html.toPlainText(f.remediation()), false);
            j.append("    }");
        }
        j.append(entries.isEmpty() ? "]\n" : "\n  ]\n");
        return j.append("}\n").toString();
    }

    private static void field(StringBuilder j, int depth, String name, String value, boolean more) {
        j.append("  ".repeat(depth)).append('"').append(name).append("\": ").append(jsonString(value))
                .append(more ? ",\n" : "\n");
    }

    static String jsonString(String value) {
        String v = value == null ? "" : value;
        StringBuilder s = new StringBuilder(v.length() + 2).append('"');
        for (int i = 0; i < v.length(); i++) {
            char ch = v.charAt(i);
            switch (ch) {
                case '"':
                    s.append("\\\"");
                    break;
                case '\\':
                    s.append("\\\\");
                    break;
                case '\n':
                    s.append("\\n");
                    break;
                case '\r':
                    s.append("\\r");
                    break;
                case '\t':
                    s.append("\\t");
                    break;
                default:
                    if (ch < 0x20) {
                        s.append(String.format("\\u%04x", (int) ch));
                    } else {
                        s.append(ch);
                    }
            }
        }
        return s.append('"').toString();
    }

    // ---- shared ----

    private static Map<String, List<ReportEntry>> groupByCode(List<ReportEntry> sorted, OwaspEdition edition) {
        Map<String, List<ReportEntry>> groups = new LinkedHashMap<>();
        for (ReportEntry e : sorted) {
            groups.computeIfAbsent(e.finding().category().code(edition), k -> new ArrayList<>()).add(e);
        }
        return groups;
    }

    private static int severityRank(AuditIssueSeverity severity) {
        switch (severity) {
            case HIGH:
                return 0;
            case MEDIUM:
                return 1;
            case LOW:
                return 2;
            case INFORMATION:
                return 3;
            default:
                return 4;
        }
    }

    /** "INFORMATION" -> "Information", "FALSE_POSITIVE" -> "False positive". */
    private static String readable(String enumName) {
        String s = enumName.replace('_', ' ').toLowerCase(Locale.ROOT);
        return s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }
}
