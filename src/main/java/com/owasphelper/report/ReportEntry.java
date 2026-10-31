package com.owasphelper.report;

import com.owasphelper.model.OwaspFinding;

import java.time.OffsetDateTime;

/** One dashboard row, copied so a report can be written on a background thread. */
public final class ReportEntry {

    private final OwaspFinding finding;
    private final String host;
    private final String url;
    private final OffsetDateTime firstSeen;

    public ReportEntry(OwaspFinding finding, String host, String url, OffsetDateTime firstSeen) {
        this.finding = finding;
        this.host = host;
        this.url = url;
        this.firstSeen = firstSeen;
    }

    public OwaspFinding finding() {
        return finding;
    }

    public String host() {
        return host;
    }

    public String url() {
        return url;
    }

    public OffsetDateTime firstSeen() {
        return firstSeen;
    }
}
