package com.owasphelper.report;

import java.util.Locale;

/** File formats the dashboard can export findings to. */
public enum ReportFormat {
    HTML("html", "HTML report"),
    CSV("csv", "CSV spreadsheet"),
    JSON("json", "JSON");

    private final String extension;
    private final String description;

    ReportFormat(String extension, String description) {
        this.extension = extension;
        this.description = description;
    }

    public String extension() {
        return extension;
    }

    public String description() {
        return description;
    }

    /** The format a file name's extension asks for, e.g. CSV for "findings.csv", or null if there's none. */
    public static ReportFormat forFileName(String fileName) {
        String lower = fileName.toLowerCase(Locale.ROOT);
        for (ReportFormat f : values()) {
            if (lower.endsWith("." + f.extension)) {
                return f;
            }
        }
        return null;
    }
}
