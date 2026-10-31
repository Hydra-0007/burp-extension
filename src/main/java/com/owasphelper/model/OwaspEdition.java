package com.owasphelper.model;

/** The edition of the OWASP Top 10 that findings are labelled with. */
public enum OwaspEdition {
    OWASP_2025("2025"),
    OWASP_2021("2021");

    private final String year;

    OwaspEdition(String year) {
        this.year = year;
    }

    public String year() {
        return year;
    }

    /** The edition for a saved year such as "2021", or 2025 (the current edition) if the value is unknown. */
    public static OwaspEdition fromYear(String year) {
        for (OwaspEdition e : values()) {
            if (e.year.equals(year)) {
                return e;
            }
        }
        return OWASP_2025;
    }

    /** Shown in the edition drop-down, e.g. "OWASP Top 10:2025". */
    @Override
    public String toString() {
        return "OWASP Top 10:" + year;
    }
}
