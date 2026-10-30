package com.owasphelper.model;

import burp.api.montoya.core.Marker;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;

import java.util.ArrayList;
import java.util.List;

/**
 * A single potential issue produced by a {@code Check}. Decoupled from Burp's
 * {@code AuditIssue} so checks stay simple and so the dashboard can render findings directly.
 */
public final class OwaspFinding {

    private final OwaspCategory category;
    private final String name;
    private final AuditIssueSeverity severity;
    private final AuditIssueConfidence confidence;
    private final String detail;
    private final String remediation;
    private final List<Marker> responseMarkers;
    private final List<Marker> requestMarkers;

    private OwaspFinding(Builder b) {
        this.category = b.category;
        this.name = b.name;
        this.severity = b.severity;
        this.confidence = b.confidence;
        this.detail = b.detail;
        this.remediation = b.remediation;
        this.responseMarkers = b.responseMarkers;
        this.requestMarkers = b.requestMarkers;
    }

    public OwaspCategory category() {
        return category;
    }

    public String name() {
        return name;
    }

    public AuditIssueSeverity severity() {
        return severity;
    }

    public AuditIssueConfidence confidence() {
        return confidence;
    }

    public String detail() {
        return detail;
    }

    public String remediation() {
        return remediation;
    }

    public List<Marker> responseMarkers() {
        return responseMarkers;
    }

    public List<Marker> requestMarkers() {
        return requestMarkers;
    }

    public static Builder of(OwaspCategory category, String name) {
        return new Builder(category, name);
    }

    public static final class Builder {
        private final OwaspCategory category;
        private final String name;
        private AuditIssueSeverity severity = AuditIssueSeverity.INFORMATION;
        private AuditIssueConfidence confidence = AuditIssueConfidence.FIRM;
        private String detail = "";
        private String remediation = "";
        private List<Marker> responseMarkers = new ArrayList<>();
        private List<Marker> requestMarkers = new ArrayList<>();

        Builder(OwaspCategory category, String name) {
            this.category = category;
            this.name = name;
        }

        public Builder severity(AuditIssueSeverity severity) {
            this.severity = severity;
            return this;
        }

        public Builder confidence(AuditIssueConfidence confidence) {
            this.confidence = confidence;
            return this;
        }

        public Builder detail(String detail) {
            this.detail = detail;
            return this;
        }

        public Builder remediation(String remediation) {
            this.remediation = remediation;
            return this;
        }

        public Builder responseMarkers(List<Marker> markers) {
            if (markers != null) {
                this.responseMarkers = markers;
            }
            return this;
        }

        public Builder requestMarkers(List<Marker> markers) {
            if (markers != null) {
                this.requestMarkers = markers;
            }
            return this;
        }

        public OwaspFinding build() {
            return new OwaspFinding(this);
        }
    }
}
