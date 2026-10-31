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

/** Security misconfiguration: detects web-server directory listing (autoindex) pages. */
public final class DirectoryListingCheck implements Check {

    @Override
    public String id() {
        return "directory-listing";
    }

    @Override
    public List<OwaspFinding> run(CheckContext ctx) {
        List<OwaspFinding> findings = new ArrayList<>();
        if (!ctx.isHtml || ctx.bodyLower.isEmpty()) {
            return findings;
        }

        boolean looksLikeListing = ctx.bodyLower.contains("index of /")
                && (ctx.bodyLower.contains("parent directory")
                || ctx.bodyLower.contains("<title>index of")
                || ctx.bodyLower.contains("last modified"));

        if (looksLikeListing) {
            findings.add(OwaspFinding.of(OwaspCategory.SECURITY_MISCONFIGURATION, "Directory listing enabled")
                    .severity(AuditIssueSeverity.MEDIUM)
                    .confidence(AuditIssueConfidence.FIRM)
                    .detail("<p>The response appears to be an automatic directory listing ("
                            + "<code>Index of /</code>). Directory listings expose file names and structure that "
                            + "can reveal backups, source, or other sensitive files.</p>")
                    .remediation("<p>Disable automatic directory indexing on the web server (for example Apache "
                            + "<code>Options -Indexes</code>, or remove nginx <code>autoindex on</code>).</p>")
                    .responseMarkers(Http.markersForIgnoreCase(ctx.responseString, "Index of /", 3))
                    .endpointSpecific()
                    .build());
        }

        return findings;
    }
}
