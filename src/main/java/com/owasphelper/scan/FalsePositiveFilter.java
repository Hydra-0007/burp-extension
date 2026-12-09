package com.owasphelper.scan;

import com.owasphelper.model.OwaspFinding;

/**
 * Decides whether a finding has been marked a false positive by the user, so it is kept out of Burp's
 * Issues list on later scans. The dashboard owns the marks and supplies an implementation; the scan check
 * consults it on scanner threads, so the implementation must be thread-safe.
 */
public interface FalsePositiveFilter {

    /** True when the user marked this finding (by host, URL and issue) a false positive. */
    boolean isSuppressed(OwaspFinding finding, String host, String url);
}
