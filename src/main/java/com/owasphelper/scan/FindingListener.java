package com.owasphelper.scan;

import com.owasphelper.model.OwaspFinding;

/** Receives findings as they are produced, so the UI can display them live. */
public interface FindingListener {
    void onFinding(OwaspFinding finding, String host, String url);
}
