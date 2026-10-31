package com.owasphelper.scan;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.owasphelper.model.OwaspFinding;

/** Receives findings as they are produced, so the UI can display them live. */
public interface FindingListener {

    /**
     * @param evidence the request and response the finding was seen in, or null if there is none. Callers
     *                 must not rely on the listener keeping it in memory.
     */
    void onFinding(OwaspFinding finding, String host, String url, HttpRequestResponse evidence);
}
