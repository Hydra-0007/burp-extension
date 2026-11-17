package com.owasphelper.store;

import com.owasphelper.model.OwaspFinding;

import java.time.OffsetDateTime;

/**
 * A dashboard row read back from the Burp project.
 *
 * @param id          the row's id in the project, used to update or delete it later
 * @param firstSeen   when the finding was first seen
 * @param host        the host the finding belongs to
 * @param url         the URL of the sighting the row shows
 * @param finding     the finding itself
 * @param hasEvidence whether its request and response were saved too; read them with
 *                    {@link FindingStore#loadEvidence(String)}
 */
public record SavedFinding(String id, OffsetDateTime firstSeen, String host, String url, OwaspFinding finding,
                           boolean hasEvidence) {
}
