package com.owasphelper.store;

import java.time.OffsetDateTime;

/**
 * One false-positive mark the user made on a finding, saved in the Burp project so a marked finding stays
 * hidden when the project is reopened and is not re-listed by a later scan.
 *
 * @param signature the finding's identity: the same key the dashboard lists rows under (host, URL path for
 *                  endpoint-specific findings, category and issue name), so a returning finding matches
 * @param reason    the user's note, or an empty string
 * @param markedAt  when it was marked
 * @param host      the host, for display
 * @param url       the URL, for display
 * @param name      the issue name, for display
 */
public record FalsePositive(String signature, String reason, OffsetDateTime markedAt, String host, String url,
                            String name) {
}
