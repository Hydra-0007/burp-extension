package com.owasphelper.scan;

/**
 * Tells a scan whether a given check is currently enabled, so checks can be turned on and off at runtime
 * without reloading the extension. Implemented by the settings layer and consulted by
 * {@link OwaspPassiveScanCheck} (per passive check) and the active reflected-XSS check.
 */
public interface CheckToggle {

    /** The id of the active reflected-XSS check, so it can be toggled alongside the passive checks. */
    String ACTIVE_XSS_ID = "reflected-xss";

    /** Whether the check with this id should run. A check is enabled unless explicitly turned off. */
    boolean isEnabled(String checkId);
}
