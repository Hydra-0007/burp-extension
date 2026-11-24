package com.owasphelper.settings;

import burp.api.montoya.persistence.Preferences;
import com.owasphelper.scan.CheckToggle;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Which checks are enabled, saved in Burp's user preferences so the choice survives restarts and applies to
 * every project. A check is enabled unless it was explicitly turned off, so a newly added check defaults on
 * and an unreadable preference falls back to enabled.
 *
 * <p>Read from scanner threads for every response, so results are cached in memory. The cache is seeded from
 * preferences on first read of each id and updated on {@link #setEnabled}, which is the only writer (the
 * settings dialog). Safe to use from any thread.</p>
 */
public final class CheckSettings implements CheckToggle {

    private static final String PREFIX = "checkEnabled.";

    private final Preferences preferences;
    private final Map<String, Boolean> cache = new ConcurrentHashMap<>();

    public CheckSettings(Preferences preferences) {
        this.preferences = preferences;
    }

    @Override
    public boolean isEnabled(String checkId) {
        if (checkId == null) {
            return true;
        }
        Boolean cached = cache.get(checkId);
        if (cached != null) {
            return cached;
        }
        boolean enabled = true;
        try {
            enabled = !"false".equals(preferences.getString(PREFIX + checkId));
        } catch (RuntimeException ignored) {
            // unreadable preference: treat as enabled
        }
        cache.put(checkId, enabled);
        return enabled;
    }

    /** Turns a check on or off, in memory and (best effort) in Burp's preferences. */
    public void setEnabled(String checkId, boolean enabled) {
        if (checkId == null) {
            return;
        }
        cache.put(checkId, enabled);
        try {
            preferences.setString(PREFIX + checkId, Boolean.toString(enabled));
        } catch (RuntimeException ignored) {
            // the choice still applies this session even if it can't be persisted
        }
    }
}
