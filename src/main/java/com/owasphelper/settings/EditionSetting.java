package com.owasphelper.settings;

import burp.api.montoya.persistence.Preferences;
import com.owasphelper.model.OwaspEdition;

import java.util.function.Supplier;

/**
 * The OWASP Top 10 edition findings are labelled with. It is saved in Burp's user preferences, so the
 * choice survives restarts and applies to every project. Safe to read from any thread.
 */
public final class EditionSetting implements Supplier<OwaspEdition> {

    static final String PREFERENCE_KEY = "owaspTop10Edition";

    private final Preferences preferences;
    private volatile OwaspEdition edition;

    public EditionSetting(Preferences preferences) {
        this.preferences = preferences;
        String saved = null;
        try {
            saved = preferences.getString(PREFERENCE_KEY);
        } catch (RuntimeException ignored) {
            // unreadable preferences: fall back to the current edition
        }
        this.edition = OwaspEdition.fromYear(saved);
    }

    @Override
    public OwaspEdition get() {
        return edition;
    }

    public void set(OwaspEdition chosen) {
        edition = chosen;
        try {
            preferences.setString(PREFERENCE_KEY, chosen.year());
        } catch (RuntimeException ignored) {
            // the choice still applies until Burp restarts
        }
    }
}
