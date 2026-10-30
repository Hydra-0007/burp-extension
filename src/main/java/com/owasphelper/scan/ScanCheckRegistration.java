package com.owasphelper.scan;

import burp.api.montoya.MontoyaApi;
import com.owasphelper.scan.checks.ActiveReflectedXssCheck;

/**
 * Registers the scan checks with whichever scanner API the running Burp has.
 *
 * <p>Burp 2025.6 added {@code PassiveScanCheck} and {@code ActiveScanCheck} and deprecated the older
 * {@code ScanCheck}, which it still supports. When Burp checks a jar's main class, the JVM verifies that
 * class, and verification fails if its code uses an API class the running Burp lacks. Burp then rejects
 * the jar with "Extension class is not a recognized type". So each API is only used from its own class,
 * and only the class matching the running Burp is ever loaded.</p>
 */
public final class ScanCheckRegistration {

    private static final String SCAN_CHECK_API_2025 = "burp.api.montoya.scanner.scancheck.PassiveScanCheck";

    private ScanCheckRegistration() {
    }

    /** Registers both checks and returns which scanner API was used, for the startup banner. */
    public static String register(MontoyaApi api, OwaspPassiveScanCheck passive, ActiveReflectedXssCheck active) {
        if (hasScanCheckApi2025()) {
            ModernScanChecks.register(api.scanner(), passive, active);
            return "scan check API from Burp 2025.6+";
        }
        LegacyScanChecks.register(api.scanner(), api.http(), passive, active);
        return "legacy ScanCheck API (this Burp is older than 2025.6)";
    }

    private static boolean hasScanCheckApi2025() {
        try {
            Class.forName(SCAN_CHECK_API_2025, false, ScanCheckRegistration.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException | LinkageError e) {
            return false;
        }
    }
}
