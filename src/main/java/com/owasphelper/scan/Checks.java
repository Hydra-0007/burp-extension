package com.owasphelper.scan;

import com.owasphelper.scan.checks.CookieSecurityCheck;
import com.owasphelper.scan.checks.CorsMisconfigurationCheck;
import com.owasphelper.scan.checks.DebugPageCheck;
import com.owasphelper.scan.checks.DirectoryListingCheck;
import com.owasphelper.scan.checks.ErrorMessageCheck;
import com.owasphelper.scan.checks.InformationDisclosureCheck;
import com.owasphelper.scan.checks.MixedContentCheck;
import com.owasphelper.scan.checks.OpenRedirectCheck;
import com.owasphelper.scan.checks.PasswordOverHttpCheck;
import com.owasphelper.scan.checks.ReflectedInputCheck;
import com.owasphelper.scan.checks.SecurityHeadersCheck;
import com.owasphelper.scan.checks.SensitiveDataExposureCheck;
import com.owasphelper.scan.checks.SessionTokenInUrlCheck;
import com.owasphelper.scan.checks.StrictTransportSecurityCheck;
import com.owasphelper.scan.checks.TechnologyFingerprintCookieCheck;

import java.util.List;

/** Central registry of all passive checks. */
public final class Checks {

    private Checks() {
    }

    public static List<Check> all() {
        return List.of(
                new SecurityHeadersCheck(),
                new StrictTransportSecurityCheck(),
                new CookieSecurityCheck(),
                new CorsMisconfigurationCheck(),
                new InformationDisclosureCheck(),
                new ErrorMessageCheck(),
                new ReflectedInputCheck(),
                new PasswordOverHttpCheck(),
                new SessionTokenInUrlCheck(),
                new MixedContentCheck(),
                new DirectoryListingCheck(),
                new TechnologyFingerprintCookieCheck(),
                new SensitiveDataExposureCheck(),
                new DebugPageCheck(),
                new OpenRedirectCheck()
        );
    }
}
