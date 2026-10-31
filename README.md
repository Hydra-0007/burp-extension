# OWASP Top 10 Helper — Burp Suite extension

A Burp Suite **Professional** extension (Java, [Montoya API](https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating)) that
**passively** inspects the traffic already flowing through Burp and flags indicators mapped to the
**OWASP Top 10 (2021)**. It adds findings to Burp's **Issues** list and to a dedicated **OWASP Top 10**
dashboard tab. It also ships one opt-in **active** check (reflected XSS) that runs during Burp audits.

> **Authorized use only.** Run this only against applications you own or are explicitly permitted to test.
> The **passive** checks inspect responses Burp already received and send nothing of their own. The single
> **active** check (reflected-XSS probe) runs only during a Burp audit and injects a benign unique marker —
> not working exploit code — to test whether output encoding neutralises dangerous characters.

## What it checks

| Check | OWASP category | Typical severity | Notes |
|---|---|---|---|
| Missing CSP / `X-Content-Type-Options` / clickjacking / `Referrer-Policy` / `Permissions-Policy` | A05 Security Misconfiguration | Low / Info | HTML responses only |
| HSTS missing, ignored (no valid `max-age`), disabled (`max-age=0`) or short `max-age` | A02 Cryptographic Failures | Low / Info | HTTPS responses |
| Cookie without `Secure` | A02 Cryptographic Failures | Medium / Low | `Secure` checked on HTTPS |
| Cookie without `HttpOnly` / `SameSite` | A05 Security Misconfiguration | Medium / Low | session-named cookies rated higher; CSRF token cookies (`XSRF-TOKEN`, `csrftoken`) skip the `HttpOnly` check because page script must read them |
| CORS wildcard, `null`, or reflected origin | A01 Broken Access Control | High / Medium / Low / Info | `null` + credentials = High; a reflected origin is a tentative lead, since passive traffic can't show whether untrusted origins are accepted |
| Software/version disclosure (`Server`, `X-Powered-By`, `X-AspNet-Version`, …) | A06 Vulnerable & Outdated Components | Low | |
| Database error message in body | A03 Injection | Medium | strong SQLi signal |
| Stack trace / verbose error in body | A05 Security Misconfiguration | Low (tentative) | |
| Request parameter reflected in response | A03 Injection | Info (tentative) | XSS hunting aid, confirm manually |
| Password field over cleartext HTTP | A02 Cryptographic Failures | Medium | |
| Session token / credential in URL | A07 Identification & Authentication Failures | Medium | |
| Mixed content (HTTP sub-resource on HTTPS page) | A02 Cryptographic Failures | Medium | `src="http://…"` |
| Directory listing enabled | A05 Security Misconfiguration | Medium | autoindex pages |
| Technology fingerprint via cookie name | A06 Vulnerable & Outdated Components | Info | `PHPSESSID`, `JSESSIONID`, … |
| Secret / sensitive data in body | A02 Cryptographic Failures | High / Low | private keys, AWS/Slack keys = High; Google API keys and JWTs = Low (Google keys are often public by design, e.g. Firebase) |

### Active check (audit only)

| Check | OWASP category | Severity | Notes |
|---|---|---|---|
| Reflected XSS probe | A03 Injection | High | injects a benign unique marker + `<"'>` and flags when `<` is reflected **unencoded** in an HTML response |

> The active check runs **only during a Burp audit** — passive browsing never triggers it. It sends one
> extra request per insertion point containing a harmless marker; it does **not** inject working script.
> Use active audits only against targets you are authorized to test.

Every issue carries OWASP-labelled detail, remediation guidance, and highlighted evidence (request/response markers).

## Requirements

- **Burp Suite Professional 2023.10 or later** (the Scanner runs passive checks; Community has no automated
  scanning). On Burp 2025.6+ the checks register through the current scan check API
  (`PassiveScanCheck` / `ActiveScanCheck`); on older versions they fall back to the older `ScanCheck` API.
  The startup banner's `Scanner API:` line shows which one is in use.
- **JDK 17** or newer to build. The build targets Java 17 bytecode, the same level as the Montoya API jar;
  Burp runs extensions on its own Java 21+ runtime, which loads it.

## Build

Using the Gradle wrapper (recommended — matches PortSwigger's current template):

```bash
./gradlew jar
```

The extension jar is written to:

```
build/libs/owasp-top10-helper.jar
```

The Montoya API is a `compileOnly` dependency (Burp provides it at runtime), so it is **not** bundled —
the jar contains only this extension's classes.

> A prebuilt jar is also included at `dist/owasp-top10-helper.jar` for convenience.

## Load into Burp

1. **Extensions → Installed → Add**.
2. Extension type: **Java**.
3. Select the built jar (`build/libs/owasp-top10-helper.jar`).
4. Check the **Output** tab for the startup banner (it prints the detected edition and the registered checks).

Then:

- **Scan → Passive audit** must be enabled.
- Add your target to **Target → Scope** so Burp audits it.
- Browse the application (or send items to the scanner). Passive findings appear in **Target → Issues** and in
  the **OWASP Top 10** tab.
- To exercise the **active** reflected-XSS check, run an **active audit** (right-click a request → *Scan*, or
  *Do active scan*) against an authorized target.

### Troubleshooting loading

- **`Extension class is not a recognized type`**: Burp found no usable extension class in the jar you
  selected. Make sure you picked `owasp-top10-helper.jar` (not `gradle/wrapper/gradle-wrapper.jar`) and
  that it is the current build. Versions of this jar from before the scanner API fallback were rejected
  with this message by Burp versions older than 2025.6.
- If loading still fails, the **Errors** tab of the extension shows the full stack trace.

## Using the dashboard

The **OWASP Top 10** tab lists findings live, with a summary of counts per OWASP category. Site-wide findings
(headers, cookies, HSTS, CORS, version banners) are listed once per host + category + issue. Findings that
belong to one page (XSS, SQL errors, reflected input, secrets, directory listings, mixed content, password
forms) are listed once per URL path, so the same bug on `/search` and `/profile` shows as two rows. Select a
row to read the full detail, remediation, and background. **Clear** resets the view.

Two buttons filter the list by Burp's target scope:

- **Show only in-scope** lists only findings whose URL is in scope. The summary then counts what is shown,
  for example `In-scope findings: 3 of 6`.
- **Show all websites** (the default) lists every finding, including third-party sites that passed through
  Burp.

The list updates as soon as you change the scope. If a finding listed once per host was first seen on an
out-of-scope URL, such as the `http://` redirect of an in-scope `https://` site, the row switches to the
next in-scope URL where the same finding turns up, so the filter doesn't hide it.

## Project layout

```
src/main/java/com/owasphelper/
├── OwaspTop10Extension.java        # BurpExtension entry point
├── model/
│   ├── OwaspCategory.java          # OWASP 2021 categories + background/remediation text
│   └── OwaspFinding.java           # check result (builder)
├── scan/
│   ├── Check.java                  # check interface
│   ├── Checks.java                 # registry of all checks
│   ├── CheckContext.java           # parsed request/response shared across checks
│   ├── FindingListener.java        # bridge to the UI
│   ├── OwaspPassiveScanCheck.java  # runs every check -> AuditIssues
│   ├── ScanCheckRegistration.java  # picks the scanner API the running Burp has
│   ├── ModernScanChecks.java       # Burp 2025.6+ PassiveScanCheck / ActiveScanCheck adapters
│   ├── LegacyScanChecks.java       # older ScanCheck adapter for Burp before 2025.6
│   └── checks/                     # one class per check
├── ui/
│   └── DashboardTab.java           # Swing suite tab
└── util/
    ├── Html.java                   # HTML escaping
    └── Http.java                   # header lookup + marker helpers
src/main/resources/META-INF/services/burp.api.montoya.BurpExtension   # entry-point registration
```

## Adding your own check

1. Implement `com.owasphelper.scan.Check` in `scan/checks/`:

   ```java
   public final class MyCheck implements Check {
       public String id() { return "A0X-my-check"; }
       public List<OwaspFinding> run(CheckContext ctx) {
           List<OwaspFinding> findings = new ArrayList<>();
           // inspect ctx.responseHeaders / ctx.body / ctx.request ...
           return findings;
       }
   }
   ```

2. Register it in `Checks.all()`.

If a finding belongs to one page rather than the whole site, call `.endpointSpecific()` on its builder so the
dashboard lists it per URL path.

`CheckContext` gives you the pre-parsed request, response, headers, body, content-type flags, scheme, and
host so individual checks stay small. Checks must be stateless and thread-safe (Burp calls them on scanner
threads).

## Optional: functional harness

`test/RunChecks.java` runs every check against synthetic requests/responses **without** Burp, by installing a
fake Montoya object factory via reflection. It is not part of the shipped jar. To run it you need the Montoya
jar on the classpath:

```bash
mkdir -p lib
curl -s -o lib/montoya-api-2026.7.jar \
  https://repo1.maven.org/maven2/net/portswigger/burp/extensions/montoya-api/2026.7/montoya-api-2026.7.jar

# compile the extension and the harness
javac --release 17 -cp lib/montoya-api-2026.7.jar -d out $(find src/main/java -name '*.java')
javac --release 17 -cp "out:lib/montoya-api-2026.7.jar" -d testout test/RunChecks.java

# run
java -cp "testout:out:lib/montoya-api-2026.7.jar" RunChecks
```

## Notes and limitations

- Passive checks observe only what is in the traffic; they do not prove exploitability. Reflected-input,
  reflected-CORS-origin and stack-trace findings are **tentative** and need manual confirmation.
- Header/cookie findings are scoped to reduce noise (for example header checks run on HTML responses). Tune
  the checks in `scan/checks/` to fit your target.
- This complements, and does not replace, Burp's native scanner — run both.

## License / attribution

This extension is original code written against PortSwigger's Montoya API. The Montoya API and its example
snippets are © PortSwigger and used under their extension license terms.
