# OWASP Top 10 Helper — Burp Suite extension

A Burp Suite **Professional** and **Community** extension (Java, [Montoya API](https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating))
that **passively** inspects the traffic already flowing through Burp and flags indicators mapped to the
[**OWASP Top 10:2025**](https://top10.owasp.org/2025), or to the 2021 edition if you prefer. Findings are listed
in a dedicated **OWASP Top 10** tab, where you can read the request and response behind each one, send the
request to Repeater, and export a report. In Burp Pro the findings are also added to Burp's **Issues** list,
and one opt-in **active** check (reflected XSS) runs during Burp audits. In Burp Pro the list is also saved in
your project, so it is still there when you reopen it (see [Saved with the project](#saved-with-the-project)).
An optional **AI assistant** can explain a finding, triage the whole list for likely false positives, read
captured traffic for issues the fixed checks miss, and build a test request for Repeater, all using your own
AI provider and key (see [AI assistant](#ai-assistant-optional)).

> **Authorized use only.** Run this only against applications you own or are explicitly permitted to test.
> The **passive** checks inspect responses Burp already received and send nothing of their own. The single
> **active** check (reflected-XSS probe, Burp Pro only) runs only during a Burp audit and injects a benign
> unique marker, not working exploit code, to test whether output encoding neutralises dangerous characters.

## What it checks

The OWASP column shows the 2025 code, with the 2021 code in brackets. The ID is the name the startup banner
lists.

| Check | ID | OWASP 2025 (2021) | Typical severity | Notes |
|---|---|---|---|---|
| Missing CSP / `X-Content-Type-Options` / clickjacking / `Referrer-Policy` / `Permissions-Policy`, and a **weak CSP** (`unsafe-inline`/`unsafe-eval`/wildcard script source) when one is set | `security-headers` | A02 Security Misconfiguration (A05) | Low / Info | HTML responses only |
| HSTS missing, ignored (no valid `max-age`), disabled (`max-age=0`) or short `max-age` | `hsts` | A04 Cryptographic Failures (A02) | Low / Info | HTTPS responses |
| Cookie without `Secure` | `cookie-security` | A04 Cryptographic Failures (A02) | Medium / Low | `Secure` checked on HTTPS |
| Cookie without `HttpOnly` / `SameSite` | `cookie-security` | A02 Security Misconfiguration (A05) | Medium / Low | session-named cookies rated higher; CSRF token cookies (`XSRF-TOKEN`, `csrftoken`) skip the `HttpOnly` check because page script must read them |
| CORS wildcard, `null`, or reflected origin | `cors` | A01 Broken Access Control (A01) | High / Medium / Low / Info | `null` + credentials = High; a reflected origin is a tentative lead, since passive traffic can't show whether untrusted origins are accepted |
| Software/version disclosure (`Server`, `X-Powered-By`, `X-AspNet-Version`, …) | `version-disclosure` | A03 Software Supply Chain Failures (A06) | Low | |
| Database error message in body | `error-messages` | A05 Injection (A03) | Medium | strong SQLi signal |
| Stack trace / verbose error in body | `error-messages` | A10 Mishandling of Exceptional Conditions (A05) | Low (tentative) | |
| Request parameter reflected in response | `reflected-input` | A05 Injection (A03) | Info (tentative) | XSS hunting aid, confirm manually |
| Password field over cleartext HTTP | `password-over-http` | A04 Cryptographic Failures (A02) | Medium | |
| Session token / credential in URL | `token-in-url` | A07 Authentication Failures (A07) | Medium | |
| Mixed content (HTTP sub-resource on HTTPS page) | `mixed-content` | A04 Cryptographic Failures (A02) | Medium | `src="http://…"` |
| Directory listing enabled | `directory-listing` | A02 Security Misconfiguration (A05) | Medium | autoindex pages |
| Technology fingerprint via cookie name | `tech-fingerprint-cookie` | A03 Software Supply Chain Failures (A06) | Info | `PHPSESSID`, `JSESSIONID`, … |
| Secret / sensitive data in body | `sensitive-data` | A04 Cryptographic Failures (A02) | High / Low | private keys, AWS/Slack keys = High; Google API keys and JWTs = Low (Google keys are often public by design, e.g. Firebase) |
| Framework debug page / diagnostic endpoint enabled (Werkzeug debugger, Django `DEBUG=True`, Laravel Ignition, `phpinfo()`, Spring Actuator) | `debug-page` | A02 Security Misconfiguration (A05) | High / Medium | Werkzeug interactive debugger = High (possible RCE); others Medium |
| Open redirect: `Location` built from a request parameter (`next`, `url`, `redirect`, …) | `open-redirect` | A01 Broken Access Control (A01) | Low (tentative) | only when the value is an external-capable URL; confirm with an off-site origin |

### Active check (Burp Pro audits only)

| Check | ID | OWASP 2025 (2021) | Severity | Notes |
|---|---|---|---|---|
| Reflected XSS probe | `reflected-xss` | A05 Injection (A03) | High | injects a benign unique marker + `<"'>` and flags when `<` is reflected **unencoded** in an HTML response |

> The active check runs **only during a Burp audit**, so passive browsing never triggers it. It needs Burp
> Pro's scanner, so Burp Community doesn't have it. It sends one extra request per insertion point containing
> a harmless marker; it does **not** inject working script. Use active audits only against targets you are
> authorized to test.

Each finding comes with detail, remediation guidance, and the request and response it was seen in, with the
evidence highlighted.

### OWASP Top 10 edition

Findings are labelled with the OWASP Top 10:2025 codes by default. To use the 2021 codes, choose
**OWASP Top 10:2021** in the drop-down at the top of the **OWASP Top 10** tab. The choice is saved in Burp's
user preferences, so it applies to every project and survives a restart.

Switching relabels the dashboard list, its summary and later exports straight away, and new Burp issues get
the new codes. Issues already in Burp's Issues list keep the code they were created with, because extensions
can't rename them.

| Kind of finding | OWASP Top 10:2025 | OWASP Top 10:2021 |
|---|---|---|
| Access control (CORS) | A01 Broken Access Control | A01 Broken Access Control |
| Misconfiguration (headers, cookie flags, directory listing) | A02 Security Misconfiguration | A05 Security Misconfiguration |
| Outdated components (version banners, framework cookies) | A03 Software Supply Chain Failures | A06 Vulnerable and Outdated Components |
| Cryptography and transport (HSTS, `Secure` cookies, cleartext passwords, mixed content, exposed secrets) | A04 Cryptographic Failures | A02 Cryptographic Failures |
| Injection (SQL errors, reflected input, XSS probe) | A05 Injection | A03 Injection |
| Session tokens in URLs | A07 Authentication Failures | A07 Identification and Authentication Failures |
| Stack traces and verbose errors | A10 Mishandling of Exceptional Conditions | A05 Security Misconfiguration |

Stack traces move because the 2025 edition added
[A10 Mishandling of Exceptional Conditions](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/),
which includes CWE-209 (error messages containing sensitive information). In 2021 they counted as
Security Misconfiguration.

## Requirements

- **Burp Suite Professional or Community Edition, 2023.10 or later.**
  - **Professional:** the checks run inside Burp Scanner, so findings go to the Issues list as well as the
    dashboard, and the active reflected-XSS check is available. On Burp 2025.6+ the checks register through
    the current scan check API (`PassiveScanCheck` / `ActiveScanCheck`); on older versions they fall back to
    the older `ScanCheck` API. The startup banner's `Scanner API:` line shows which one is in use.
  - **Community:** Burp Community has no scanner, so the extension runs the passive checks itself on the
    responses to Proxy and Repeater requests. Findings appear in the dashboard only, because Community has no
    Issues list, and the active check isn't available.
- **JDK 17** or newer to build. The build targets Java 17 bytecode, the same level as the Montoya API jar;
  Burp runs extensions on its own Java 21+ runtime, which loads it.

## Build

Using the Gradle wrapper (recommended, matches PortSwigger's current template):

```bash
./gradlew jar
```

The extension jar is written to:

```
build/libs/owasp-top10-helper.jar
```

The Montoya API is a `compileOnly` dependency (Burp provides it at runtime), so it is **not** bundled.
The jar contains only this extension's classes.

> **Prebuilt jar:** a ready-to-load jar is committed at `dist/owasp-top10-helper.jar`, so you can download it straight from the repository without building. CI also builds the jar on every push and attaches it to each [GitHub Release](https://github.com/Hydra-0007/burp-extension/releases) and to every CI run as a build artifact. If you change the source, rebuild and refresh the committed jar (or use the CI artifact) so the two don't drift apart.

## Load into Burp

1. **Extensions → Installed → Add**.
2. Extension type: **Java**.
3. Select the jar: one downloaded from the [latest Release](https://github.com/Hydra-0007/burp-extension/releases), or your own build in `build/libs/`.
4. Check the **Output** tab for the startup banner. It prints the Burp edition, how the checks run, the OWASP
   edition in use, how many saved findings it restored, and the registered checks.

To upgrade from an older version, select **OWASP Top 10 Helper** in **Extensions → Installed**, click
**Remove**, then add the new jar. Findings saved in the project stay there, and the new version lists them
again.

Then, in **Burp Pro**, the checks run whenever Burp Scanner audits traffic:

- **Browsing:** by default Burp Pro has a live audit task on the **Dashboard** that passively audits Proxy
  traffic. Browse the application through Burp, and findings appear in the **OWASP Top 10** tab and in Burp's
  Issues list (click **All issues** at the bottom of the window).
- **If the tab stays empty,** check the Dashboard's **Tasks** list. Burp pauses all tasks when you reopen a
  saved project, so resume them with the play/pause button at the top of the list, and make sure the live
  audit task's **Capturing** toggle is on. If there is no live audit task, click **New live task**, choose
  **Passively scan all traffic through Proxy** under **Choose predefined task**, and click **OK**.
- **Repeater:** Burp's default task covers only the Proxy. Repeater requests are checked only if you add
  **Repeater** to the **Tools scope** of a passive live audit task.
- **Traffic from before the extension was loaded:** select the requests in **Proxy → HTTP history** or
  **Target → Site map**, right-click and choose **Do passive scan**.
- **Active reflected-XSS check:** right-click a request and choose **Do active scan**, or start a scan from
  the Dashboard, against a target you are authorized to test. Passive auditing never runs it.
- Extension scan checks are on by default in scans. If a scan doesn't run them, open the scan launcher's
  **Scan configuration** tab and check **Audit configuration → Scan checks → Extension**.

In **Burp Community**:

- Browse the application through Burp's proxy, or send requests from Repeater. Findings appear in the
  **OWASP Top 10** tab as the responses arrive.
- Only Proxy and Repeater traffic is checked. Other tools, such as Intruder, and requests made by other
  extensions are skipped, so attack traffic doesn't flood the list.
- The checks run on two background threads, so they don't slow down browsing. If more than 64 MB of responses
  is waiting to be checked, for example during a burst of large downloads, new responses are skipped and the
  extension's **Output** tab says how many.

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
forms) are listed once per URL path, so the same bug on `/search` and `/profile` shows as two rows.

Select a row to see it in the tabs below the list:

- **Advisory**: the issue detail, remediation and background.
- **Request** and **Response**: the messages behind the finding, in Burp's own read-only viewers, with the text
  the finding points at highlighted (for example the `Access-Control-Allow-Origin` header or the SQL error
  message) and the viewer scrolled to it, so the exact spot is on screen even far down a long message (the
  scroll-to needs Burp 2025 or later; on older Burp the highlight still shows). Findings about something
  missing, such as a header, have nothing to highlight. The messages are kept on disk, in Burp's temporary
  files or the project file, rather than in memory.
- **AI analysis**: the reply from the optional AI assistant, once you ask it about the finding (see
  [AI assistant](#ai-assistant-optional)).
- **AI Chat**: a back-and-forth conversation with your AI provider about the selected finding and its request
  and response, with quick-question buttons and a **Send request to Repeater** button for any request the AI
  writes (see [Chat about a finding](#chat-about-a-finding)).
- **Activity log**: a timestamped record of the background work the dashboard starts, so you can see what the
  extension and the AI are doing. It logs scans and AI tasks when they start, finish or fail, and AI lines
  name the model, so you can tell when finding data was sent to a provider. It does not log every request as
  you browse, only the actions you trigger here. The log is in memory only (not saved) and has a **Clear log**
  button.

Right-click a row for:

- **Send to Repeater**: opens the request in a new Repeater tab named after the finding.
- **Copy URL**: copies the row's URL to the clipboard.
- **Ask AI about this finding**: sends the finding to your configured AI provider and shows the reply in the
  **AI analysis** tab (see [AI assistant](#ai-assistant-optional)).
- **AI: build a test request** and **Send AI test request to Repeater**: ask the AI for a request that would
  confirm the finding, then open it in Repeater (see [AI assistant](#ai-assistant-optional)).
- **Mark as false positive** / **Not a false positive**: dismiss a finding you've judged wrong, or restore it
  (see [Marking a false positive](#marking-a-false-positive)).

The **AI** column shows the verdict from **Review listed findings** (blank until you run it).

The toolbar has the OWASP edition drop-down (see [OWASP Top 10 edition](#owasp-top-10-edition)), the two scope
filter buttons described below, **Show false positives** (see [Marking a false positive](#marking-a-false-positive)),
**Scan captured traffic** and **Crawl & scan site...** (see [Scanning on demand](#scanning-on-demand)),
**Checks...** (see [Turning checks on and off](#turning-checks-on-and-off)),
**Export...** (see [Exporting a report](#exporting-a-report)), the
**AI ▾** menu (see [AI assistant](#ai-assistant-optional)), **AI Scope**, which opens a whole-scope recon
report and chat in its own window (see [Analyze the scope](#analyze-the-scope-recon--workflow)), the
**Access check ▾** menu (see
[Access-control check](#access-control-check-two-users)), and **Clear**, which asks for confirmation and then
removes every finding from the list and, in Burp Pro, from the project.

### Turning checks on and off

**Checks...** opens a dialog listing every check with a tick box, so you can switch individual checks off (for
example to silence a noisy one for a particular target) without rebuilding the extension. **Enable all** and
**Disable all** toggle the whole list at once. The choice is saved in Burp's user preferences, so it applies to
every project and survives a restart, and it takes effect on the next scan or live response — findings already
listed stay. The active reflected-XSS check appears in the list in Burp Professional (Burp Community has no
scanner to run it).

Two buttons filter the list by Burp's target scope:

- **Show only in-scope** lists only findings whose URL is in scope. The summary then counts what is shown,
  for example `In-scope findings: 3 of 6`.
- **Show all websites** (the default) lists every finding, including third-party sites that passed through
  Burp.

The list updates as soon as you change the scope. If a finding listed once per host was first seen on an
out-of-scope URL, such as the `http://` redirect of an in-scope `https://` site, the row switches to the
next in-scope URL where the same finding turns up, so the filter doesn't hide it.

### Marking a false positive

When a finding is wrong for your target, right-click its row and choose **Mark as false positive**. A small
box asks for an optional reason. To dismiss several at once, select them first (Ctrl-click for individual
rows, Shift-click for a range), then right-click and choose **Mark … findings as false positive**; the reason
you type applies to all of them. The row is then:

- **hidden** from the list,
- **left out of reports** (**Export...**) and of the AI **Review listed findings**, even while it is shown,
- **not added to Burp's Issues list** by later scans (Burp Pro), and
- **not re-listed** when a later **Scan captured traffic** or live response finds the same thing again, or
  when you reopen the project.

A finding is matched by the same identity the list groups rows under: its host, its issue, its OWASP category,
and, for a per-page finding, its URL path. So marking "Missing Content-Security-Policy header" on one host
doesn't hide it on another, and marking a per-page issue on `/search` doesn't hide it on `/profile`. To silence
a whole check everywhere instead, turn it off in **Checks...**.

**Show false positives** on the toolbar brings the hidden rows back into view, greyed, so you can review them;
the summary shows how many there are. To treat them as real again, select one or more and choose **Not a false
positive**. In Burp Pro the marks are saved in the project, so they survive a reload and a restart; in Burp
Community (no project file) they last until the extension reloads. **Clear** keeps your marks by default (so a
re-scan doesn't bring dismissed findings back) and offers a tick box to forget them.

### Scanning on demand

Normally findings appear as you browse. Two toolbar buttons let you start a scan yourself instead of waiting
for live traffic. A status line under the toolbar shows progress.

**Scan captured traffic** (all editions) re-runs the passive checks over everything Burp has already captured,
its **Proxy history** and **Site map**, including pages you visited before loading the extension. It sends
**no new requests** to the target, so it is safe to run any time. A dialog lets you limit it to Burp's target
scope (on by default). New findings are added to the list; anything already listed is not duplicated. Findings
appear in the **OWASP Top 10** tab. Unlike Burp's own **Do passive scan**, this drives the dashboard directly
and does **not** add entries to Burp's **Issues** list, but it also works in Burp Community, which has no
scanner and no such menu. In Burp Professional, to populate the Issues list as well, select the requests in
Burp and choose **Do passive scan**, which runs these same checks through Burp Scanner.

**Crawl & scan site...** (Burp Professional only) hands a start URL to Burp's own scanner:

- Burp **crawls** the site from that URL, visiting pages and following links, adding what it finds to Burp's
  site map. The Montoya crawl runs no checks of its own, so once the crawl settles this extension runs its
  **passive** checks over what Burp has then captured **for that host** (and its subdomains) in the Proxy
  history and site map, so a crawl of one site doesn't sweep in findings from unrelated browsing. New findings
  appear in the **OWASP Top 10** tab. A status line reports progress. (The passive pass drives the dashboard;
  Burp's own crawl and active audit are what add to the **Issues** list.)
- Tick **Also actively audit** to additionally run an **active** scan, which sends real attack payloads
  (SQL-injection probes, the reflected-XSS canary, and Burp's own active checks) against the start URL and the
  in-scope site map. A second confirmation is required, because this attacks the target. That confirmation now
  states exactly how many requests will be attacked and across how many hosts, not just the start URL, so you
  can see the blast radius before you agree.

Both crawling and active auditing send traffic to the site, so the button is disabled in Burp Community (no
scanner) and both actions warn you to only scan targets you are authorized to test. Burp runs the crawl and
audit in its own task engine: watch progress on Burp's **Dashboard**, and findings arrive in the **OWASP Top
10** tab and the **Issues** list as the scan proceeds.

> The passive pass after a crawl waits for the crawl to settle using Burp's crawl request count, because the
> Montoya API has no crawl-completion callback. On a long crawl it runs once the count stops rising; verify
> the timing suits your target.

> The passive checks look for indicators in traffic. On their own they do not find logic flaws such as broken
> access control (IDOR), authentication bypass or privilege escalation. The
> [access-control check](#access-control-check-two-users) below tests for one of these (access control) by
> re-sending requests as a second user; the rest still need testing by hand in Repeater and Intruder.

### Access-control check (two users)

The passive checks can't prove an [IDOR](https://owasp.org/www-community/attacks/Insecure_Direct_Object_Reference)
or a missing authorization check: one captured request only shows that a user reached their own data, not
whether someone else could reach it too. The **Access check ▾** menu answers that by re-sending requests as a
different user and comparing the responses, the way Burp add-ons such as Autorize do. It **sends real traffic**
to the target, so use it only where you are authorized.

1. **Set second user session...** — paste a second account's `Cookie` header value (and, if the site uses one,
   its `Authorization` header value). It is kept in memory only, never saved, and used only when you run the
   check. **Test session** here re-sends one captured, logged-in `GET` with the session and again without it,
   and tells you whether the session looks **active** (logged in), **invalid or expired** (the server returned
   a login/denied page — re-copy the cookie), or **can't tell** (the test page may be public). Run this first:
   an expired session makes every request look "blocked", so real issues would be missed.
2. **Check captured traffic...** — re-sends the captured, in-scope requests that **were themselves
   authenticated** (an anonymous request's page is public, so there's nothing to test). For each it swaps in
   the second user's session and, if you leave the box ticked, also sends the request with **no session** to
   find endpoints that need no login at all. Only `GET`, `HEAD` and `OPTIONS` are sent unless you tick the box
   to allow `POST` and other methods (which may change data). Up to 20 requests are tested; the re-sent
   requests go through Burp and show in **Logger**.

How a pair of responses is judged:

- **Same response** (both a success, bodies identical bar whitespace) → a finding tagged `[access check]`,
  High, marked firm: the second user, or an unauthenticated client, received the first user's data.
- **Blocked** (the re-sent request got `401`/`403`, a redirect to a login page, or an access-denied message) →
  nothing; access control held.
- **Close but not identical** (both a success, similar size) → a tentative lead to compare by hand (Burp
  Comparer helps), because the tool can't be sure.

Before a second-user match is reported as broken access control, the request is also sent with **no session**:
if that anonymous request receives the same data, the endpoint is simply **public** (a pricing page, an SPA
shell, a public API), so no finding is raised. The second user's session is applied by **replacing** the
request's `Cookie` and `Authorization`; any auth header the second user didn't supply is **removed**, so the
first user's own credential never rides along and makes every endpoint look vulnerable.

Findings go to the **OWASP Top 10** tab like any other (access-control ones under A01, missing-authentication
ones under A07), with the re-sent request and response as the evidence. A response's body is **never** copied
into the finding text, so site data stays out of the advisory and any report. These are **leads to confirm**,
not proof: verify each one. A **Cancel task** button stops a run after the request in progress. The check runs
in every edition, because it uses Burp's request sending, not the scanner.

If **every** request re-sent as the second user comes back refused, the run warns you: that happens when the
app enforces access control everywhere (good), but also when the second user's session has expired (so nothing
could be tested). If you see that warning, use **Test session** to check the cookie and run again.

> Re-sending a request as another user can repeat an action the request performs. Keep the default of
> `GET`/`HEAD`/`OPTIONS` only unless you understand what the other requests do, and never run this against a
> target you are not authorized to test.

### Saved with the project

In Burp Pro, each finding is saved in the project as soon as it is listed, together with the request and
response behind it. When you reopen the project, or reload the extension, the **OWASP Top 10** tab lists the
saved findings again, and the startup banner's `Saved findings:` line says how many it restored. Restored
findings keep the time they were first seen, and seeing one again doesn't add a second row.

- **Burp Pro with a project file:** nothing to do. Burp writes the findings into the project file along with
  the rest of the project.
- **Burp Pro with a temporary project:** Burp keeps a temporary project in memory and discards it when you
  exit. To keep the findings, choose **Project > Save copy** before closing Burp, include the extensions' data
  in the copy, and open that copy next time.
- **Burp Community:** Community has no project files, so nothing is saved and the list starts empty each time
  the extension loads. Export a report to keep the findings.

**Clear** asks first, then deletes the findings from the project as well as from the list, so they don't come
back when you reopen it.

Burp keeps extension data under the extension's name, so a newer build of this jar lists the findings saved by
an older one. **AI Chat** conversations are saved in the project too, next to their finding, and come back
with it; the one-off replies in the **AI analysis** tab are not saved, so ask again after a restart. The
saved conversations contain the redacted request and response text that was discussed. The saved requests
and responses can contain cookies and tokens, like the HTTP history Burp already keeps in the project file.

## Exporting a report

**Export...** saves the findings currently listed as an HTML, CSV or JSON file, so with **Show only in-scope**
on, only in-scope findings are exported. Pick the type in the save dialog's file type list, or type a file
name that ends in `.html`, `.csv` or `.json`.

Reports list the findings by OWASP category, then by severity, host and URL, and use the codes of the edition
selected in the drop-down.

- **HTML**: a table of counts per category and severity, then each category's background followed by its
  findings with detail and remediation. It opens in any browser.
- **CSV**: one row per finding, with the columns `OWASP`, `OWASP category`, `Severity`, `Confidence`, `Issue`,
  `Host`, `URL`, `First seen`, `Detail` and `Remediation`. Detail and remediation are plain text.
- **JSON**: the same fields for each finding (`owasp`, `owaspCategory`, `severity`, `confidence`, `issue`,
  `host`, `url`, `firstSeen`, `detail`, `remediation`), plus `tool`, `generated`, `owaspEdition`, `shown` and
  `findingCount`. Times are ISO 8601 with the UTC offset.

Reports never contain the raw requests or responses, so cookies and tokens from the traffic stay out of the
file. The finding's `URL` has its sensitive query values and secret token shapes redacted too (for example a
`?access_token=` or a session id in the URL becomes `[redacted]`), while ordinary parameters such as `?q=` and
`?page=` are kept, so a token carried in the URL doesn't leak into an exported report. Finding text can include
values from the tested site, so the HTML report carries a
Content-Security-Policy that blocks scripts, and CSV cells that start with `=`, `+`, `-`, `@`, a tab or a
carriage return get a leading `'` so spreadsheets don't run them as formulas.

## AI assistant (optional)

The assistant does several things, all from the **AI ▾** menu or a finding's right-click menu. It is **off by
default** and uses **your own** AI, not Burp's built-in AI, so it works in both Burp Professional and Community
and on any Burp version, and needs no Burp AI credits. Every feature only **reads** traffic and sends nothing
to the target, **except "Analyze & test a request"**, which actively sends requests (see the warning there).

- **Explain a finding** — tell you whether it's likely real, how to confirm it by hand, and the fix.
- **Review listed findings** — triage the whole list, marking each as likely real, likely a false positive, or
  uncertain, in a new **AI** column.
- **Find issues in captured traffic** — read the captured requests for problems the fixed checks miss,
  including logic/access-control flaws (IDOR, authorization gaps) the response shows, and add them as leads
  tagged `[AI]`, each with the quote from the traffic it rests on.
- **Build a test request** — write a request that would confirm a finding, ready to send to Repeater.
- **Chat about a finding** — hold a back-and-forth conversation about one finding and its request/response in
  the **AI Chat** tab, with follow-up questions. Reads only; the conversation is saved in the Burp project
  (see [Chat about a finding](#chat-about-a-finding)).
- **Analyze the scope** — map the whole in-scope captured traffic into a recon report (what the app is, its
  flows, what to test) and chat about it for ideas, in the **AI Scope** window (see
  [Analyze the scope](#analyze-the-scope-recon--workflow)). Reads only; sends only the redacted shape, no
  values.
- **Analyze a specific request** — right-click any request in Burp (Proxy history, Repeater, Site map, ...)
  and send it to the AI to check that one request, even if nothing flagged it. Reads only; sends nothing.
- **Analyze & test a request (sends traffic)** — the active version of the above: the AI builds test requests,
  the extension **sends them to the target** (in-scope only, after a confirmation), and the AI judges the
  responses, adding anything it finds as `[AI test]` leads. This is the only AI feature that attacks the
  target, so use it only where you are authorized.
- **Send a request to AI chat** — right-click any request in Burp and choose **Send request to AI chat** to
  open it in a standalone chat window and discuss it with your AI provider. Reads only; sends nothing to the
  target. The conversation is ad-hoc and memory-only (not saved in the project), unlike the per-finding
  [AI Chat](#chat-about-a-finding) tab (see [Send a request to AI chat](#send-a-request-to-ai-chat)).

Out of the box it is set up for a **local model served by [Ollama](https://ollama.com)** on your own
machine (`http://localhost:11434/v1`, suggested model `qwen2.5-coder:7b`), so no API key is needed and **no
finding data leaves your computer**. You can switch to a cloud provider in the settings if you prefer. The
whole-list features send one request per finding or per captured request, so a local model can be slow; they
are capped (60 findings for a review, 20 requests for a traffic scan) to keep a run bounded. A **Cancel task**
button appears next to the status line while a review, traffic scan or access-control check runs and stops it
after the item in progress.

### Set it up

Open **AI ▾ → Settings...** on the **OWASP Top 10** tab and fill in:

- **Enable the AI assistant** — the on/off switch.
- **Provider** — picking one fills in a sensible **Base URL** and a suggested **Model**:
  - **OpenAI** — `https://api.openai.com/v1`
  - **Google Gemini** — its OpenAI-compatible endpoint, `https://generativelanguage.googleapis.com/v1beta/openai`
  - **Anthropic Claude** — its OpenAI-compatible endpoint, `https://api.anthropic.com/v1`
  - **Ollama (local)** — `http://localhost:11434/v1`, for a model on your own machine (no key needed); this
    is the **default**, with `qwen2.5-coder:7b` as the suggested model
  - **Custom** — any other OpenAI-compatible endpoint (a local gateway, a proxy, another vendor)
- **API key** — sent as a `Bearer` token. Leave it blank to read the `OWASP_HELPER_AI_KEY` environment
  variable instead, so the key is not written to disk (see below).
- **Model** — a drop-down you can also type into. Click **Detect local AI** (see below) to fill it with the
  models your running server actually has, or type a model name yourself. **Model names change over time and
  providers retire old ones**, so the suggested values are only a starting point: set a model your account can
  actually use. For a cloud provider, check its current model list if a request is rejected with an
  "unknown model" error.
- **Max tokens** — the longest reply, in tokens. **Leave it blank to let the provider decide**, which the
  cloud presets do. Current cloud models think before answering and that thinking counts against this limit,
  so a small cap can be used up before any answer is written, giving an empty reply; the extension reports
  that clearly and tells you to raise or clear the cap. A number is still useful for a local model, to stop a
  slow machine producing a very long reply (the local presets suggest `1024`). Sent to OpenAI's own API as
  `max_completion_tokens` and to every other provider as `max_tokens`.
- **Temperature** — blank sends `0` on the review, issue-discovery and test-probe tasks, so the same request
  gives the same answer instead of a new set of leads each run, and leaves chat and explanations to the
  provider default. If a model accepts only its own default temperature (some reasoning models answer HTTP
  400 to any other value), the extension retries without one and stops sending it to that model. A value you
  type applies to every task; lower is more focused (`0.2` suits security work). Must be between 0 and 2.
- **Request strict JSON from the model** — on by default. The review, issue-discovery and test-request tasks
  ask the provider to reply with strict JSON (the OpenAI-compatible `response_format` field) so the reply is
  parsed reliably rather than scraped out of prose. Providers that don't recognise the field ignore it; turn
  this off only for the rare endpoint that rejects it.

**Detect local AI** asks a server running on your machine which models it has, so you don't have to remember
or type model names, which is handy when you keep several. It probes the Base URL you entered and the usual
local ports (Ollama `11434`, LM Studio `1234`, Jan `1337`, llama.cpp/LocalAI `8080`) for an OpenAI-compatible
`/models` list. The first one that answers fills in its Base URL and loads its models into the **Model**
drop-down, with the first selected; pick another if you like, then **Save**. If nothing answers, start your
server (for example `ollama serve`) or type the Base URL, then try again. Detection only reads the model
list; it sends no finding data.

Click **Test connection** to send one tiny prompt and check the setup. Settings are saved in Burp's user
preferences, so they survive restarts.

All providers are reached through the **OpenAI "chat completions"** format, so one setup works for all of
them. Anthropic is used through its OpenAI-compatible endpoint rather than its native Messages API.

### Analyze the scope (recon & workflow)

AI Scope points the AI at the whole in-scope captured traffic (not one finding) and builds a recon picture of
the target, then lets you chat about it.

Click **AI Scope** on the **OWASP Top 10** toolbar. It opens in its own window, so the report and the chat
have room to read; you can resize or maximise the window, or move it to another screen. Closing the window
only hides it: the report and chat are still there when you click **AI Scope** again.

In that window, click **Analyze scope**. A dialog offers two ways to get the traffic:

- **Use already-captured in-scope traffic** (default; sends nothing) — summarises what Burp has already
  captured in scope. Browse the target through Burp first so there is something to analyse.
- **Crawl the in-scope site first, then analyse** (Burp Professional; **sends traffic**) — enter a start URL;
  Burp crawls from it, and once the crawl settles the analysis runs over what it captured.

Tick **Deep analysis** in that dialog for a big site: instead of one call over everything, the extension
analyses each functional area (by path, for example `/api`, `/admin`, `/auth`) in its own AI call and then
combines the notes. It covers more endpoints in more depth, but makes several calls, so it is slower and (on a
cloud provider) costs more — leave it off for small sites.

The extension builds a compact, **redacted** map of the attack surface — hosts, endpoints (path ids shown as
`{id}`), request-method and parameter **names with their value type** (for example `id:numeric`, `token:jwt` —
the type, never the value), response statuses, which endpoints need a session, server/tech fingerprints, and
behaviour signals (`cors`, `graphql`, `api-v2`, `reflects-input`). It contains **no values, bodies or
secrets**, so site data stays out of the prompt. At most 150 endpoints are summarised. The AI turns that into
a plain-text report: what the application appears to be, its main user flows, notable endpoints and parameters,
likely tech stack, and a prioritised list of what to test (mapped to the OWASP Top 10). If you ran it before
in this session, a line at the top lists the endpoints **new since the last analysis**.

Buttons by the report:

- **Test checklist** — asks the AI for a concrete, copy-pasteable test checklist (Markdown `- [ ]` tasks
  grouped by OWASP category), shown under the report.
- **Export report** — saves the report and checklist as a Markdown, HTML or text file.

Then **chat** about the scope in the same window. Ask your own questions, or use the quick buttons — *User flows*,
*Where to test IDOR*, *Injection points*, *Auth weaknesses*, *Ideas to try*. The **Focus endpoint** drop-down
pulls one endpoint's (redacted) request and response into the conversation, so you can drill into it; with an
endpoint focused, **Send request to Repeater** opens a request the AI writes (with the real headers restored
from that endpoint). The chat sends only the redacted summary (plus the focused endpoint, if any) as its
context. It is **read-only**: it never sends traffic to the target (only the optional crawl does), and its
suggestions are **ideas to confirm**, not proof. Replies are shown as plain text.

In Burp Pro the report and the scope chat are **saved in the project**, so they return when you reopen it (the
drill-down list is rebuilt the next time you analyse). While the AI analysis runs, a **Cancel task** button
appears next to **Export report** in the AI Scope window.

### Use it

- **Explain one finding:** right-click it and choose **Ask AI about this finding**. The reply appears in the
  **AI analysis** tab under the list, in three parts: an assessment (likely true or false positive, with a
  reason), how to confirm it manually, and the key fix.
- **Review the whole list:** choose **AI ▾ → Review listed findings**. Each listed finding gets a verdict in
  the **AI** column (Likely real / False positive? / Uncertain), and the **AI analysis** tab shows the counts
  and the reason for each. It reviews the findings currently shown, so the scope filter applies. Verdicts are
  advisory and are not saved; run it again after a restart.
- **Find issues in captured traffic:** choose **AI ▾ → Find issues in captured traffic**. The AI reads the
  captured requests (optionally in-scope only) and adds anything it spots as a finding tagged `[AI]`, marked
  tentative. These are **leads to confirm**, not confirmed bugs, and can include logic flaws the fixed checks
  cannot detect. To keep guesses out of the list:
  - Static files, `OPTIONS` requests, redirects and other 3xx answers, and 404 pages are skipped, since they
    carry no application data.
  - Every lead must quote text that is really in the request or response the AI was shown. The quote is
    listed in the lead's advisory and highlighted in the **Request** or **Response** tab. An access-control or
    logic lead must quote the response, because an ID in the request proves nothing on its own.
  - Leads about what the built-in checks already report from the raw traffic (security headers, HSTS, cookie
    flags, CORS, version banners, framework cookie names), about what one request can't show (rate limiting,
    brute-force protection, lockout, CSRF, session expiry), "nothing found" notes and Info-level leads are
    dropped.
  - You choose how many leads to keep per request, in the dialog that opens each time you start a run (1 to
    20, default 3). The dialog starts from the number you chose last time, until the extension reloads. If
    you allow many on a local model, raise **Max tokens** too, so a long reply isn't cut off before it ends.
  - Configuration and outdated-component leads are listed once per host, like the built-in header checks.
    Other leads are listed once per URL path, and a reworded copy of a lead (for example "Possible IDOR: user
    id" after "Potential IDOR on user ID") joins the existing row.
- **Build a test request:** right-click a finding and choose **AI: build a test request**. The suggested raw
  request appears in the **AI analysis** tab; right-click again and choose **Send AI test request to Repeater**
  to open it in Repeater. Review it before sending, and only test targets you are authorized to test.
- **Analyze a request you noticed:** when you see a suspicious request anywhere in Burp — **Proxy → HTTP
  history**, **Repeater**, **Target → Site map** — right-click it and choose **Extensions → OWASP Top 10
  Helper → Analyze request with AI** (select several rows to analyze them together). The AI reads the request
  and adds anything it spots to the list as `[AI]` leads, with a summary in the **AI analysis** tab. The
  leads follow the same rules as **Find issues in captured traffic** (a quote from the traffic, no built-in
  topics, up to 3 leads per request), but nothing you picked is skipped. From a lead you can then **AI: build
  a test request** to try it in Repeater. It does not send anything to the target; it only reads the request
  you picked.
- **Analyze & test a request (sends traffic):** right-click a request and choose **Extensions → OWASP Top 10
  Helper → Analyze & test ... with AI (sends traffic)**. A dialog shows how many in-scope requests will be
  tested, lets you set **how many requests may be sent this run** (default 3, editable each time, capped at the
  first 20 in-scope requests), and whether **non-GET/POST methods** (`PUT`, `DELETE`, `PATCH`, and other
  state-changing verbs) are allowed (off by default, so only `GET`, `HEAD`, `OPTIONS` and `POST` probes are
  sent). On confirm, the AI
  builds probe requests, the extension **sends them to the target**, and the AI judges each response, adding
  `[AI test]` leads with the sent request and response as evidence (the proof highlighted). Only **in-scope**
  requests are tested, sent requests go through Burp and show in **Logger** (not in Proxy history, which only
  records traffic through the proxy listener), and a **Cancel task** button stops the run. Each probe is
  **pinned to the request you picked**: the extension forces the original method, path and `Host` onto it, so
  the AI can vary only the query, headers and body and cannot send your session to a different endpoint or
  virtual host even if the target's own response tries to steer it there. This actively attacks the target —
  use it only where you are authorized.
- **Send a request to AI chat:** right-click any request in Burp (Proxy history, Repeater, Site map, ...) and
  choose **Extensions → OWASP Top 10 Helper → Send request to AI chat** (see
  [Send a request to AI chat](#send-a-request-to-ai-chat)).

### Send a request to AI chat

When you want to talk through a specific request you noticed — not one tied to a finding — right-click it in
Burp and choose **Send request to AI chat**. It opens a standalone **AI Chat** window seeded with that request
(and its response, if the row has one) as the conversation's context, so you can ask about it, request a probe
for Repeater, and follow up.

- It works like the per-finding [AI Chat](#chat-about-a-finding): the context is redacted by the same
  [redactor](#privacy-and-safety), the **Send to AI** tick boxes drop parts you don't want to send (the
  **Finding** box is off, since there is no finding), replies are shown as plain text, and a request the AI
  writes can be sent to Repeater.
- It is **read-only** — it never sends traffic to the target — and the conversation is **ad-hoc and
  memory-only**: it is not saved in the Burp project, and sending another request replaces it. The window can
  be resized, maximised or moved to another screen; closing it keeps the chat until the extension reloads.
- If several rows are selected, the first request is used, since a chat is one conversation about one request.

### Chat about a finding

Select a finding and open the **AI Chat** tab under the list to hold a conversation about it. Unlike the
one-shot **Ask AI about this finding**, the chat keeps the back-and-forth, so you can ask follow-ups.

- **What it sends.** The first message carries the finding and its request and response, redacted by the same
  [redactor](#privacy-and-safety) as every other AI feature. The **Send to AI** tick boxes (**Finding**,
  **Request**, **Response**) let you drop any part — useful when the response is large and you only want to
  discuss the request. Each later message re-sends the conversation so the model keeps the thread; a long
  chat is trimmed to fit, but the first message (the evidence) and your newest question are always kept.
- **Quick questions.** Buttons across the bottom ask the common ones in one click — *Is it real?*, *How to
  confirm*, *Test request*, *Impact*, *Fix*, *Report* — or type your own (Enter sends, Shift+Enter adds a
  line).
- **Send request to Repeater.** When a reply contains a raw HTTP request, the **Send request to Repeater**
  button opens it in Repeater, restoring the real `Cookie` and `Authorization` headers and query-string values
  the AI only saw redacted (as [build a test request](#use-it) does). Review it before sending; only test
  authorized targets.
- **Read-only.** The chat never sends traffic to the target itself; only Repeater does, when you choose.
- **Saved with the project.** Each finding's conversation is saved in the Burp project (Burp Pro) and comes
  back when you reopen it, next to the finding (see [Saved with the project](#saved-with-the-project)). In
  Burp Community, which has no project storage, chats stay in memory and are lost when the extension reloads.
- **Stop** interrupts a reply in progress. Replies are shown as plain text (HTML-escaped), so a reply can
  never make the panel fetch remote content.

### Privacy and safety

- It runs **only when you click**. Nothing is sent while you browse. All AI features only **read** traffic
  except **Analyze & test a request**, which sends requests to the target (in-scope only, after a
  confirmation, capped per run, with non-GET/POST methods blocked by default).
- Each request contains just one finding (or one captured request, for "Find issues in captured traffic") with
  its request and response, with **sensitive headers blanked** (`Cookie`, `Authorization`, CSRF and session
  headers; `Set-Cookie` keeps the cookie's name and its attributes such as `Secure`, `HttpOnly` and
  `SameSite`, so the AI can judge them, and loses only the value, as does any attribute that isn't in its
  expected shape), **sensitively-named parameters blanked** in the URL query string and in form, JSON,
  multipart and XML bodies (for example `password`, `token`, `otp`, `sessionid`, an OAuth `code`, a request
  `signature`, an Azure `sig`), common **secret token shapes redacted** (API keys, bearer tokens, private
  keys including encrypted ones, JWTs, GitHub/Stripe/OpenAI key formats, and session ids such as a
  `jsessionid` carried in the path), and the messages **truncated**. The finding's own **URL is redacted the same way**
  (sensitive query values and secret shapes blanked) on every AI feature and in exported reports, so a token
  in the URL never leaves the machine. Reports and prompts never include your full session. This applies even
  with a local model, because an AI-suggested finding's text can be exported to a report.
- When you send an AI-built test request to Repeater, the redacted `Cookie` and `Authorization` header values
  and redacted query-string values (for example `?api_key=`) are restored from the original request, so the
  test runs authenticated. The body can still be redacted or truncated, so review it before sending.
- The call to the AI goes **straight to the provider you configured, not through Burp's proxy**, so it doesn't
  show up in your target's history. (The test requests that **Analyze & test** sends are the exception: those
  go through Burp to the target on purpose, so you can see them in Burp's **Logger**.)
- The AI's answer is shown as plain text (HTML-escaped) and can be wrong — treat it as a lead, and confirm
  findings yourself.
- Using a cloud provider sends finding data to that third party and spends your own account's credits. For
  client engagements, check that your rules allow this; for sensitive work, a local **Ollama** model keeps
  everything on your machine.

## Project layout

```
src/main/java/com/owasphelper/
├── OwaspTop10Extension.java          # BurpExtension entry point
├── model/
│   ├── OwaspCategory.java            # kinds of finding, their 2025 and 2021 codes, background/remediation text
│   ├── OwaspEdition.java             # the OWASP Top 10 editions (2025, 2021)
│   └── OwaspFinding.java             # check result (builder)
├── settings/
│   └── EditionSetting.java           # the chosen edition, saved in Burp's user preferences
├── store/
│   ├── FindingStore.java             # saves the findings and false-positive marks in the Burp project, reads them back
│   ├── SavedFinding.java             # one finding read back from the project
│   ├── FalsePositive.java            # one false-positive mark read back from the project
│   └── ScopeState.java               # the saved AI Scope report, summary and chat
├── ai/
│   ├── AiProvider.java               # provider presets (OpenAI, Gemini, Anthropic, Ollama, custom)
│   ├── AiSettings.java               # AI configuration, saved in Burp's user preferences
│   ├── AiClient.java                 # OpenAI-compatible chat-completions call over the JDK HTTP client
│   ├── FindingPrompt.java            # builds the system/user prompt for the "explain a finding" reply
│   ├── AiTasks.java                  # review, find-issues, test-request and scope-analysis prompts + parsing
│   ├── AttackSurface.java            # summarises captured traffic into a redacted attack-surface map (no values)
│   ├── ChatMessage.java              # one AI Chat turn (role + text)
│   ├── ChatSession.java              # one finding's chat: turns, attached context, history trimming
│   ├── Redactor.java                 # strips secrets and trims evidence before it is sent
│   └── AiException.java              # a failed AI request, with a user-facing message
├── scan/
│   ├── Check.java                    # check interface
│   ├── Checks.java                   # registry of all checks
│   ├── CheckContext.java             # parsed request/response shared across checks
│   ├── FindingListener.java          # bridge to the UI
│   ├── FalsePositiveFilter.java      # lets the scan check skip findings the user marked a false positive
│   ├── AccessControl.java            # two-user access check: rewrite auth, compare responses, build findings
│   ├── OwaspPassiveScanCheck.java    # runs every check -> AuditIssues + dashboard
│   ├── WebsiteScanner.java           # on-demand scans: re-check captured traffic; crawl/audit a site (Pro)
│   ├── CommunityTrafficScanner.java  # Burp Community: runs the checks on Proxy and Repeater traffic
│   ├── ScanCheckRegistration.java    # picks the scanner API the running Burp has
│   ├── ModernScanChecks.java         # Burp 2025.6+ PassiveScanCheck / ActiveScanCheck adapters
│   ├── LegacyScanChecks.java         # older ScanCheck adapter for Burp before 2025.6
│   └── checks/                       # one class per check
├── report/
│   ├── ReportFormat.java             # HTML, CSV, JSON
│   ├── ReportEntry.java              # one exported dashboard row
│   └── ReportWriter.java             # builds the report text
├── ui/
│   ├── DashboardTab.java             # Swing suite tab: findings list, message viewers, menu, export, Ask AI
│   ├── ActivityLog.java              # the "Activity log" tab: timestamped record of scans and AI tasks
│   ├── ChatPanel.java                # the "AI Chat" conversation (per-finding tab, and ad-hoc request chat)
│   ├── ScopePanel.java               # the AI Scope page: whole-scope recon report + chat
│   ├── PopOutWindow.java             # reusable pop-out window for the AI Scope page and the request chat
│   ├── AiContextMenu.java            # right-click analyze / analyze & test / send-to-AI-chat in Proxy, Repeater, Site map
│   └── AiSettingsDialog.java         # dialog for the AI provider, key and model
└── util/
    ├── Html.java                     # HTML escaping + plain-text conversion
    ├── Http.java                     # header lookup + marker helpers
    └── Json.java                     # tiny JSON quoter and parser for AI requests/responses
src/main/resources/META-INF/services/burp.api.montoya.BurpExtension   # entry-point registration
```

## Adding your own check

1. Implement `com.owasphelper.scan.Check` in `scan/checks/`:

   ```java
   public final class MyCheck implements Check {
       public String id() { return "my-check"; }
       public List<OwaspFinding> run(CheckContext ctx) {
           List<OwaspFinding> findings = new ArrayList<>();
           // inspect ctx.responseHeaders / ctx.body / ctx.request ...
           // findings.add(OwaspFinding.of(OwaspCategory.SECURITY_MISCONFIGURATION, "My issue")
           //         .severity(AuditIssueSeverity.LOW).detail("<p>...</p>").build());
           return findings;
       }
   }
   ```

2. Register it in `Checks.all()`.

Pick the finding's category from `OwaspCategory`, and keep OWASP codes out of the issue name and detail. The
dashboard, Burp issues and reports add the code for the edition the user selected.

If a finding belongs to one page rather than the whole site, call `.endpointSpecific()` on its builder so the
dashboard lists it per URL path.

`CheckContext` gives you the pre-parsed request, response, headers, body, content-type flags, scheme, and
host so individual checks stay small. Checks must be stateless and thread-safe: Burp Pro calls them on
scanner threads, and in Burp Community they run on the extension's two worker threads.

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

`test/AiTests.java` covers the AI helper code (the JSON parser, the secret redactor, and the HTTP client
against a local fake server). It declares the `com.owasphelper.ai` package so it can reach the
package-private redactor, and needs no network:

```bash
javac --release 17 -cp "out:lib/montoya-api-2026.7.jar" -d testout test/AiTests.java
java -cp "testout:out:lib/montoya-api-2026.7.jar" com.owasphelper.ai.AiTests
```

## Notes and limitations

- Passive checks observe only what is in the traffic; they do not prove exploitability. Reflected-input,
  reflected-CORS-origin and stack-trace findings are **tentative** and need manual confirmation.
- Header/cookie findings are scoped to reduce noise (for example header checks run on HTML responses). Tune
  the checks in `scan/checks/` to fit your target.
- In Burp Pro the dashboard list is saved in the project (see [Saved with the project](#saved-with-the-project)),
  and the findings also stay in the project's Issues list. Burp Community has no project files, so there the
  list starts empty each time the extension loads; export a report to keep it.
- In Burp Pro this complements, and does not replace, Burp's own scanner. Run both.
- You can dismiss a wrong finding with **Mark as false positive**: it is then hidden, kept out of reports and
  new scans, and remembered in the project (see [Marking a false positive](#marking-a-false-positive)).
- The [access-control check](#access-control-check-two-users) re-sends requests as a second user to test for
  IDOR and missing authorization. It **sends real traffic**, is limited to in-scope requests and safe methods
  by default, and its findings are **leads to confirm**, not proof.
- The AI assistant is optional and advisory. It uses your own provider and key, runs only when you ask it, and
  its answers can be wrong — confirm them yourself. Issues it adds from traffic are tagged `[AI]` and marked
  tentative, and its review verdicts are a triage aid, not proof. See [AI assistant](#ai-assistant-optional).

## License / attribution

This extension is original code written against PortSwigger's Montoya API. The Montoya API and its example
snippets are © PortSwigger and used under their extension license terms.
