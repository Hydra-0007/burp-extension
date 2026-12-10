package com.owasphelper.ai;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Strips secrets out of an HTTP message before it is sent to an AI provider, and caps its length.
 *
 * <p>It removes four kinds of secret:</p>
 * <ul>
 *   <li>the value of any header whose name looks sensitive (cookies, authorization, API keys, CSRF and
 *       session headers). {@code Set-Cookie} keeps the cookie's name and attributes ({@code Secure},
 *       {@code HttpOnly}, {@code SameSite} and so on) and loses only the value, so the AI can judge the
 *       flags instead of guessing;</li>
 *   <li>the value of any sensitively-named parameter in the request line's query string (for example
 *       {@code ?sessionid=...} or {@code ?password=...});</li>
 *   <li>the value of any sensitively-named field in a form-encoded or JSON body (for example a
 *       {@code password}, {@code otp} or {@code refresh_token});</li>
 *   <li>common secret token shapes anywhere in the message (private keys, bearer tokens, API keys, JWTs).</li>
 * </ul>
 *
 * <p>This matters even with a local model: the redacted text is also copied into the detail of
 * AI-suggested findings, which can be written to an exported report. Keeping credentials out of the
 * prompt keeps them out of those reports too.</p>
 */
public final class Redactor {

    static final int MAX_CHARS = 4000;

    private static final String REDACTED = "[redacted]";

    /**
     * Names are matched by token, not raw substring, so {@code author}, {@code resident} and
     * {@code consideration} are not mistaken for {@code auth}, {@code sid} and {@code otp}. A name is
     * sensitive if any of its tokens starts with a distinctive root below, or equals one of the short
     * exact tokens. Tokens come from splitting on non-alphanumerics and camelCase (so {@code refreshToken}
     * and {@code X-CSRF-Token} both yield a {@code token} token).
     */
    private static final String[] SENSITIVE_ROOT_PREFIXES = {
            "password", "passwd", "passphrase", "passcode", "secret", "token", "apikey", "credential",
            "privatekey", "accesskey", "clientsecret", "csrf", "xsrf", "authorization",
            "session", "sessid", "jsessionid", "phpsessid", "bearer", "signature", "signing"};

    private static final String[] SENSITIVE_EXACT_TOKENS = {
            "auth", "pwd", "pass", "sid", "otp", "totp", "mfa", "pin", "sig"};

    /**
     * Whole parameter/field/header names that are sensitive but whose single token is too generic to add to
     * the prefix or exact-token lists (where it would over-redact). Matched against the full lower-cased
     * name only, so an OAuth {@code code} is redacted while {@code country_code} or {@code promo_code} is
     * left intact.
     */
    private static final String[] SENSITIVE_EXACT_NAMES = {"code"};

    /**
     * Compounds whose parts are separate tokens, so they only match once the tokens are joined, for example
     * {@code api_key}/{@code apiKey}/{@code X-API-Key} -> {@code apikey}. These are the multi-word secret
     * names the token-prefix test above misses, because neither {@code api} nor {@code key} is sensitive on
     * its own.
     */
    private static final String[] SENSITIVE_TOKEN_PAIRS = {
            "apikey", "accesskey", "secretkey", "privatekey", "clientsecret", "clientid",
            "sessionid", "sessionkey", "authtoken", "accesstoken", "refreshtoken", "bearertoken"};

    /** Headers that must always be blanked even though their names don't contain the parts above. */
    private static final String[] SENSITIVE_HEADER_EXACT = {
            "cookie", "set-cookie", "authorization", "proxy-authorization", "authentication",
            "x-csrf-token", "x-xsrf-token", "x-amz-security-token",
            "x-api-key", "api-key", "apikey", "x-goog-api-key", "ocp-apim-subscription-key",
            "x-functions-key", "x-auth-token", "x-access-token"};

    private static final Pattern REQUEST_LINE = Pattern.compile("^[A-Z]+ \\S+ HTTP/\\d");

    private static final Pattern[] SECRETS = {
            // Any "-----BEGIN ... PRIVATE KEY-----" block, including ENCRYPTED and other labels.
            Pattern.compile("-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\\s\\S]*?"
                    + "-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
            Pattern.compile("(?i)bearer\\s+[A-Za-z0-9._\\-]{8,}"),
            Pattern.compile("\\bAKIA[0-9A-Z]{16}\\b"),
            Pattern.compile("\\bAIza[0-9A-Za-z_\\-]{35}\\b"),
            Pattern.compile("\\bxox[baprs]-[0-9A-Za-z-]{10,48}\\b"),
            // GitHub personal-access / OAuth / app tokens and the newer fine-grained "github_pat_" form.
            Pattern.compile("\\bgh[pousr]_[A-Za-z0-9]{36,}\\b"),
            Pattern.compile("\\bgithub_pat_[A-Za-z0-9_]{22,}\\b"),
            // Stripe secret/restricted keys.
            Pattern.compile("\\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,}\\b"),
            // OpenAI-style secret keys (sk-... and project keys sk-proj-...).
            Pattern.compile("\\bsk-(?:proj-)?[A-Za-z0-9_\\-]{20,}\\b"),
            // Session identifiers carried in a URL path/query or a stray line (e.g. ;jsessionid=...).
            Pattern.compile("(?i)\\b(?:jsessionid|phpsessid|asp\\.net_sessionid|cfid|cftoken)=[A-Za-z0-9._%\\-]{6,}"),
            Pattern.compile("\\beyJ[A-Za-z0-9_\\-]{8,}\\.eyJ[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{8,}\\b")};

    private Redactor() {
    }

    /** Returns a redacted, length-capped copy of an HTTP message, or null if the input is null. */
    static String redact(String message) {
        if (message == null) {
            return null;
        }
        if (message.isEmpty()) {
            return "";
        }
        return truncate(redactSecrets(redactBody(redactHeadersAndRequestLine(message))));
    }

    /** Blanks sensitive header values and sensitive query params in the request line. */
    private static String redactHeadersAndRequestLine(String message) {
        String[] lines = message.split("\n", -1);
        boolean inHeaders = true;
        StringBuilder out = new StringBuilder(message.length());
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            boolean cr = line.endsWith("\r");
            String bare = cr ? line.substring(0, line.length() - 1) : line;
            if (inHeaders) {
                if (bare.isEmpty()) {
                    inHeaders = false;
                } else if (i == 0 && REQUEST_LINE.matcher(bare).find()) {
                    line = redactRequestLineQuery(bare) + (cr ? "\r" : "");
                } else {
                    int colon = bare.indexOf(':');
                    String name = colon > 0 ? bare.substring(0, colon).trim() : "";
                    if (name.equalsIgnoreCase("set-cookie")) {
                        line = bare.substring(0, colon) + ": " + redactSetCookie(bare.substring(colon + 1))
                                + (cr ? "\r" : "");
                    } else if (colon > 0 && isSensitiveName(name)) {
                        line = bare.substring(0, colon) + ": " + REDACTED + (cr ? "\r" : "");
                    } else if (colon > 0) {
                        // A non-sensitive header whose value is a URL can still carry a token in its query
                        // string, e.g. Location or Referer: .../cb?access_token=... . Redact sensitive query
                        // params inside the value, leaving the rest of the header intact.
                        String value = bare.substring(colon + 1);
                        String redactedValue = redactValueQuery(value);
                        if (!redactedValue.equals(value)) {
                            line = bare.substring(0, colon) + ":" + redactedValue + (cr ? "\r" : "");
                        }
                    }
                }
            }
            out.append(line);
            if (i < lines.length - 1) {
                out.append('\n');
            }
        }
        return out.toString();
    }

    /** Redacts sensitive query params inside a header value that contains a URL, up to any trailing space. */
    private static String redactValueQuery(String value) {
        int q = value.indexOf('?');
        if (q < 0) {
            return value;
        }
        String before = value.substring(0, q + 1);
        String rest = value.substring(q + 1);
        int sp = rest.indexOf(' '); // header values such as Link are "<url>; rel=..."; stop at the space
        if (sp >= 0) {
            return before + redactQueryPairs(rest.substring(0, sp)) + rest.substring(sp);
        }
        return before + redactQueryPairs(rest);
    }

    /**
     * A URL with sensitive query-string values and secret token shapes blanked, the same way the request
     * line is redacted. For the "URL:" line of a prompt, which would otherwise carry the raw query string
     * (for example {@code ?access_token=...}) past the redaction of the request itself.
     */
    public static String redactUrl(String url) {
        if (url == null || url.isEmpty()) {
            return url;
        }
        return redactSecrets(redactValueQuery(url));
    }

    /** RFC 6265 cookie-name characters (an HTTP token), with a length cap. */
    private static final Pattern COOKIE_NAME = Pattern.compile("[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}");
    private static final Pattern COOKIE_PATH = Pattern.compile("/[^\\s,;]*");
    private static final Pattern COOKIE_DOMAIN = Pattern.compile("\\.?[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*");
    private static final Pattern COOKIE_MAX_AGE = Pattern.compile("-?\\d{1,12}");
    private static final Pattern COOKIE_EXPIRES = Pattern.compile(
            "[A-Za-z]{3,9},? \\d{1,2}[ -][A-Za-z]{3}[ -]\\d{2,4} \\d{1,2}:\\d{2}:\\d{2}(?: GMT)?");
    private static final Set<String> COOKIE_SAMESITE = Set.of("strict", "lax", "none");
    private static final Set<String> COOKIE_PRIORITY = Set.of("low", "medium", "high");

    /**
     * Blanks a {@code Set-Cookie} value but keeps the cookie's name and attributes, for example
     * {@code session=[redacted]; Path=/; Secure; HttpOnly; SameSite=Strict}. Blanking the whole header hid
     * the flags, so the AI couldn't tell whether {@code Secure}, {@code HttpOnly} and {@code SameSite} were
     * set and reported them missing.
     *
     * <p>Fails closed: an attribute is kept only in its expected shape, and anything else, such as an
     * unknown attribute or a second cookie folded into the same line after a comma, is blanked, so no cookie
     * value gets through.</p>
     */
    static String redactSetCookie(String value) {
        String[] parts = value.split(";", -1);
        String first = parts[0].trim();
        int eq = first.indexOf('=');
        String name = eq > 0 ? first.substring(0, eq).trim() : "";
        StringBuilder out = new StringBuilder(value.length() + 16);
        out.append(COOKIE_NAME.matcher(name).matches() ? name + "=" + REDACTED : REDACTED);
        for (int i = 1; i < parts.length; i++) {
            String attribute = parts[i].trim();
            if (!attribute.isEmpty()) {
                out.append("; ").append(cookieAttribute(attribute));
            }
        }
        return out.toString();
    }

    /** One {@code Set-Cookie} attribute as written when it has its expected shape, otherwise blanked. */
    private static String cookieAttribute(String attribute) {
        int eq = attribute.indexOf('=');
        String key = (eq < 0 ? attribute : attribute.substring(0, eq)).trim();
        String val = eq < 0 ? null : attribute.substring(eq + 1).trim();
        switch (key.toLowerCase(Locale.ROOT)) {
            case "secure":
            case "httponly":
            case "partitioned":
                return key; // flags take no value; one written anyway is dropped, not shown
            case "samesite":
                return keepIf(key, val, val != null && COOKIE_SAMESITE.contains(val.toLowerCase(Locale.ROOT)));
            case "priority":
                return keepIf(key, val, val != null && COOKIE_PRIORITY.contains(val.toLowerCase(Locale.ROOT)));
            case "path":
                return keepIf(key, val, val != null && COOKIE_PATH.matcher(val).matches());
            case "domain":
                return keepIf(key, val, val != null && COOKIE_DOMAIN.matcher(val).matches());
            case "max-age":
                return keepIf(key, val, val != null && COOKIE_MAX_AGE.matcher(val).matches());
            case "expires":
                return keepIf(key, val, val != null && COOKIE_EXPIRES.matcher(val).matches());
            default:
                return REDACTED;
        }
    }

    private static String keepIf(String key, String val, boolean wellFormed) {
        return key + "=" + (wellFormed ? val : REDACTED);
    }

    /** Redacts sensitive parameter values in the "?a=b&c=d" part of a request line. */
    private static String redactRequestLineQuery(String requestLine) {
        int q = requestLine.indexOf('?');
        if (q < 0) {
            return requestLine;
        }
        int sp = requestLine.indexOf(' ', q);
        String query = sp < 0 ? requestLine.substring(q + 1) : requestLine.substring(q + 1, sp);
        String rest = sp < 0 ? "" : requestLine.substring(sp);
        return requestLine.substring(0, q + 1) + redactQueryPairs(query) + rest;
    }

    /** Redacts the body: form-encoded pairs or JSON fields with sensitive names, by content type. */
    private static String redactBody(String message) {
        int blank = indexOfBlankLine(message);
        if (blank < 0) {
            return message;
        }
        String head = message.substring(0, blank);
        String body = message.substring(blank);
        if (body.isBlank()) {
            return message;
        }
        // Only treat the body as form or JSON when it really is one. The form pass splits on '&' and '=',
        // so running it over an HTML or JSON body wrecked evidence: an "&token=" inside a link href or a URL
        // value swallowed everything after it. The declared content type (or a JSON-looking body) decides
        // which pass, if any, applies.
        String contentType = contentTypeOf(head);
        if (contentType.contains("x-www-form-urlencoded")) {
            return head + redactFormBody(body);
        }
        if (contentType.contains("multipart/form-data")) {
            return head + redactMultipartBody(body);
        }
        if (contentType.contains("json") || looksLikeJson(body)) {
            return head + redactJsonFields(body);
        }
        if (contentType.contains("xml") || looksLikeXml(body)) {
            return head + redactXmlFields(body);
        }
        // HTML, plain text, binary and so on: leave the body structure alone. Secret *shapes* (private
        // keys, bearer tokens, API keys, JWTs) are still removed by redactSecrets over the whole message.
        return message;
    }

    /** True if the body's first non-whitespace character opens an XML/HTML tag. */
    private static boolean looksLikeXml(String body) {
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (!Character.isWhitespace(c)) {
                return c == '<';
            }
        }
        return false;
    }

    /**
     * Redacts the value of each multipart part whose {@code Content-Disposition} name is sensitive. A
     * boundary line (starting with {@code --}) begins a new part's headers; a blank line ends them and the
     * part body follows until the next boundary.
     */
    private static String redactMultipartBody(String body) {
        String[] lines = body.split("\n", -1);
        StringBuilder out = new StringBuilder(body.length());
        boolean inPartHeaders = false;
        boolean redactThisPart = false;
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            boolean cr = line.endsWith("\r");
            String bare = cr ? line.substring(0, line.length() - 1) : line;
            if (bare.startsWith("--")) {
                inPartHeaders = true;      // boundary: a new part's headers follow
                redactThisPart = false;
            } else if (inPartHeaders) {
                if (bare.isEmpty()) {
                    inPartHeaders = false; // blank line: the part body follows
                } else {
                    int colon = bare.indexOf(':');
                    if (colon > 0 && bare.substring(0, colon).trim().equalsIgnoreCase("content-disposition")) {
                        String partName = multipartName(bare);
                        if (partName != null && isSensitiveName(partName)) {
                            redactThisPart = true;
                        }
                    }
                }
            } else if (redactThisPart && !bare.isEmpty()) {
                line = REDACTED + (cr ? "\r" : "");
            }
            out.append(line);
            if (i < lines.length - 1) {
                out.append('\n');
            }
        }
        return out.toString();
    }

    private static final Pattern MULTIPART_NAME =
            Pattern.compile("name\\s*=\\s*\"([^\"]*)\"", Pattern.CASE_INSENSITIVE);

    private static String multipartName(String dispositionLine) {
        Matcher m = MULTIPART_NAME.matcher(dispositionLine);
        return m.find() ? m.group(1) : null;
    }

    private static final Pattern XML_ELEMENT =
            Pattern.compile("<([A-Za-z_][\\w.\\-]*)>([^<]*)</\\1>");

    /** Redacts the text content of any XML element whose (local) tag name is sensitive. */
    private static String redactXmlFields(String body) {
        Matcher m = XML_ELEMENT.matcher(body);
        StringBuilder sb = new StringBuilder(body.length());
        while (m.find()) {
            String tag = m.group(1);
            if (!m.group(2).isEmpty() && isSensitiveName(localName(tag))) {
                m.appendReplacement(sb, Matcher.quoteReplacement("<" + tag + ">" + REDACTED + "</" + tag + ">"));
            } else {
                m.appendReplacement(sb, Matcher.quoteReplacement(m.group()));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /** Strips an XML namespace prefix, e.g. {@code ns:password} -> {@code password}. */
    private static String localName(String tag) {
        int colon = tag.indexOf(':');
        return colon >= 0 ? tag.substring(colon + 1) : tag;
    }

    /** The lower-cased {@code Content-Type} value from the header block, or "" if there is none. */
    private static String contentTypeOf(String head) {
        for (String line : head.split("\n")) {
            String bare = line.endsWith("\r") ? line.substring(0, line.length() - 1) : line;
            int colon = bare.indexOf(':');
            if (colon > 0 && bare.substring(0, colon).trim().equalsIgnoreCase("content-type")) {
                return bare.substring(colon + 1).trim().toLowerCase(Locale.ROOT);
            }
        }
        return "";
    }

    /** True if the body's first non-whitespace character opens a JSON object or array. */
    private static boolean looksLikeJson(String body) {
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (!Character.isWhitespace(c)) {
                return c == '{' || c == '[';
            }
        }
        return false;
    }

    private static String redactFormBody(String body) {
        // Keep leading newlines that separate headers from the body.
        int start = 0;
        while (start < body.length() && (body.charAt(start) == '\n' || body.charAt(start) == '\r')) {
            start++;
        }
        return body.substring(0, start) + redactQueryPairs(body.substring(start));
    }

    private static String redactQueryPairs(String pairs) {
        String[] parts = pairs.split("&", -1);
        StringBuilder sb = new StringBuilder(pairs.length());
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) {
                sb.append('&');
            }
            String part = parts[i];
            int eq = part.indexOf('=');
            if (eq > 0 && isSensitiveName(part.substring(0, eq))) {
                sb.append(part, 0, eq + 1).append(REDACTED);
            } else {
                sb.append(part);
            }
        }
        return sb.toString();
    }

    /**
     * A JSON {@code "name": value} pair whose value is a string or a number. The string alternative is
     * written as an unrolled loop ({@code "[^"\\]*+(?:\\.[^"\\]*+)*+"}) rather than the equivalent
     * {@code "(?:\\.|[^"\\])*"}: Java's regex engine recurses once per character through the latter, so a
     * long string value (from about 1,600 characters, which base64 blobs and embedded HTML easily reach)
     * overflowed the stack. That turned redaction into a {@code StackOverflowError} and broke every AI
     * feature, because all of them redact the message first. The unrolled form matches the same text with
     * no per-character recursion. Compiled once, like the other patterns here.
     */
    private static final Pattern JSON_FIELD = Pattern.compile(
            "\"([A-Za-z0-9_\\-]+)\"\\s*:\\s*(\"[^\"\\\\]*+(?:\\\\.[^\"\\\\]*+)*+\"|-?\\d+(?:\\.\\d+)?)");

    /** Redacts {@code "name": "value"} and {@code "name": 123456} where the name is sensitive. */
    private static String redactJsonFields(String body) {
        Matcher m = JSON_FIELD.matcher(body);
        StringBuilder sb = new StringBuilder(body.length());
        while (m.find()) {
            if (isSensitiveName(m.group(1))) {
                m.appendReplacement(sb, Matcher.quoteReplacement("\"" + m.group(1) + "\": \"" + REDACTED + "\""));
            } else {
                m.appendReplacement(sb, Matcher.quoteReplacement(m.group()));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static boolean isSensitiveName(String rawName) {
        String name = rawName.trim().toLowerCase(Locale.ROOT);
        if (name.isEmpty()) {
            return false;
        }
        for (String exact : SENSITIVE_HEADER_EXACT) {
            if (name.equals(exact)) {
                return true;
            }
        }
        for (String exact : SENSITIVE_EXACT_NAMES) {
            if (name.equals(exact)) {
                return true;
            }
        }
        List<String> tokens = tokenize(rawName);
        for (int i = 0; i < tokens.size(); i++) {
            String token = tokens.get(i);
            for (String prefix : SENSITIVE_ROOT_PREFIXES) {
                if (token.startsWith(prefix)) {
                    return true;
                }
            }
            for (String exact : SENSITIVE_EXACT_TOKENS) {
                if (token.equals(exact)) {
                    return true;
                }
            }
            // A compound split across two tokens, e.g. "api" + "key" from api_key, apiKey or X-API-Key.
            if (i + 1 < tokens.size()) {
                String pair = token + tokens.get(i + 1);
                for (String compound : SENSITIVE_TOKEN_PAIRS) {
                    if (pair.equals(compound)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /** Splits a name into lower-case tokens on non-alphanumerics and camelCase boundaries. */
    private static List<String> tokenize(String rawName) {
        StringBuilder spaced = new StringBuilder(rawName.length() + 8);
        for (int i = 0; i < rawName.length(); i++) {
            char c = rawName.charAt(i);
            if (i > 0 && Character.isUpperCase(c)
                    && (Character.isLowerCase(rawName.charAt(i - 1)) || Character.isDigit(rawName.charAt(i - 1)))) {
                spaced.append(' ');
            }
            spaced.append(c);
        }
        List<String> tokens = new ArrayList<>();
        for (String t : spaced.toString().toLowerCase(Locale.ROOT).split("[^a-z0-9]+")) {
            if (!t.isEmpty()) {
                tokens.add(t);
            }
        }
        return tokens;
    }

    private static int indexOfBlankLine(String message) {
        int crlf = message.indexOf("\r\n\r\n");
        int lf = message.indexOf("\n\n");
        if (crlf >= 0 && (lf < 0 || crlf <= lf)) {
            return crlf;
        }
        return lf;
    }

    private static String redactSecrets(String message) {
        String result = message;
        for (Pattern p : SECRETS) {
            result = p.matcher(result).replaceAll(REDACTED);
        }
        return result;
    }

    private static String truncate(String message) {
        if (message.length() <= MAX_CHARS) {
            return message;
        }
        return message.substring(0, MAX_CHARS) + "\n...[truncated]";
    }
}
