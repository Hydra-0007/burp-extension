package com.owasphelper.ai;

import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Strips secrets out of an HTTP message before it is sent to an AI provider, and caps its length. It
 * blanks the value of sensitive headers (cookies, authorization) and redacts common secret token
 * shapes (API keys, bearer tokens, private keys, JWTs) anywhere in the message.
 */
final class Redactor {

    static final int MAX_CHARS = 4000;

    private static final Set<String> SENSITIVE_HEADERS = Set.of(
            "cookie", "set-cookie", "authorization", "proxy-authorization",
            "x-api-key", "api-key", "x-auth-token", "authentication");

    private static final Pattern[] SECRETS = {
            Pattern.compile("-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----[\\s\\S]*?"
                    + "-----END (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
            Pattern.compile("(?i)bearer\\s+[A-Za-z0-9._\\-]{8,}"),
            Pattern.compile("\\bAKIA[0-9A-Z]{16}\\b"),
            Pattern.compile("\\bAIza[0-9A-Za-z_\\-]{35}\\b"),
            Pattern.compile("\\bxox[baprs]-[0-9A-Za-z-]{10,48}\\b"),
            Pattern.compile("\\beyJ[A-Za-z0-9_\\-]{8,}\\.eyJ[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{8,}\\b")};

    private static final String REDACTED = "[redacted]";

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
        return truncate(redactSecrets(redactHeaders(message)));
    }

    private static String redactHeaders(String message) {
        String[] lines = message.split("\n", -1);
        boolean inHeaders = true;
        StringBuilder out = new StringBuilder(message.length());
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (inHeaders) {
                String bare = line.endsWith("\r") ? line.substring(0, line.length() - 1) : line;
                if (bare.isEmpty()) {
                    inHeaders = false;
                } else {
                    int colon = bare.indexOf(':');
                    if (colon > 0) {
                        String name = bare.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                        if (SENSITIVE_HEADERS.contains(name)) {
                            line = bare.substring(0, colon) + ": " + REDACTED + (line.endsWith("\r") ? "\r" : "");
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
