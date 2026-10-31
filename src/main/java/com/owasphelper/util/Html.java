package com.owasphelper.util;

import java.util.regex.Pattern;

/** Minimal HTML escaping for values interpolated into issue detail and the dashboard. */
public final class Html {

    private static final Pattern LINE_BREAK = Pattern.compile("(?i)<br\\s*/?>|</p>|</li>|</h[1-6]>");
    private static final Pattern TAG = Pattern.compile("<[^>]*>");

    private Html() {
    }

    /**
     * Plain text for the HTML fragments the checks produce, e.g. "&lt;p&gt;Use &lt;code&gt;X&lt;/code&gt;&lt;/p&gt;"
     * becomes "Use X". Handles the entities {@link #escape} writes, plus {@code &nbsp;}.
     */
    public static String toPlainText(String html) {
        if (html == null) {
            return "";
        }
        String text = TAG.matcher(LINE_BREAK.matcher(html).replaceAll("\n")).replaceAll("");
        text = text.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'")
                .replace("&nbsp;", " ")
                .replace("&amp;", "&"); // last, so "&amp;lt;" correctly becomes "&lt;"
        StringBuilder out = new StringBuilder(text.length());
        for (String line : text.split("\n")) {
            String trimmed = line.strip();
            if (!trimmed.isEmpty()) {
                if (out.length() > 0) {
                    out.append('\n');
                }
                out.append(trimmed);
            }
        }
        return out.toString();
    }

    public static String escape(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&':
                    sb.append("&amp;");
                    break;
                case '<':
                    sb.append("&lt;");
                    break;
                case '>':
                    sb.append("&gt;");
                    break;
                case '"':
                    sb.append("&quot;");
                    break;
                case '\'':
                    sb.append("&#39;");
                    break;
                default:
                    sb.append(c);
            }
        }
        return sb.toString();
    }
}
