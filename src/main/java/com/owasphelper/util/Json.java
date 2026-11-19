package com.owasphelper.util;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal JSON support with no external dependencies: a string quoter for building request bodies, and
 * a small recursive-descent parser for reading AI provider responses. The parser maps JSON to
 * {@link Map} (objects), {@link List} (arrays), {@link String}, {@link Double}, {@link Boolean} and
 * {@code null}, which is all the extension needs to pull a field out of a response.
 */
public final class Json {

    private Json() {
    }

    /** Thrown when {@link #parse} is given text that is not valid JSON. */
    public static final class JsonException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public JsonException(String message) {
            super(message);
        }
    }

    // ---- building ----

    /** A JSON string literal (with surrounding quotes) for {@code value}, escaping control characters. */
    public static String quote(String value) {
        String v = value == null ? "" : value;
        StringBuilder s = new StringBuilder(v.length() + 2).append('"');
        for (int i = 0; i < v.length(); i++) {
            char ch = v.charAt(i);
            switch (ch) {
                case '"':
                    s.append("\\\"");
                    break;
                case '\\':
                    s.append("\\\\");
                    break;
                case '\n':
                    s.append("\\n");
                    break;
                case '\r':
                    s.append("\\r");
                    break;
                case '\t':
                    s.append("\\t");
                    break;
                default:
                    if (ch < 0x20) {
                        s.append(String.format("\\u%04x", (int) ch));
                    } else {
                        s.append(ch);
                    }
            }
        }
        return s.append('"').toString();
    }

    // ---- parsing ----

    /** Parses one JSON document, or throws {@link JsonException}. */
    public static Object parse(String text) {
        return new Parser(text).parseDocument();
    }

    /** The value as a JSON object, or null if it is not one. */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> asObject(Object value) {
        return value instanceof Map ? (Map<String, Object>) value : null;
    }

    /** The value as a JSON array, or null if it is not one. */
    @SuppressWarnings("unchecked")
    public static List<Object> asArray(Object value) {
        return value instanceof List ? (List<Object>) value : null;
    }

    /** The value as a string, or null; non-strings (numbers, booleans) are rendered with toString(). */
    public static String asString(Object value) {
        if (value == null) {
            return null;
        }
        return value instanceof String ? (String) value : String.valueOf(value);
    }

    private static final class Parser {
        private final String s;
        private int i;

        Parser(String s) {
            this.s = s == null ? "" : s;
        }

        Object parseDocument() {
            skipWhitespace();
            Object value = parseValue();
            skipWhitespace();
            if (i < s.length()) {
                throw new JsonException("unexpected trailing text at position " + i);
            }
            return value;
        }

        private Object parseValue() {
            if (i >= s.length()) {
                throw new JsonException("unexpected end of input");
            }
            char c = s.charAt(i);
            switch (c) {
                case '{':
                    return parseObject();
                case '[':
                    return parseArray();
                case '"':
                    return parseString();
                case 't':
                case 'f':
                    return parseBoolean();
                case 'n':
                    return parseNull();
                default:
                    return parseNumber();
            }
        }

        private Map<String, Object> parseObject() {
            Map<String, Object> map = new LinkedHashMap<>();
            i++; // consume '{'
            skipWhitespace();
            if (peek() == '}') {
                i++;
                return map;
            }
            while (true) {
                skipWhitespace();
                if (peek() != '"') {
                    throw new JsonException("expected object key at position " + i);
                }
                String key = parseString();
                skipWhitespace();
                if (peek() != ':') {
                    throw new JsonException("expected ':' at position " + i);
                }
                i++; // consume ':'
                skipWhitespace();
                map.put(key, parseValue());
                skipWhitespace();
                char c = peek();
                if (c == ',') {
                    i++;
                } else if (c == '}') {
                    i++;
                    return map;
                } else {
                    throw new JsonException("expected ',' or '}' at position " + i);
                }
            }
        }

        private List<Object> parseArray() {
            List<Object> list = new ArrayList<>();
            i++; // consume '['
            skipWhitespace();
            if (peek() == ']') {
                i++;
                return list;
            }
            while (true) {
                skipWhitespace();
                list.add(parseValue());
                skipWhitespace();
                char c = peek();
                if (c == ',') {
                    i++;
                } else if (c == ']') {
                    i++;
                    return list;
                } else {
                    throw new JsonException("expected ',' or ']' at position " + i);
                }
            }
        }

        private String parseString() {
            StringBuilder b = new StringBuilder();
            i++; // consume opening quote
            while (i < s.length()) {
                char c = s.charAt(i++);
                if (c == '"') {
                    return b.toString();
                }
                if (c == '\\') {
                    if (i >= s.length()) {
                        break;
                    }
                    char e = s.charAt(i++);
                    switch (e) {
                        case '"':
                            b.append('"');
                            break;
                        case '\\':
                            b.append('\\');
                            break;
                        case '/':
                            b.append('/');
                            break;
                        case 'b':
                            b.append('\b');
                            break;
                        case 'f':
                            b.append('\f');
                            break;
                        case 'n':
                            b.append('\n');
                            break;
                        case 'r':
                            b.append('\r');
                            break;
                        case 't':
                            b.append('\t');
                            break;
                        case 'u':
                            if (i + 4 > s.length()) {
                                throw new JsonException("truncated \\u escape at position " + i);
                            }
                            try {
                                b.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                            } catch (NumberFormatException nfe) {
                                throw new JsonException("invalid \\u escape at position " + i);
                            }
                            i += 4;
                            break;
                        default:
                            throw new JsonException("invalid escape \\" + e + " at position " + (i - 1));
                    }
                } else {
                    b.append(c);
                }
            }
            throw new JsonException("unterminated string");
        }

        private Boolean parseBoolean() {
            if (s.startsWith("true", i)) {
                i += 4;
                return Boolean.TRUE;
            }
            if (s.startsWith("false", i)) {
                i += 5;
                return Boolean.FALSE;
            }
            throw new JsonException("invalid literal at position " + i);
        }

        private Object parseNull() {
            if (s.startsWith("null", i)) {
                i += 4;
                return null;
            }
            throw new JsonException("invalid literal at position " + i);
        }

        private Double parseNumber() {
            int start = i;
            while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) {
                i++;
            }
            if (i == start) {
                throw new JsonException("unexpected character '" + s.charAt(i) + "' at position " + i);
            }
            try {
                return Double.parseDouble(s.substring(start, i));
            } catch (NumberFormatException e) {
                throw new JsonException("invalid number at position " + start);
            }
        }

        private char peek() {
            return i < s.length() ? s.charAt(i) : '\0';
        }

        private void skipWhitespace() {
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    i++;
                } else {
                    break;
                }
            }
        }
    }
}
