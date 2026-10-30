package com.owasphelper.util;

import burp.api.montoya.core.Marker;
import burp.api.montoya.http.message.HttpHeader;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Header lookup and response/request marker helpers. */
public final class Http {

    private Http() {
    }

    /** Case-insensitive lookup of the first value for the given header name, or null. */
    public static String headerValue(List<HttpHeader> headers, String name) {
        if (headers == null) {
            return null;
        }
        for (HttpHeader h : headers) {
            if (h.name() != null && h.name().equalsIgnoreCase(name)) {
                return h.value();
            }
        }
        return null;
    }

    public static boolean hasHeader(List<HttpHeader> headers, String name) {
        return headerValue(headers, name) != null;
    }

    /** All values for a repeatable header (e.g. Set-Cookie), case-insensitive. */
    public static List<String> headerValues(List<HttpHeader> headers, String name) {
        List<String> values = new ArrayList<>();
        if (headers == null) {
            return values;
        }
        for (HttpHeader h : headers) {
            if (h.name() != null && h.name().equalsIgnoreCase(name) && h.value() != null) {
                values.add(h.value());
            }
        }
        return values;
    }

    /** Case-sensitive markers for every occurrence of needle within haystack, capped at max. */
    public static List<Marker> markersFor(String haystack, String needle, int max) {
        List<Marker> markers = new ArrayList<>();
        if (haystack == null || needle == null || needle.isEmpty()) {
            return markers;
        }
        int from = 0;
        while (markers.size() < max) {
            int idx = haystack.indexOf(needle, from);
            if (idx < 0) {
                break;
            }
            markers.add(Marker.marker(idx, idx + needle.length()));
            from = idx + needle.length();
        }
        return markers;
    }

    /**
     * Case-insensitive markers for every occurrence of needle within haystack, capped at max.
     * ASCII-safe: lower-casing preserves character offsets, so marker positions remain valid.
     */
    public static List<Marker> markersForIgnoreCase(String haystack, String needle, int max) {
        List<Marker> markers = new ArrayList<>();
        if (haystack == null || needle == null || needle.isEmpty()) {
            return markers;
        }
        String h = haystack.toLowerCase(Locale.ROOT);
        String n = needle.toLowerCase(Locale.ROOT);
        int from = 0;
        while (markers.size() < max) {
            int idx = h.indexOf(n, from);
            if (idx < 0) {
                break;
            }
            markers.add(Marker.marker(idx, idx + needle.length()));
            from = idx + needle.length();
        }
        return markers;
    }
}
