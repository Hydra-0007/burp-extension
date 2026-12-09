package com.owasphelper.store;

import burp.api.montoya.core.Marker;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.PersistedList;
import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.owasphelper.ai.ChatMessage;
import com.owasphelper.model.OwaspCategory;
import com.owasphelper.model.OwaspFinding;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Saves the dashboard's findings in the Burp project, so they are listed again when the project is
 * reopened or the extension is reloaded.
 *
 * <p>Burp keeps each extension's data under the extension's name, in the project file. With a temporary
 * project, Burp keeps the data in memory until it closes, unless the user saves a copy of the project.</p>
 *
 * <p>Each finding is a child object named {@code finding-<id>}. Its request and response are saved
 * separately, as {@code evidence-<id>}, so listing the saved findings at startup doesn't read every
 * message. The dashboard reads a finding's messages when the user opens it.</p>
 *
 * <p>Writes run in order on one background thread, so neither the Swing thread nor Burp's scanner
 * threads wait for the project file. {@link #close()} finishes them when the extension unloads.</p>
 */
public final class FindingStore {

    static final String FINDING_PREFIX = "finding-";
    static final String EVIDENCE_PREFIX = "evidence-";
    /** One per finding row: the saved AI Chat conversation for that finding, keyed by the same id. */
    static final String CHAT_PREFIX = "chat-";
    /** One per false-positive mark, keyed by the finding's signature so a returning finding matches it. */
    static final String FP_PREFIX = "fp-";
    /** The single saved "AI Scope" report, its summary and its chat, so they return when the project reopens. */
    static final String SCOPE_KEY = "scope";
    /** Bump when the saved fields change incompatibly. Findings saved by a newer version are skipped, not deleted. */
    static final int FORMAT = 1;
    private static final long CLOSE_TIMEOUT_SECONDS = 15;

    private static final String K_FORMAT = "format";
    private static final String K_FIRST_SEEN = "firstSeen";
    private static final String K_HOST = "host";
    private static final String K_URL = "url";
    private static final String K_CATEGORY = "category";
    private static final String K_NAME = "name";
    private static final String K_SEVERITY = "severity";
    private static final String K_CONFIDENCE = "confidence";
    private static final String K_DETAIL = "detail";
    private static final String K_REMEDIATION = "remediation";
    private static final String K_ENDPOINT_SPECIFIC = "endpointSpecific";
    private static final String K_REQUEST_MARKERS = "requestMarkers";
    private static final String K_RESPONSE_MARKERS = "responseMarkers";
    private static final String K_CHAT_ROLES = "chatRoles";
    private static final String K_CHAT_TEXTS = "chatTexts";
    private static final String K_FP_SIGNATURE = "fpSignature";
    private static final String K_FP_REASON = "fpReason";
    private static final String K_FP_MARKED = "fpMarked";
    private static final String K_SCOPE_REPORT = "scopeReport";
    private static final String K_SCOPE_SUMMARY = "scopeSummary";

    private final PersistedObject data;
    private final Logging logging;
    private final ExecutorService writer = Executors.newSingleThreadExecutor(runnable -> {
        Thread t = new Thread(runnable, "OWASP Top 10 Helper project storage");
        t.setDaemon(true);
        return t;
    });
    private final AtomicLong failures = new AtomicLong();

    /**
     * @param data    the extension's data in the Burp project, or null if Burp couldn't provide it, in which
     *                case nothing is saved
     * @param logging where to report storage errors
     */
    public FindingStore(PersistedObject data, Logging logging) {
        this.data = data;
        this.logging = logging;
    }

    /** False when Burp provided no project storage, so findings are not saved. */
    public boolean isAvailable() {
        return data != null;
    }

    /** A new id for a finding that hasn't been saved yet. */
    public static String newId() {
        return UUID.randomUUID().toString();
    }

    // ---- reading (on the caller's thread) ----

    /**
     * Every saved finding, oldest first. Reads the project on the calling thread. A finding that can't be
     * read, for example one saved by a newer version of the extension, is skipped and left in the project.
     */
    public List<SavedFinding> loadAll() {
        List<SavedFinding> found = new ArrayList<>();
        if (data == null) {
            return found;
        }
        int skipped = 0;
        try {
            Set<String> evidenceKeys = new HashSet<>(data.httpRequestResponseKeys());
            for (String key : new ArrayList<>(data.childObjectKeys())) {
                if (!key.startsWith(FINDING_PREFIX)) {
                    continue;
                }
                String id = key.substring(FINDING_PREFIX.length());
                SavedFinding saved = null;
                try {
                    saved = read(id, data.getChildObject(key), evidenceKeys.contains(EVIDENCE_PREFIX + id));
                } catch (RuntimeException e) {
                    // counted as skipped below
                }
                if (saved == null) {
                    skipped++;
                } else {
                    found.add(saved);
                }
            }
        } catch (RuntimeException | LinkageError e) {
            log("OWASP Top 10 Helper could not read the findings saved in the project: " + e);
        }
        if (skipped > 0) {
            log("OWASP Top 10 Helper: " + skipped + " finding(s) saved in the project could not be read, so they "
                    + "are not listed. They may come from a newer version of the extension.");
        }
        found.sort(Comparator.comparing(SavedFinding::firstSeen));
        return found;
    }

    /**
     * The AI Chat conversation saved with a finding, oldest turn first, or an empty list. Reads the project
     * on the calling thread, so call it off the Swing thread. A chat saved by a newer version of the
     * extension, or one that can't be read, comes back empty and is left in the project.
     */
    public List<ChatMessage> loadChat(String id) {
        List<ChatMessage> turns = new ArrayList<>();
        if (data == null || id == null) {
            return turns;
        }
        try {
            if (!data.childObjectKeys().contains(CHAT_PREFIX + id)) {
                return turns;
            }
            PersistedObject c = data.getChildObject(CHAT_PREFIX + id);
            if (c == null) {
                return turns;
            }
            Integer format = c.getInteger(K_FORMAT);
            if (format == null || format > FORMAT) {
                return turns;
            }
            List<String> roles = c.getStringList(K_CHAT_ROLES);
            List<String> texts = c.getStringList(K_CHAT_TEXTS);
            if (roles == null || texts == null) {
                return turns;
            }
            int n = Math.min(roles.size(), texts.size());
            for (int i = 0; i < n; i++) {
                turns.add(new ChatMessage(ChatMessage.Role.fromWire(roles.get(i)), texts.get(i)));
            }
        } catch (RuntimeException | LinkageError e) {
            log("OWASP Top 10 Helper could not read a saved AI chat from the project: " + e);
            turns.clear();
        }
        return turns;
    }

    /**
     * Every false-positive mark saved in the project. Reads the project on the calling thread. A mark that
     * can't be read is skipped and left in place.
     */
    public List<FalsePositive> loadFalsePositives() {
        List<FalsePositive> marks = new ArrayList<>();
        if (data == null) {
            return marks;
        }
        try {
            for (String key : new ArrayList<>(data.childObjectKeys())) {
                if (!key.startsWith(FP_PREFIX)) {
                    continue;
                }
                try {
                    FalsePositive fp = readFalsePositive(data.getChildObject(key));
                    if (fp != null) {
                        marks.add(fp);
                    }
                } catch (RuntimeException e) {
                    // skip an unreadable mark
                }
            }
        } catch (RuntimeException | LinkageError e) {
            log("OWASP Top 10 Helper could not read the false-positive marks saved in the project: " + e);
        }
        return marks;
    }

    /** The saved AI Scope report, summary and chat, or null if none is saved or it can't be read. */
    public ScopeState loadScope() {
        if (data == null) {
            return null;
        }
        try {
            if (!data.childObjectKeys().contains(SCOPE_KEY)) {
                return null;
            }
            PersistedObject s = data.getChildObject(SCOPE_KEY);
            if (s == null) {
                return null;
            }
            Integer format = s.getInteger(K_FORMAT);
            if (format == null || format > FORMAT) {
                return null;
            }
            String report = orEmpty(s.getString(K_SCOPE_REPORT));
            String summary = orEmpty(s.getString(K_SCOPE_SUMMARY));
            List<ChatMessage> chat = new ArrayList<>();
            List<String> roles = s.getStringList(K_CHAT_ROLES);
            List<String> texts = s.getStringList(K_CHAT_TEXTS);
            if (roles != null && texts != null) {
                int n = Math.min(roles.size(), texts.size());
                for (int i = 0; i < n; i++) {
                    chat.add(new ChatMessage(ChatMessage.Role.fromWire(roles.get(i)), texts.get(i)));
                }
            }
            if (report.isEmpty() && summary.isEmpty() && chat.isEmpty()) {
                return null;
            }
            return new ScopeState(report, summary, chat);
        } catch (RuntimeException | LinkageError e) {
            log("OWASP Top 10 Helper could not read the saved AI Scope analysis from the project: " + e);
            return null;
        }
    }

    /** The request and response saved with a finding, or null. Reads the project on the calling thread. */
    public HttpRequestResponse loadEvidence(String id) {
        if (data == null || id == null) {
            return null;
        }
        try {
            return data.getHttpRequestResponse(EVIDENCE_PREFIX + id);
        } catch (RuntimeException | LinkageError e) {
            log("OWASP Top 10 Helper could not read a saved request and response from the project: " + e);
            return null;
        }
    }

    // ---- writing (in the background, in order) ----

    /**
     * Saves a finding, replacing the saved one with the same id if there is one. Runs in the background.
     *
     * @param evidence the request and response to keep with the finding, or null, which deletes any saved
     *                 before
     */
    public void save(String id, OffsetDateTime firstSeen, String host, String url, OwaspFinding finding,
                     HttpRequestResponse evidence) {
        submit(() -> {
            // The finding first, so it is still listed if Burp stops before its messages are saved.
            data.setChildObject(FINDING_PREFIX + id, record(firstSeen, host, url, finding));
            String evidenceKey = EVIDENCE_PREFIX + id;
            if (evidence != null) {
                data.setHttpRequestResponse(evidenceKey, evidence);
            } else if (data.httpRequestResponseKeys().contains(evidenceKey)) {
                data.deleteHttpRequestResponse(evidenceKey);
            }
        });
    }

    /**
     * Saves the AI Chat conversation for a finding, replacing any saved before. An empty or null list
     * deletes the saved chat. Runs in the background, in order, on the storage thread.
     */
    public void saveChat(String id, List<ChatMessage> turns) {
        if (id == null) {
            return;
        }
        // Copy now: the caller's list lives on the Swing thread and must not be read from the writer thread.
        List<ChatMessage> copy = turns == null ? List.of() : new ArrayList<>(turns);
        submit(() -> {
            String key = CHAT_PREFIX + id;
            if (copy.isEmpty()) {
                if (data.childObjectKeys().contains(key)) {
                    data.deleteChildObject(key);
                }
                return;
            }
            PersistedObject c = PersistedObject.persistedObject();
            c.setInteger(K_FORMAT, FORMAT);
            PersistedList<String> roles = PersistedList.persistedStringList();
            PersistedList<String> texts = PersistedList.persistedStringList();
            for (ChatMessage m : copy) {
                if (m == null || m.role() == ChatMessage.Role.SYSTEM) {
                    continue; // the system rules are rebuilt each request, never saved
                }
                roles.add(m.role().wire());
                texts.add(m.text());
            }
            c.setStringList(K_CHAT_ROLES, roles);
            c.setStringList(K_CHAT_TEXTS, texts);
            data.setChildObject(key, c);
        });
    }

    /** Deletes one saved finding, its request and response, and its saved chat. Runs in the background. */
    public void delete(String id) {
        submit(() -> {
            data.deleteChildObject(FINDING_PREFIX + id);
            if (data.childObjectKeys().contains(CHAT_PREFIX + id)) {
                data.deleteChildObject(CHAT_PREFIX + id);
            }
            String evidenceKey = EVIDENCE_PREFIX + id;
            if (data.httpRequestResponseKeys().contains(evidenceKey)) {
                data.deleteHttpRequestResponse(evidenceKey);
            }
        });
    }

    /** Saves a false-positive mark, replacing one with the same signature. Runs in the background. */
    public void saveFalsePositive(FalsePositive fp) {
        if (fp == null || fp.signature() == null || fp.signature().isEmpty()) {
            return;
        }
        submit(() -> {
            PersistedObject r = PersistedObject.persistedObject();
            r.setInteger(K_FORMAT, FORMAT);
            r.setString(K_FP_SIGNATURE, fp.signature());
            r.setString(K_FP_REASON, orEmpty(fp.reason()));
            r.setString(K_FP_MARKED, (fp.markedAt() == null ? OffsetDateTime.now() : fp.markedAt()).toString());
            r.setString(K_HOST, orEmpty(fp.host()));
            r.setString(K_URL, orEmpty(fp.url()));
            r.setString(K_NAME, orEmpty(fp.name()));
            data.setChildObject(fpKey(fp.signature()), r);
        });
    }

    /**
     * Saves the AI Scope report, its attack-surface summary and its chat, replacing any saved before. A null
     * report and empty chat delete the saved scope. Runs in the background.
     */
    public void saveScope(String report, String summary, List<ChatMessage> chat) {
        List<ChatMessage> copy = chat == null ? List.of() : new ArrayList<>(chat);
        String r = report == null ? "" : report;
        String sum = summary == null ? "" : summary;
        submit(() -> {
            if (r.isEmpty() && sum.isEmpty() && copy.isEmpty()) {
                if (data.childObjectKeys().contains(SCOPE_KEY)) {
                    data.deleteChildObject(SCOPE_KEY);
                }
                return;
            }
            PersistedObject s = PersistedObject.persistedObject();
            s.setInteger(K_FORMAT, FORMAT);
            s.setString(K_SCOPE_REPORT, r);
            s.setString(K_SCOPE_SUMMARY, sum);
            PersistedList<String> roles = PersistedList.persistedStringList();
            PersistedList<String> texts = PersistedList.persistedStringList();
            for (ChatMessage m : copy) {
                if (m == null || m.role() == ChatMessage.Role.SYSTEM) {
                    continue;
                }
                roles.add(m.role().wire());
                texts.add(m.text());
            }
            s.setStringList(K_CHAT_ROLES, roles);
            s.setStringList(K_CHAT_TEXTS, texts);
            data.setChildObject(SCOPE_KEY, s);
        });
    }

    /** Deletes one false-positive mark by its signature. Runs in the background. */
    public void deleteFalsePositive(String signature) {
        if (signature == null || signature.isEmpty()) {
            return;
        }
        submit(() -> {
            String key = fpKey(signature);
            if (data.childObjectKeys().contains(key)) {
                data.deleteChildObject(key);
            }
        });
    }

    /** Deletes every false-positive mark. Runs in the background. Used only when the user opts in on Clear. */
    public void deleteAllFalsePositives() {
        submit(() -> {
            for (String key : new ArrayList<>(data.childObjectKeys())) {
                if (key.startsWith(FP_PREFIX)) {
                    data.deleteChildObject(key);
                }
            }
        });
    }

    /**
     * Deletes every saved finding and its request and response. Runs in the background. False-positive marks
     * are left in place on purpose, so a later scan doesn't re-list findings the user already dismissed;
     * {@link #deleteAllFalsePositives()} forgets them when the user asks.
     */
    public void deleteAll() {
        submit(() -> {
            for (String key : new ArrayList<>(data.childObjectKeys())) {
                if (key.startsWith(FINDING_PREFIX) || key.startsWith(CHAT_PREFIX)) {
                    data.deleteChildObject(key);
                }
            }
            for (String key : new ArrayList<>(data.httpRequestResponseKeys())) {
                if (key.startsWith(EVIDENCE_PREFIX)) {
                    data.deleteHttpRequestResponse(key);
                }
            }
        });
    }

    /** Finishes the pending writes, then stops the writer thread. Call it when the extension unloads. */
    public void close() {
        writer.shutdown();
        try {
            if (!writer.awaitTermination(CLOSE_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                writer.shutdownNow();
                log("OWASP Top 10 Helper: the newest findings could not all be saved to the project before "
                        + "the extension unloaded.");
            }
        } catch (InterruptedException e) {
            writer.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    private void submit(Runnable write) {
        if (data == null) {
            return;
        }
        try {
            writer.execute(() -> {
                try {
                    write.run();
                } catch (RuntimeException | LinkageError e) {
                    failed(e);
                }
            });
        } catch (RejectedExecutionException e) {
            // closed, because the extension is unloading
        }
    }

    private void failed(Throwable e) {
        long n = failures.incrementAndGet();
        if (n == 1 || n % 100 == 0) {
            log("OWASP Top 10 Helper could not save findings to the Burp project (" + n + " failure(s) so far): " + e);
        }
    }

    private void log(String message) {
        if (logging != null) {
            logging.logToError(message);
        }
    }

    // ---- the saved fields ----

    private static PersistedObject record(OffsetDateTime firstSeen, String host, String url, OwaspFinding f) {
        PersistedObject r = PersistedObject.persistedObject();
        r.setInteger(K_FORMAT, FORMAT);
        r.setString(K_FIRST_SEEN, firstSeen.toString());
        r.setString(K_HOST, orEmpty(host));
        r.setString(K_URL, orEmpty(url));
        r.setString(K_CATEGORY, f.category().name());
        r.setString(K_NAME, orEmpty(f.name()));
        r.setString(K_SEVERITY, f.severity().name());
        r.setString(K_CONFIDENCE, f.confidence().name());
        r.setString(K_DETAIL, orEmpty(f.detail()));
        r.setString(K_REMEDIATION, orEmpty(f.remediation()));
        r.setBoolean(K_ENDPOINT_SPECIFIC, f.endpointSpecific());
        r.setString(K_REQUEST_MARKERS, markersText(f.requestMarkers()));
        r.setString(K_RESPONSE_MARKERS, markersText(f.responseMarkers()));
        return r;
    }

    /** The false-positive mark saved in {@code r}, or null if its signature or format is missing or unknown. */
    private static FalsePositive readFalsePositive(PersistedObject r) {
        if (r == null) {
            return null;
        }
        Integer format = r.getInteger(K_FORMAT);
        String signature = r.getString(K_FP_SIGNATURE);
        if (format == null || format > FORMAT || signature == null || signature.isEmpty()) {
            return null;
        }
        OffsetDateTime marked = time(r.getString(K_FP_MARKED));
        return new FalsePositive(signature, orEmpty(r.getString(K_FP_REASON)),
                marked == null ? OffsetDateTime.now() : marked,
                orEmpty(r.getString(K_HOST)), orEmpty(r.getString(K_URL)), orEmpty(r.getString(K_NAME)));
    }

    /** A project key for a mark: a fixed-length hash of its signature, so any issue name is a valid key. */
    private static String fpKey(String signature) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(signature.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(FP_PREFIX.length() + 64).append(FP_PREFIX);
            for (byte b : hash) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            return FP_PREFIX + Integer.toHexString(signature.hashCode()); // SHA-256 is always present in practice
        }
    }

    /** The finding saved in {@code r}, or null if a required field is missing or unknown. */
    private static SavedFinding read(String id, PersistedObject r, boolean hasEvidence) {
        if (r == null) {
            return null;
        }
        Integer format = r.getInteger(K_FORMAT);
        OffsetDateTime firstSeen = time(r.getString(K_FIRST_SEEN));
        OwaspCategory category = constant(OwaspCategory.class, r.getString(K_CATEGORY));
        String name = r.getString(K_NAME);
        AuditIssueSeverity severity = constant(AuditIssueSeverity.class, r.getString(K_SEVERITY));
        AuditIssueConfidence confidence = constant(AuditIssueConfidence.class, r.getString(K_CONFIDENCE));
        if (format == null || format > FORMAT || firstSeen == null || category == null || name == null
                || severity == null || confidence == null) {
            return null;
        }
        OwaspFinding.Builder finding = OwaspFinding.of(category, name)
                .severity(severity)
                .confidence(confidence)
                .detail(orEmpty(r.getString(K_DETAIL)))
                .remediation(orEmpty(r.getString(K_REMEDIATION)))
                .requestMarkers(markers(r.getString(K_REQUEST_MARKERS)))
                .responseMarkers(markers(r.getString(K_RESPONSE_MARKERS)));
        if (Boolean.TRUE.equals(r.getBoolean(K_ENDPOINT_SPECIFIC))) {
            finding.endpointSpecific();
        }
        return new SavedFinding(id, firstSeen, orEmpty(r.getString(K_HOST)), orEmpty(r.getString(K_URL)),
                finding.build(), hasEvidence);
    }

    /** Markers as "12-34,56-78", the start and end offsets of the text the dashboard highlights. */
    static String markersText(List<Marker> markers) {
        if (markers == null) {
            return "";
        }
        StringBuilder s = new StringBuilder();
        for (Marker m : markers) {
            Range range = m == null ? null : m.range();
            if (range == null) {
                continue;
            }
            if (s.length() > 0) {
                s.append(',');
            }
            s.append(range.startIndexInclusive()).append('-').append(range.endIndexExclusive());
        }
        return s.toString();
    }

    /** The markers saved by {@link #markersText}. Malformed parts are dropped. */
    static List<Marker> markers(String saved) {
        List<Marker> markers = new ArrayList<>();
        if (saved == null || saved.isEmpty()) {
            return markers;
        }
        for (String part : saved.split(",")) {
            int dash = part.indexOf('-');
            if (dash <= 0) {
                continue;
            }
            try {
                int start = Integer.parseInt(part.substring(0, dash));
                int end = Integer.parseInt(part.substring(dash + 1));
                if (start >= 0 && start < end) {
                    markers.add(Marker.marker(start, end));
                }
            } catch (NumberFormatException e) {
                // not a pair of offsets
            }
        }
        return markers;
    }

    private static OffsetDateTime time(String saved) {
        if (saved == null) {
            return null;
        }
        try {
            return OffsetDateTime.parse(saved);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static <E extends Enum<E>> E constant(Class<E> type, String name) {
        if (name == null) {
            return null;
        }
        try {
            return Enum.valueOf(type, name);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String orEmpty(String value) {
        return value == null ? "" : value;
    }
}
