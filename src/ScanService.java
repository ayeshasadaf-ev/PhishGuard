import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;

/** Runs a scan, remembers it, and tells every listener (Observer pattern). */
public class ScanService {
    public record Outcome(HistoryEntry entry, ScanResult result, boolean cached) implements Json.Jsonable {
        @Override public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>(result.toMap());
            m.put("id", entry.id());
            m.put("time", entry.time());
            m.put("cached", cached);
            return m;
        }
    }

    private final PhishingDetector detector;
    private final HistoryStore store;
    private final LruCache<String, ScanResult> cache = new LruCache<>(200);
    private final List<ScanListener> listeners = new CopyOnWriteArrayList<>();

    public ScanService(PhishingDetector detector, HistoryStore store) { this.detector = detector; this.store = store; }

    public void addListener(ScanListener l) { listeners.add(l); }
    public void invalidateCache() { cache.clear(); }          // blocklist changed -> old results are stale
    public LruCache<String, ScanResult> cache() { return cache; }
    public PhishingDetector detector() { return detector; }

    private ScanResult analyze(String text, boolean[] hit) {
        String key = sha256(text);
        ScanResult r = cache.get(key);
        hit[0] = r != null;
        if (r == null) { r = detector.analyze(text); cache.put(key, r); }
        return r;
    }

    public Outcome scan(String text, LocalDateTime when) {
        boolean[] hit = new boolean[1];
        ScanResult r = analyze(text, hit);
        HistoryEntry entry = HistoryEntry.from(r, text, when);
        try {
            entry = store.save(entry);
        } catch (Exception e) {
            System.err.println("Could not save history: " + e.getMessage());
        }
        for (ScanListener l : listeners) {
            try { l.onScan(new ScanEvent(entry, r)); } catch (Exception e) { System.err.println("Listener failed: " + e); }
        }
        return new Outcome(entry, r, hit[0]);
    }

    /** Re-analyses the stored text of an old scan (no new history row). */
    public Optional<Outcome> report(long id) throws Exception {
        for (HistoryEntry e : store.all()) {
            if (e.id() == id) return Optional.of(new Outcome(e, analyze(e.text(), new boolean[1]), false));
        }
        return Optional.empty();
    }

    private static String sha256(String s) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) { return s; }
    }
}
