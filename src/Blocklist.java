import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.LocalDateTime;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Domain blocklist (trie) + allowlist (hash set), saved in data/lists.tsv.
 * Also listens to scans and auto-blocks clearly malicious link hosts.
 */
public class Blocklist implements ScanListener {
    private static final Pattern DOMAIN = Pattern.compile(
        "^(?:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9-]{2,63}|\\d{1,3}(?:\\.\\d{1,3}){3})$");

    private final DomainTrie blocked = new DomainTrie();                    // O(labels) lookup, covers subdomains
    private final Set<String> safe = new HashSet<>();                       // O(1) exact lookup
    private final Map<String, String[]> meta = new LinkedHashMap<>();       // domain -> {time, reason}
    private final Path file;
    private Runnable onChange = () -> {};

    public Blocklist(Path file) throws IOException {
        this.file = file;
        if (file.getParent() != null) Files.createDirectories(file.getParent());
        if (!Files.exists(file)) Files.createFile(file);
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            String[] p = line.split("\t", -1);
            if (p.length < 2) continue;
            if (p[0].equals("B")) { blocked.add(p[1]); meta.put(p[1], new String[]{p.length > 2 ? p[2] : "", p.length > 3 ? p[3] : ""}); }
            else if (p[0].equals("S")) safe.add(p[1]);
        }
    }

    public void setOnChange(Runnable r) { this.onChange = r; }

    /** Turns "https://Evil.com:8080/x" into "evil.com"; returns null if it is not a valid domain. */
    public static String clean(String raw) {
        if (raw == null) return null;
        String s = raw.trim().toLowerCase(Locale.ROOT).replaceFirst("^[a-z]+://", "");
        s = s.split("[/?#\\s]")[0];
        int at = s.lastIndexOf('@');
        if (at >= 0) s = s.substring(at + 1);
        s = s.replaceFirst(":\\d+$", "");
        while (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        return DOMAIN.matcher(s).matches() ? s : null;
    }

    public synchronized boolean block(String domain, String reason) {
        String d = clean(domain);
        if (d == null) throw new IllegalArgumentException("Enter a valid domain such as evil-site.xyz");
        safe.remove(d);
        boolean added = blocked.add(d);
        if (added) { meta.put(d, new String[]{HistoryEntry.FMT.format(LocalDateTime.now()), reason}); save(); onChange.run(); }
        return added;
    }

    public synchronized boolean unblock(String domain) {
        String d = clean(domain);
        boolean removed = d != null && blocked.remove(d);
        if (removed) { meta.remove(d); save(); onChange.run(); }
        return removed;
    }

    public synchronized boolean markSafe(String domain) {
        String d = clean(domain);
        if (d == null) throw new IllegalArgumentException("Enter a valid domain");
        blocked.remove(d);
        meta.remove(d);
        boolean added = safe.add(d);
        save();
        onChange.run();
        return added;
    }

    public synchronized boolean unmarkSafe(String domain) {
        String d = clean(domain);
        boolean removed = d != null && safe.remove(d);
        if (removed) { save(); onChange.run(); }
        return removed;
    }

    public synchronized String matchingRule(String host) { return blocked.matchingRule(host); }
    public boolean isBlocked(String host) { return matchingRule(host) != null; }

    /** Allowlisted if the host or any parent domain is in the set (checked label by label). */
    public synchronized boolean isSafe(String host) {
        String h = host;
        while (h.contains(".")) {
            if (safe.contains(h)) return true;
            h = h.substring(h.indexOf('.') + 1);
        }
        return false;
    }

    public synchronized int size() { return blocked.size(); }
    public synchronized int safeCount() { return safe.size(); }
    public synchronized int autoCount() {
        int n = 0;
        for (String[] m : meta.values()) if (m[1].startsWith("auto")) n++;
        return n;
    }

    public synchronized Map<String, Object> check(String hostRaw) {
        String host = clean(hostRaw) == null ? String.valueOf(hostRaw).trim().toLowerCase(Locale.ROOT) : clean(hostRaw);
        String rule = blocked.matchingRule(host);
        return Json.obj("host", host, "blocked", rule != null, "rule", rule, "safe", isSafe(host),
                "path", blocked.path(host), "labels", labelsOf(host));
    }

    private static List<String> labelsOf(String host) {
        List<String> l = new ArrayList<>(Arrays.asList(host.split("\\.")));
        Collections.reverse(l);
        return l;
    }

    public synchronized Map<String, Object> snapshot(String suffix) {
        List<Map<String, Object>> entries = new ArrayList<>();
        Map<String, Integer> tlds = new TreeMap<>();
        for (String d : blocked.withSuffix(suffix)) {
            String[] m = meta.getOrDefault(d, new String[]{"", ""});
            entries.add(Json.obj("domain", d, "time", m[0], "reason", m[1], "auto", m[1].startsWith("auto")));
            tlds.merge(d.substring(d.lastIndexOf('.') + 1), 1, Integer::sum);
        }
        return Json.obj("size", blocked.size(), "entries", entries, "tlds", tlds, "safe", new TreeSet<>(safe));
    }

    @Override
    public void onScan(ScanEvent ev) {
        if (ev.entry().score() < 85) return;
        for (LinkInfo l : ev.result().links()) {
            if (l.points() >= 25 && !l.host().isEmpty() && !isSafe(l.host()) && clean(l.host()) != null) {
                block(l.host(), "auto: scan #" + ev.entry().id() + " scored " + ev.entry().score());
            }
        }
    }

    private void save() {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String[]> e : meta.entrySet()) sb.append("B\t").append(e.getKey()).append('\t').append(e.getValue()[0]).append('\t').append(e.getValue()[1]).append('\n');
        for (String s : safe) sb.append("S\t").append(s).append('\n');
        try { Files.writeString(file, sb.toString(), StandardCharsets.UTF_8, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.CREATE); }
        catch (IOException e) { System.err.println("Could not save lists: " + e.getMessage()); }
    }
}
