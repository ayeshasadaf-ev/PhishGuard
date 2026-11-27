import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/**
 * Default storage: one tab-separated line per scan in data/history.tsv.
 * Old 4-column files (from earlier versions) are upgraded automatically on first start.
 */
public class FileHistoryStore implements HistoryStore {
    private final Path file;
    private final List<HistoryEntry> rows = new ArrayList<>();   // oldest -> newest
    private long nextId = 1;

    public FileHistoryStore(Path file) throws IOException {
        this.file = file;
        if (file.getParent() != null) Files.createDirectories(file.getParent());
        if (!Files.exists(file)) Files.createFile(file);
        boolean legacy = false;
        long maxId = 0;
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            if (line.isBlank()) continue;
            String[] p = line.split("\t", -1);
            try {
                if (p.length >= 10) {
                    HistoryEntry e = new HistoryEntry(Long.parseLong(p[0]), p[1], Integer.parseInt(p[2]), p[3],
                            unesc(p[4]), p[5], Integer.parseInt(p[6]), p[7], p[8], p[9]);
                    rows.add(e);
                    maxId = Math.max(maxId, e.id());
                } else if (p.length >= 4) {                       // legacy: time, score, verdict, snippet
                    legacy = true;
                    int score = Integer.parseInt(p[1]);
                    rows.add(new HistoryEntry(0, p[0], score, p[2], p[3],
                            Severity.fromScore(score).label(), 0, "", "", "New"));
                }
            } catch (NumberFormatException ignored) { }
        }
        nextId = maxId + 1;
        if (legacy) {
            for (int i = 0; i < rows.size(); i++) if (rows.get(i).id() == 0) rows.set(i, rows.get(i).withId(nextId++));
            rewrite();
        }
    }

    @Override
    public synchronized HistoryEntry save(HistoryEntry e) throws IOException {
        HistoryEntry s = e.withId(nextId++);
        rows.add(s);
        Files.writeString(file, line(s) + "\n", StandardCharsets.UTF_8, StandardOpenOption.APPEND, StandardOpenOption.CREATE);
        return s;
    }

    @Override
    public synchronized List<HistoryEntry> all() {
        List<HistoryEntry> out = new ArrayList<>(rows);
        out.sort(Comparator.comparingLong(HistoryEntry::id).reversed());
        return out;
    }

    @Override
    public synchronized boolean updateStatus(long id, String status) throws IOException {
        for (int i = 0; i < rows.size(); i++) {
            if (rows.get(i).id() == id) {
                rows.set(i, rows.get(i).withStatus(status));
                rewrite();
                return true;
            }
        }
        return false;
    }

    @Override
    public synchronized void clear() throws IOException {
        rows.clear();
        nextId = 1;
        Files.writeString(file, "", StandardCharsets.UTF_8, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.CREATE);
    }

    @Override public String name() { return "file (" + file + ")"; }

    private void rewrite() throws IOException {
        StringBuilder sb = new StringBuilder();
        for (HistoryEntry e : rows) sb.append(line(e)).append('\n');
        Files.writeString(file, sb.toString(), StandardCharsets.UTF_8, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.CREATE);
    }

    private static String line(HistoryEntry e) {
        return e.id() + "\t" + e.time() + "\t" + e.score() + "\t" + e.verdict() + "\t" + esc(e.text()) + "\t"
             + e.severity() + "\t" + e.findings() + "\t" + e.tags() + "\t" + e.domains() + "\t" + e.status();
    }

    // newlines and tabs inside the text are escaped so one scan always stays on one line
    private static String esc(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\t", "\\t").replace("\r", "").replace("\n", "\\n");
    }
    private static String unesc(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char n = s.charAt(++i);
                sb.append(n == 'n' ? '\n' : n == 't' ? '\t' : n);
            } else sb.append(c);
        }
        return sb.toString();
    }
}
