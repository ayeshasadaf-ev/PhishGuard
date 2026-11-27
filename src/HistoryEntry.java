import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

/** One stored scan. Immutable; "changing" the status creates a new copy. */
public record HistoryEntry(long id, String time, int score, String verdict, String text,
                           String severity, int findings, String tags, String domains,
                           String status) implements Json.Jsonable {

    public static final DateTimeFormatter FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    public static final int TEXT_MAX = 600;

    public static HistoryEntry from(ScanResult r, String text, LocalDateTime when) {
        String t = text.trim();
        if (t.length() > TEXT_MAX) t = t.substring(0, TEXT_MAX);
        List<String> tags = new ArrayList<>();
        for (Finding f : r.findings()) if (!tags.contains(f.title()) && tags.size() < 6) tags.add(f.title());
        List<String> hosts = new ArrayList<>();
        for (LinkInfo l : r.links()) if (!l.host().isEmpty() && !hosts.contains(l.host()) && hosts.size() < 8) hosts.add(l.host());
        return new HistoryEntry(0, FMT.format(when), r.score(), r.verdict(), t, r.severity().label(),
                r.findings().size(), String.join(",", tags), String.join(",", hosts), "New");
    }

    public HistoryEntry withId(long newId) {
        return new HistoryEntry(newId, time, score, verdict, text, severity, findings, tags, domains, status);
    }
    public HistoryEntry withStatus(String s) {
        return new HistoryEntry(id, time, score, verdict, text, severity, findings, tags, domains, s);
    }

    public LocalDateTime when() { return LocalDateTime.parse(time, FMT); }
    public Severity sev() { return Severity.parse(severity); }
    public boolean isThreat() { return !verdict.equals("Safe"); }
    public List<String> tagList() { return tags.isEmpty() ? List.of() : List.of(tags.split(",")); }
    public List<String> domainList() { return domains.isEmpty() ? List.of() : List.of(domains.split(",")); }

    @Override public Map<String, Object> toMap() {
        String snippet = text.replaceAll("\\s+", " ");
        if (snippet.length() > 140) snippet = snippet.substring(0, 140) + "...";
        return Json.obj("id", id, "time", time, "score", score, "verdict", verdict, "snippet", snippet,
                "severity", severity, "findings", findings, "tags", tagList(), "domains", domainList(),
                "status", status);
    }
}
