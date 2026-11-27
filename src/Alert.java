import java.util.*;

/** A scan that deserves an analyst's attention. Wraps a HistoryEntry and owns a mutable status. */
public final class Alert implements Json.Jsonable {
    public enum Status {
        NEW("New"), INVESTIGATING("Investigating"), RESOLVED("Resolved"), FALSE_POSITIVE("False positive");
        private final String label;
        Status(String label) { this.label = label; }
        public String label() { return label; }
        public static Status parse(String s) {
            for (Status v : values()) if (v.label.equalsIgnoreCase(s) || v.name().equalsIgnoreCase(s)) return v;
            return NEW;
        }
    }

    private final HistoryEntry entry;
    private volatile Status status;

    public Alert(HistoryEntry entry) { this.entry = entry; this.status = Status.parse(entry.status()); }

    public long id() { return entry.id(); }
    public int score() { return entry.score(); }
    public String time() { return entry.time(); }
    public Severity severity() { return entry.sev(); }
    public Status status() { return status; }
    public void setStatus(Status s) { this.status = s; }
    public String event() {
        if (!entry.tagList().isEmpty()) return entry.tagList().get(0);
        return entry.verdict().equals("High Risk") ? "Suspected phishing message" : entry.verdict().equals("Suspicious") ? "Suspicious message" : "Low-signal message";
    }
    public String source() { return entry.domainList().isEmpty() ? "message" : entry.domainList().get(0); }

    @Override public Map<String, Object> toMap() {
        return Json.obj("id", id(), "severity", severity().label(), "score", score(), "time", time(),
                "source", source(), "event", event(), "status", status.label(), "tags", entry.tagList());
    }
}
