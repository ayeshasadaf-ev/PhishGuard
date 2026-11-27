import java.util.*;

/** The outcome of analysing one message / email / URL. */
public record ScanResult(int score, String verdict, Severity severity, List<Finding> findings,
                         List<LinkInfo> links, List<String> tips, List<Breakdown> breakdown,
                         String narrative) implements Json.Jsonable {

    public record Breakdown(String name, int percent, String level) {}

    @Override public Map<String, Object> toMap() {
        List<String> reasons = new ArrayList<>();
        for (Finding f : findings) reasons.add(f.asReason());
        if (reasons.isEmpty()) reasons.add("No common phishing signals were found.");
        List<Map<String, Object>> bd = new ArrayList<>();
        for (Breakdown b : breakdown) bd.add(Json.obj("name", b.name(), "percent", b.percent(), "level", b.level()));
        return Json.obj("score", score, "verdict", verdict, "severity", severity.label(),
                "findings", findings, "reasons", reasons, "links", links, "tips", tips,
                "breakdown", bd, "narrative", narrative);
    }
}
