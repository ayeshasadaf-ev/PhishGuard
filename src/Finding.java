import java.util.List;
import java.util.Map;

/** One thing a detection rule noticed. Immutable value object. */
public record Finding(String title, Dimension dimension, int points, String evidence,
                      String detail, List<String> terms) implements Json.Jsonable {

    public Severity severity() { return Severity.fromPoints(points); }

    public String asReason() {
        return title + (evidence == null || evidence.isEmpty() ? "" : ": " + evidence) + " (+" + points + ")";
    }

    @Override public Map<String, Object> toMap() {
        return Json.obj("title", title, "dimension", dimension.label(), "severity", severity().label(),
                "points", points, "evidence", evidence, "detail", detail, "terms", terms);
    }
}
