import java.util.Map;

/** A link found in the scanned text and how risky it looks. */
public record LinkInfo(String url, String host, int points, String reason) implements Json.Jsonable {
    public String risk() { return points >= 30 ? "DANGEROUS" : points >= 10 ? "SUSPICIOUS" : "CLEAN"; }

    @Override public Map<String, Object> toMap() {
        return Json.obj("url", url, "host", host, "points", points, "risk", risk(), "reason", reason);
    }
}
