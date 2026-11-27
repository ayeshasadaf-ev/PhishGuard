import java.util.List;
import java.util.Map;

/** A parsed API request. groups = values captured by the route's regex. */
public record Request(String method, String path, Map<String, String> query, String body, List<String> groups) {
    public String param(String name) { return query.getOrDefault(name, ""); }
    public int intParam(String name, int fallback) {
        try { return Integer.parseInt(query.get(name)); } catch (Exception e) { return fallback; }
    }
}
