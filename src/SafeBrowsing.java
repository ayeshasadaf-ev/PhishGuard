import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Client for Google Safe Browsing (Lookup API v4, threatMatches:find).
 *
 * - Disabled (does nothing) when no API key is set.
 * - Any network error, timeout or odd reply means "no information": the scan carries on with the other rules.
 * - Answers are kept in an LruCache so a repeated link is not sent to Google twice.
 * - Privacy: this API version sends the full URL to Google.
 */
public class SafeBrowsing {
    /** How the HTTP call is made. A test can replace it with a fake that returns a canned reply. */
    public interface Transport {
        String post(String url, String jsonBody) throws Exception;
    }

    static final String ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find";
    static final int MAX_BATCH = 500;                       // API limit per request

    private static final Pattern MATCH = Pattern.compile(
        "\"threatType\"\\s*:\\s*\"([A-Z_]+)\"[^}]*?\"threat\"\\s*:\\s*\\{\\s*\"url\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");

    private final String key;
    private final Transport transport;
    private final LruCache<String, String> cache = new LruCache<>(500);   // "" = checked and not listed

    public SafeBrowsing(String apiKey, Transport transport) {
        this.key = apiKey == null ? "" : apiKey.trim();
        this.transport = transport;
    }

    /** Reads SB_KEY from the environment. No key -> a disabled instance. */
    public static SafeBrowsing fromEnv() {
        return new SafeBrowsing(System.getenv("SB_KEY"), httpTransport());
    }

    public boolean enabled() { return !key.isEmpty(); }
    public LruCache<String, String> cache() { return cache; }

    /** Returns url -> threat type (for example SOCIAL_ENGINEERING) for the URLs that Google lists. */
    public Map<String, String> check(List<String> urls) {
        Map<String, String> listed = new LinkedHashMap<>();
        if (!enabled()) return listed;

        List<String> todo = new ArrayList<>();
        for (String u : new LinkedHashSet<>(urls)) {
            String cached = cache.get(u);
            if (cached == null) todo.add(u);
            else if (!cached.isEmpty()) listed.put(u, cached);
        }
        for (int i = 0; i < todo.size(); i += MAX_BATCH) {
            List<String> batch = todo.subList(i, Math.min(todo.size(), i + MAX_BATCH));
            try {
                String reply = transport.post(ENDPOINT + "?key=" + key, requestBody(batch));
                Map<String, String> found = parse(reply);
                for (String u : batch) {
                    String type = found.get(u);
                    cache.put(u, type == null ? "" : type);
                    if (type != null) listed.put(u, type);
                }
            } catch (Exception e) {
                // Print only the class name: the message could contain the URL with the key in it.
                System.err.println("Safe Browsing lookup skipped (" + e.getClass().getSimpleName() + ")");
            }
        }
        return listed;
    }

    static String requestBody(List<String> urls) {
        StringBuilder entries = new StringBuilder();
        for (String u : urls) {
            if (entries.length() > 0) entries.append(',');
            entries.append("{\"url\":").append(Json.str(u)).append('}');
        }
        return "{\"client\":{\"clientId\":\"phishguard\",\"clientVersion\":\"1.0\"},"
             + "\"threatInfo\":{\"threatTypes\":[\"SOCIAL_ENGINEERING\",\"MALWARE\",\"UNWANTED_SOFTWARE\"],"
             + "\"platformTypes\":[\"ANY_PLATFORM\"],\"threatEntryTypes\":[\"URL\"],"
             + "\"threatEntries\":[" + entries + "]}}";
    }

    /** Empty "{}" means nothing listed. Anything that is not a JSON object is treated as an error. */
    static Map<String, String> parse(String reply) throws IOException {
        if (reply == null || !reply.trim().startsWith("{")) throw new IOException("unexpected reply");
        Map<String, String> out = new LinkedHashMap<>();
        Matcher m = MATCH.matcher(reply);
        while (m.find()) {
            String url = m.group(2).replace("\\/", "/").replace("\\\"", "\"").replace("\\\\", "\\");
            String type = m.group(1);
            String old = out.get(url);
            if (old == null || type.equals("SOCIAL_ENGINEERING")) out.put(url, type);   // phishing wins if several
        }
        return out;
    }

    private static Transport httpTransport() {
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
        return (url, body) -> {
            HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(4))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
            HttpResponse<String> res = client.send(req, HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() != 200) throw new IOException("HTTP " + res.statusCode());
            return res.body();
        };
    }
}
