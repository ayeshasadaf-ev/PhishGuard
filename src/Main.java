import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.Executors;

/**
 * PhishGuard - phishing detection dashboard using only the JDK.
 *   /api/...        JSON API (see Controllers.java)
 *   everything else static files from ./web
 *
 * Optional environment variables:
 *   PORT       (default 8080)
 *   DB_URL     e.g. jdbc:mysql://localhost:3306/phishguard   (enables MySQL)
 *   DB_USER, DB_PASS
 *   SB_KEY     Google Safe Browsing API key (enables the "Listed by Google Safe Browsing" rule)
 */
public class Main {
    private static final int MAX_BODY = 20_000;
    private static final Path WEB_ROOT = Paths.get("web").toAbsolutePath().normalize();
    private static final Router router = new Router();

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));

        // ----- build the object graph (each class gets what it needs through its constructor) -----
        HistoryStore store = createStore();
        Blocklist blocklist = new Blocklist(Paths.get("data", "lists.tsv"));
        DomainAnalyzer analyzer = new DomainAnalyzer(blocklist);
        SafeBrowsing safeBrowsing = SafeBrowsing.fromEnv();      // off unless SB_KEY is set
        ScanService scans = new ScanService(PhishingDetector.standard(analyzer, safeBrowsing), store);
        AlertService alerts = new AlertService(store);
        scans.addListener(blocklist);              // Observer pattern: both react to every finished scan
        scans.addListener(alerts);
        blocklist.setOnChange(scans::invalidateCache);
        new Controllers(scans, store, alerts, new StatsService(store, blocklist, analyzer),
                new DomainWatch(store, analyzer, blocklist), blocklist).register(router);

        System.out.println("History storage: " + store.name());
        System.out.println("Google Safe Browsing: " + (safeBrowsing.enabled() ? "on" : "off (set SB_KEY to enable)"));
        // Locally we bind to 127.0.0.1 only. On a host like Railway (PORT is set) we must bind to all interfaces.
        String bindHost = System.getenv("PORT") != null ? "0.0.0.0" : "127.0.0.1";
        HttpServer server = HttpServer.create(new InetSocketAddress(bindHost, port), 0);
        server.createContext("/api/", Main::handleApi);
        server.createContext("/", Main::handleStatic);
        server.setExecutor(Executors.newFixedThreadPool(8));
        server.start();
        System.out.println("PhishGuard running at http://localhost:" + port);
    }

    private static HistoryStore createStore() throws IOException {
        String dbUrl = System.getenv("DB_URL");
        if (dbUrl != null && !dbUrl.isBlank()) {
            try {
                return new MySqlHistoryStore(dbUrl,
                        System.getenv().getOrDefault("DB_USER", "root"),
                        System.getenv().getOrDefault("DB_PASS", ""));
            } catch (Exception e) {
                System.err.println("MySQL unavailable (" + e.getMessage() + "), using file storage instead.");
            }
        }
        return new FileHistoryStore(Paths.get("data", "history.tsv"));
    }

    // ---------- /api/* ----------
    private static void handleApi(HttpExchange ex) throws IOException {
        try {
            if (!hostOk(ex)) { send(ex, 403, "application/json", "{\"error\":\"Bad host header\"}"); return; }
            String method = ex.getRequestMethod();
            // Browsers cannot add a custom header to a cross-site "simple" request, so this blocks CSRF.
            if (!method.equals("GET") && ex.getRequestHeaders().getFirst("X-PG") == null) {
                send(ex, 403, "application/json", "{\"error\":\"Missing X-PG header\"}");
                return;
            }
            byte[] raw = ex.getRequestBody().readNBytes(MAX_BODY + 1);
            if (raw.length > MAX_BODY) { send(ex, 413, "application/json", "{\"error\":\"Input too long (max 20,000 characters)\"}"); return; }
            Response r = router.dispatch(method, ex.getRequestURI().getPath(), parseQuery(ex.getRequestURI().getRawQuery()),
                    new String(raw, StandardCharsets.UTF_8));
            send(ex, r.code(), "application/json", r.body());
        } catch (Exception e) {
            e.printStackTrace();
            send(ex, 500, "application/json", "{\"error\":\"Internal error\"}");
        }
    }

    private static Map<String, String> parseQuery(String q) {
        Map<String, String> m = new HashMap<>();
        if (q == null || q.isEmpty()) return m;
        for (String pair : q.split("&")) {
            int i = pair.indexOf('=');
            String k = URLDecoder.decode(i < 0 ? pair : pair.substring(0, i), StandardCharsets.UTF_8);
            String v = i < 0 ? "" : URLDecoder.decode(pair.substring(i + 1), StandardCharsets.UTF_8);
            m.put(k, v);
        }
        return m;
    }

    // Extra allowed hosts for deployment: Railway sets RAILWAY_PUBLIC_DOMAIN; ALLOWED_HOSTS is a comma-separated override.
    private static final Set<String> ALLOWED_HOSTS = new HashSet<>();
    static {
        String pub = System.getenv("RAILWAY_PUBLIC_DOMAIN");
        if (pub != null && !pub.isBlank()) ALLOWED_HOSTS.add(pub.trim().toLowerCase());
        String extra = System.getenv("ALLOWED_HOSTS");
        if (extra != null) for (String h : extra.split(",")) if (!h.isBlank()) ALLOWED_HOSTS.add(h.trim().toLowerCase());
    }

    private static boolean hostOk(HttpExchange ex) {          // blocks DNS-rebinding attacks
        String h = ex.getRequestHeaders().getFirst("Host");
        if (h == null || h.startsWith("localhost") || h.startsWith("127.0.0.1")) return true;
        String host = h.toLowerCase();
        int colon = host.indexOf(':');
        if (colon >= 0) host = host.substring(0, colon);
        return ALLOWED_HOSTS.contains(host);
    }

    // ---------- static files ----------
    private static void handleStatic(HttpExchange ex) throws IOException {
        if (!hostOk(ex)) { send(ex, 403, "text/plain", "Forbidden"); return; }
        String p = ex.getRequestURI().getPath();
        if (p.equals("/")) p = "/index.html";
        Path file = WEB_ROOT.resolve(p.substring(1)).normalize();
        if (!file.startsWith(WEB_ROOT) || !Files.isRegularFile(file)) {   // blocks ../ path traversal
            send(ex, 404, "text/plain", "Not found");
            return;
        }
        String name = file.getFileName().toString();
        String type = name.endsWith(".html") ? "text/html; charset=utf-8"
                    : name.endsWith(".css")  ? "text/css; charset=utf-8"
                    : name.endsWith(".js")   ? "application/javascript; charset=utf-8"
                    : name.endsWith(".svg")  ? "image/svg+xml"
                    : name.endsWith(".ico")  ? "image/x-icon"
                    : "application/octet-stream";
        ex.getResponseHeaders().set("Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
          + "font-src https://fonts.gstatic.com; img-src 'self' data:; script-src 'self'; connect-src 'self'; frame-ancestors 'none'");
        sendBytes(ex, 200, type, Files.readAllBytes(file));
    }

    private static void send(HttpExchange ex, int code, String type, String body) throws IOException {
        sendBytes(ex, code, type.startsWith("application/json") ? "application/json; charset=utf-8" : type,
                body.getBytes(StandardCharsets.UTF_8));
    }

    private static void sendBytes(HttpExchange ex, int code, String type, byte[] bytes) throws IOException {
        ex.getResponseHeaders().set("Content-Type", type);
        ex.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        ex.getResponseHeaders().set("Referrer-Policy", "no-referrer");
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(code, bytes.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(bytes); }
    }
}
