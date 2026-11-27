import java.time.LocalDateTime;
import java.util.*;

/** All API endpoints. Each method turns a Request into a Response. */
public class Controllers {
    private final ScanService scans;
    private final HistoryStore store;
    private final AlertService alerts;
    private final StatsService stats;
    private final DomainWatch watch;
    private final Blocklist blocklist;
    private final long startedAt = System.currentTimeMillis();

    public Controllers(ScanService scans, HistoryStore store, AlertService alerts, StatsService stats,
                       DomainWatch watch, Blocklist blocklist) {
        this.scans = scans; this.store = store; this.alerts = alerts; this.stats = stats;
        this.watch = watch; this.blocklist = blocklist;
    }

    public void register(Router r) {
        r.add("POST",   "/api/scan", this::scan);
        r.add("GET",    "/api/scans/(\\d+)", this::report);
        r.add("GET",    "/api/history", this::history);
        r.add("DELETE", "/api/history", this::clearHistory);
        r.add("GET",    "/api/stats", q -> Response.json(stats.compute(q.intParam("range", 0))));
        r.add("GET",    "/api/alerts", q -> Response.json(alerts.snapshot()));
        r.add("POST",   "/api/alerts/next", this::triage);
        r.add("POST",   "/api/alerts/(\\d+)/status", this::alertStatus);
        r.add("GET",    "/api/domains", q -> Response.json(watch.list()));
        r.add("POST",   "/api/domains/safe", q -> Response.json(Json.obj("changed", blocklist.markSafe(q.body()))));
        r.add("DELETE", "/api/domains/safe", q -> Response.json(Json.obj("changed", blocklist.unmarkSafe(q.param("domain")))));
        r.add("GET",    "/api/blocklist", q -> Response.json(blocklist.snapshot(q.param("suffix"))));
        r.add("POST",   "/api/blocklist", q -> Response.json(Json.obj("added", blocklist.block(q.body(), "manual"))));
        r.add("DELETE", "/api/blocklist", q -> Response.json(Json.obj("removed", blocklist.unblock(q.param("domain")))));
        r.add("GET",    "/api/blocklist/check", q -> Response.json(blocklist.check(q.param("host"))));
        r.add("POST",   "/api/seed", this::seed);
        r.add("GET",    "/api/health", this::health);
    }

    private Response scan(Request q) {
        String text = q.body().trim();
        if (text.isEmpty()) throw new IllegalArgumentException("Please paste an email, message or URL");
        return Response.json(scans.scan(text, LocalDateTime.now()));
    }

    private Response report(Request q) throws Exception {
        Optional<ScanService.Outcome> o = scans.report(Long.parseLong(q.groups().get(0)));
        return o.isPresent() ? Response.json(o.get()) : Response.error(404, "Scan not found");
    }

    private Response history(Request q) throws Exception {
        int limit = Math.max(1, Math.min(1000, q.intParam("limit", 500)));
        List<Map<String, Object>> rows = new ArrayList<>();
        for (HistoryEntry e : store.recent(limit)) rows.add(e.toMap());
        return Response.json(rows);
    }

    private Response clearHistory(Request q) throws Exception {
        store.clear();
        alerts.reload();
        scans.invalidateCache();
        return Response.json(Json.obj("cleared", true));
    }

    private Response triage(Request q) throws Exception {
        Alert a = alerts.triageNext();
        return Response.json(Json.obj("triaged", a == null ? null : a.toMap()));
    }

    private Response alertStatus(Request q) throws Exception {
        boolean ok = alerts.setStatus(Long.parseLong(q.groups().get(0)), q.body().trim());
        return ok ? Response.json(Json.obj("updated", true)) : Response.error(404, "Alert not found");
    }

    private Response seed(Request q) throws Exception {
        int n = Math.max(1, Math.min(200, q.intParam("n", 36)));
        Random rnd = new Random();
        for (SampleData.Sample s : SampleData.generate(n, System.nanoTime())) {
            ScanService.Outcome o = scans.scan(s.text(), s.when());
            if (o.entry().score() < AlertService.THRESHOLD || o.entry().id() == 0) continue;
            double r = rnd.nextDouble();                       // give some alerts a history, so every status has data
            if (r < 0.30) alerts.setStatus(o.entry().id(), "Resolved");
            else if (r < 0.45) alerts.setStatus(o.entry().id(), "Investigating");
            else if (r < 0.53) alerts.setStatus(o.entry().id(), "False positive");
        }
        return Response.json(Json.obj("added", n));
    }

    private Response health(Request q) {
        LruCache<String, ScanResult> c = scans.cache();
        List<String> rules = scans.detector().ruleNames();
        return Response.json(Json.obj(
            "engine", Json.obj("rules", rules.size(), "names", rules),
            "cache", Json.obj("size", c.size(), "capacity", c.capacity(), "hits", c.hits(), "misses", c.misses(), "hitRate", c.hitRatePercent()),
            "heap", Json.obj("pending", alerts.pendingSize()),
            "blocklist", Json.obj("size", blocklist.size(), "safe", blocklist.safeCount(), "auto", blocklist.autoCount()),
            "store", store.name(), "uptimeSec", (System.currentTimeMillis() - startedAt) / 1000,
            "java", System.getProperty("java.version")));
    }
}
