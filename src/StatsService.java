import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.*;

/** Builds every number the dashboards show from the stored scans. */
public class StatsService {
    private final HistoryStore store;
    private final Blocklist blocklist;
    private final DomainAnalyzer analyzer;

    public StatsService(HistoryStore store, Blocklist blocklist, DomainAnalyzer analyzer) {
        this.store = store; this.blocklist = blocklist; this.analyzer = analyzer;
    }

    /** Top-k entries of a count map, using a max-heap. O(n + k log n). */
    static <K> List<Map<String, Object>> topK(Map<K, Integer> counts, int k) {
        Comparator<Map.Entry<K, Integer>> byCount = Map.Entry.<K, Integer>comparingByValue()
            .thenComparing(e -> String.valueOf(e.getKey()), Comparator.reverseOrder());
        MaxHeap<Map.Entry<K, Integer>> heap = MaxHeap.heapify(counts.entrySet(), byCount);
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = 0; i < k && !heap.isEmpty(); i++) {
            Map.Entry<K, Integer> e = heap.poll();
            out.add(Json.obj("name", String.valueOf(e.getKey()), "count", e.getValue()));
        }
        return out;
    }

    /** range = number of days to look at (0 = everything). The trend chart uses 1 (hourly), 7 or 30 (daily). */
    public Map<String, Object> compute(int range) throws Exception {
        LocalDateTime now = LocalDateTime.now();
        List<HistoryEntry> all = store.all();
        List<HistoryEntry> in = new ArrayList<>();
        for (HistoryEntry e : all) if (range <= 0 || e.when().isAfter(now.minusDays(range))) in.add(e);
        List<HistoryEntry> threats = new ArrayList<>();
        int sus = 0, high = 0, critical = 0, openAlerts = 0, scansToday = 0, threatsToday = 0;
        long scoreSum = 0;
        LocalDate today = now.toLocalDate();
        for (HistoryEntry e : in) {
            scoreSum += e.score();
            boolean isToday = e.when().toLocalDate().equals(today);
            if (isToday) scansToday++;
            if (e.score() >= AlertService.THRESHOLD && e.status().equals("New")) openAlerts++;
            if (!e.isThreat()) continue;
            threats.add(e);
            if (e.verdict().equals("Suspicious")) sus++; else high++;
            if (e.sev() == Severity.CRITICAL) critical++;
            if (isToday) threatsToday++;
        }
        int total = in.size(), safe = total - threats.size();
        int avg = total == 0 ? 0 : (int) Math.round(scoreSum / (double) total);

        long cur = 0, prev = 0;
        for (HistoryEntry e : all) {
            if (!e.isThreat()) continue;
            if (e.when().isAfter(now.minusDays(7))) cur++; else if (e.when().isAfter(now.minusDays(14))) prev++;
        }
        Object delta = prev == 0 ? null : Math.round(1000.0 * (cur - prev) / prev) / 10.0;

        Map<String, Object> kpis = Json.obj("total", total, "safe", safe, "suspicious", sus, "dangerous", high,
            "threats", threats.size(), "avgScore", avg, "scansToday", scansToday, "threatsToday", threatsToday,
            "cleanRate", total == 0 ? 0 : Math.round(100.0 * safe / total), "critical", critical,
            "openAlerts", openAlerts, "blocked", blocklist.size(), "threatsDelta", delta);

        // ----- time series: fixed buckets (direct-address table), hourly for 24h, daily otherwise -----
        int days = range == 1 ? 1 : range == 30 ? 30 : 7;
        boolean hourly = days == 1;
        int n = hourly ? 24 : days;
        int[][] b = new int[n][7];                       // safe, suspicious, high, critical, highSev, medium, low
        LocalDateTime base = hourly ? now.truncatedTo(ChronoUnit.HOURS) : now.toLocalDate().atStartOfDay();
        for (HistoryEntry e : all) {
            long d = hourly ? ChronoUnit.HOURS.between(e.when().truncatedTo(ChronoUnit.HOURS), base)
                            : ChronoUnit.DAYS.between(e.when().toLocalDate(), base.toLocalDate());
            if (d < 0 || d >= n) continue;
            int[] x = b[n - 1 - (int) d];
            if (!e.isThreat()) { x[0]++; continue; }
            if (e.verdict().equals("Suspicious")) x[1]++; else x[2]++;
            switch (e.sev()) { case CRITICAL -> x[3]++; case HIGH -> x[4]++; case MEDIUM -> x[5]++; default -> x[6]++; }
        }
        List<Map<String, Object>> trend = new ArrayList<>();
        DateTimeFormatter dayFmt = DateTimeFormatter.ofPattern("d MMM");
        int peakIdx = -1, peak = 0;
        for (int i = 0; i < n; i++) {
            String label = hourly ? base.minusHours(n - 1 - i).format(DateTimeFormatter.ofPattern("HH:00"))
                                  : base.toLocalDate().minusDays(n - 1 - i).format(dayFmt);
            int th = b[i][1] + b[i][2];
            if (th > peak) { peak = th; peakIdx = i; }
            trend.add(Json.obj("label", label, "safe", b[i][0], "suspicious", b[i][1], "dangerous", b[i][2],
                "threats", th, "critical", b[i][3], "high", b[i][4], "medium", b[i][5], "low", b[i][6]));
        }

        // ----- aggregates over threats -----
        Map<String, Integer> cats = new HashMap<>(), brands = new HashMap<>(), doms = new HashMap<>(), origins = new HashMap<>();
        Map<String, GeoSim.Place> places = new HashMap<>();
        Map<String, Integer> riskyPts = new HashMap<>();
        int[] sev = new int[5];
        int fp = 0, auto = 0, confirmed = 0, pend = 0;
        for (HistoryEntry e : threats) {
            sev[e.sev().rank()]++;
            for (String t : e.tagList()) cats.merge(t, 1, Integer::sum);
            for (String d : e.domainList()) {
                int pts = riskyPts.computeIfAbsent(d, k -> analyzer.profile(k).points());
                if (pts <= 0) continue;
                doms.merge(d, 1, Integer::sum);
                GeoSim.Place p = GeoSim.of(d);
                places.put(p.code(), p);
                origins.merge(p.code(), 1, Integer::sum);
                DomainAnalyzer.BrandMatch bm = analyzer.brandMatch(d);
                if (bm != null) brands.merge(bm.brand(), 1, Integer::sum);
            }
            if (e.status().equals("False positive")) fp++;
            else if (e.sev() == Severity.CRITICAL) auto++;
            else if (e.status().equals("Investigating") || e.status().equals("Resolved")) confirmed++;
            else pend++;
        }
        int tt = Math.max(1, threats.size());
        List<Map<String, Object>> severity = new ArrayList<>();
        for (Severity s : new Severity[]{Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW})
            severity.add(Json.obj("name", s.label(), "count", sev[s.rank()], "percent", Math.round(100.0 * sev[s.rank()] / tt)));

        List<Map<String, Object>> geo = new ArrayList<>();
        for (Map<String, Object> o : topK(origins, 8)) {
            GeoSim.Place p = places.get((String) o.get("name"));
            geo.add(Json.obj("code", p.code(), "name", p.name(), "lat", p.lat(), "lon", p.lon(), "count", o.get("count")));
        }
        List<Map<String, Object>> feed = new ArrayList<>();
        for (HistoryEntry e : threats) {
            if (feed.size() >= 6) break;
            String src = "message";
            GeoSim.Place p = GeoSim.HOME;
            for (String d : e.domainList()) if (riskyPts.getOrDefault(d, 0) > 0) { src = d; p = GeoSim.of(d); break; }
            feed.add(Json.obj("event", new Alert(e).event(), "source", src,
                "code", p.code(), "time", e.time().substring(11), "severity", e.severity()));
        }

        // ----- alert pipeline: status x severity (concentric rings on the Intel page) -----
        List<Map<String, Object>> pipeline = new ArrayList<>();
        for (String st : new String[]{"New", "Investigating", "Resolved", "False positive"}) {
            int[] c = new int[5];
            int tot = 0;
            for (HistoryEntry e : in) if (e.score() >= AlertService.THRESHOLD && e.status().equals(st)) { c[e.sev().rank()]++; tot++; }
            pipeline.add(Json.obj("status", st, "total", tot, "critical", c[4], "high", c[3], "medium", c[2], "low", c[1]));
        }

        List<String> insights = new ArrayList<>();
        if (total == 0) insights.add("No scans yet. Run a scan or load demo data to start monitoring.");
        else {
            List<Map<String, Object>> tc = topK(cats, 1);
            if (!tc.isEmpty()) insights.add("Most frequent signal: " + tc.get(0).get("name") + " (" + tc.get(0).get("count") + " threats).");
            if (peakIdx >= 0) insights.add("Busiest " + (hourly ? "hour" : "day") + ": " + trend.get(peakIdx).get("label") + " with " + peak + " threats.");
            insights.add(blocklist.size() + " domains blocked (" + blocklist.autoCount() + " added automatically after critical scans).");
            insights.add(openAlerts == 0 ? "No alerts waiting for triage." : openAlerts + " alert(s) waiting for triage, highest severity first.");
        }

        return Json.obj("range", range, "granularity", hourly ? "hour" : "day", "kpis", kpis,
            "verdicts", Json.obj("safe", safe, "suspicious", sus, "dangerous", high),
            "severity", severity, "categories", topK(cats, 20), "brands", topK(brands, 5),
            "domains", topK(doms, 6), "origins", geo, "feed", feed, "trend", trend,
            "accuracy", Json.obj("confirmed", confirmed, "falsePositives", fp, "autoBlocked", auto, "pending", pend),
            "pipeline", pipeline, "insights", insights);
    }
}
