import java.time.LocalDateTime;
import java.util.*;

/** Domain Watch: every domain seen in scans, profiled by DomainAnalyzer. */
public class DomainWatch {
    private static final class Agg {
        LocalDateTime first, last;
        int count, maxScore;
    }

    private final HistoryStore store;
    private final DomainAnalyzer analyzer;
    private final Blocklist blocklist;

    public DomainWatch(HistoryStore store, DomainAnalyzer analyzer, Blocklist blocklist) {
        this.store = store; this.analyzer = analyzer; this.blocklist = blocklist;
    }

    public Map<String, Object> list() throws Exception {
        Map<String, Agg> seen = new LinkedHashMap<>();
        List<HistoryEntry> all = store.all();
        Collections.reverse(all);                                   // oldest first
        for (HistoryEntry e : all) {
            LocalDateTime t = e.when();
            for (String d : e.domainList()) {
                Agg a = seen.computeIfAbsent(d, k -> new Agg());
                if (a.first == null) a.first = t;
                a.last = t;
                a.count++;
                a.maxScore = Math.max(a.maxScore, e.score());
            }
        }
        List<Map<String, Object>> rows = new ArrayList<>();
        Map<String, int[]> cats = new TreeMap<>();                  // category -> {total, active}
        Set<String> tlds = new TreeSet<>();
        for (Map.Entry<String, Agg> en : seen.entrySet()) {
            String d = en.getKey();
            Agg a = en.getValue();
            DomainAnalyzer.Profile p = analyzer.profile(d);
            boolean blocked = blocklist.isBlocked(d), safe = blocklist.isSafe(d);
            if (p.points() == 0 && !blocked && !safe) continue;    // nothing interesting about it
            String action = blocked ? "Blocked" : safe ? "Safe" : "Open";
            String tld = d.contains(".") ? d.substring(d.lastIndexOf('.') + 1) : "";
            tlds.add(tld);
            List<String> titles = new ArrayList<>();
            for (Finding f : p.findings()) titles.add(f.title());
            String insight = p.brand() != null
                ? d + " imitates " + p.brand().brand() + " (real site: " + p.brand().legit() + "). Seen in " + a.count + " scan(s); highest message score " + a.maxScore + "/100. Never enter credentials on it."
                : safe ? d + " was marked safe by you, so link penalties are skipped for it."
                : d + " triggered: " + (titles.isEmpty() ? "no domain signals" : String.join(", ", titles)) + ". Seen in " + a.count + " scan(s); highest message score " + a.maxScore + "/100.";
            rows.add(Json.obj("domain", d, "risk", p.risk10(), "impact", p.impact().label(), "category", p.category(),
                    "signature", p.signature(), "brand", p.brand() == null ? null : p.brand().brand(),
                    "legit", p.brand() == null ? null : p.brand().legit(), "first", HistoryEntry.FMT.format(a.first),
                    "last", HistoryEntry.FMT.format(a.last), "scans", a.count, "maxScore", a.maxScore,
                    "action", action, "tld", tld, "signals", titles, "insight", insight));
            int[] c = cats.computeIfAbsent(p.category(), k -> new int[2]);
            c[0]++;
            if (action.equals("Open")) c[1]++;
        }
        rows.sort((x, y) -> Integer.compare((int) y.get("risk"), (int) x.get("risk")));
        List<Map<String, Object>> catList = new ArrayList<>();
        for (Map.Entry<String, int[]> c : cats.entrySet()) catList.add(Json.obj("name", c.getKey(), "total", c.getValue()[0], "active", c.getValue()[1]));
        catList.sort((x, y) -> Integer.compare((int) y.get("total"), (int) x.get("total")));
        return Json.obj("rows", rows, "categories", catList, "tlds", tlds);
    }
}
