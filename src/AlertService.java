import java.util.*;

/**
 * Alert queue. Pending (status New) alerts live in a hand-written MaxHeap so the most serious
 * one is always on top: add = O(log n), triage next (extract max) = O(log n).
 * Priority = severity, then score, then newest first.
 */
public class AlertService implements ScanListener {
    public static final int THRESHOLD = 10;     // scans below this score never raise an alert

    public static final Comparator<Alert> PRIORITY = Comparator
        .comparingInt((Alert a) -> a.severity().rank())
        .thenComparingInt(Alert::score)
        .thenComparing(Alert::time)
        .thenComparingLong(Alert::id);

    private final HistoryStore store;
    private final Map<Long, Alert> byId = new HashMap<>();         // O(1) lookup by id
    private MaxHeap<Alert> pending = new MaxHeap<>(PRIORITY);
    private final Deque<String> log = new ArrayDeque<>();

    public AlertService(HistoryStore store) throws Exception { this.store = store; reload(); }

    public synchronized void reload() throws Exception {
        byId.clear();
        for (HistoryEntry e : store.all()) if (e.score() >= THRESHOLD) byId.put(e.id(), new Alert(e));
        rebuild();
        log.clear();
        note("heapify " + pending.size() + " pending alerts  O(n)");
    }

    private void rebuild() {
        List<Alert> open = new ArrayList<>();
        for (Alert a : byId.values()) if (a.status() == Alert.Status.NEW) open.add(a);
        pending = MaxHeap.heapify(open, PRIORITY);
    }

    private void note(String s) {
        log.addFirst(s);
        while (log.size() > 8) log.removeLast();
    }

    @Override public synchronized void onScan(ScanEvent ev) {
        HistoryEntry e = ev.entry();
        if (e.score() < THRESHOLD) return;
        Alert a = new Alert(e);
        byId.put(e.id(), a);
        pending.add(a);
        note("add #" + e.id() + " (" + a.severity().label() + ", " + a.score() + ")  sift-up O(log n)");
    }

    /** Takes the highest-priority pending alert off the heap and marks it Investigating. */
    public synchronized Alert triageNext() throws Exception {
        Alert a = pending.poll();
        if (a == null) return null;
        a.setStatus(Alert.Status.INVESTIGATING);
        store.updateStatus(a.id(), Alert.Status.INVESTIGATING.label());
        note("extractMax -> #" + a.id() + " (" + a.severity().label() + ", " + a.score() + ")  sift-down O(log n)");
        return a;
    }

    public synchronized boolean setStatus(long id, String status) throws Exception {
        Alert a = byId.get(id);
        if (a == null) return false;
        Alert.Status s = Alert.Status.parse(status);
        a.setStatus(s);
        store.updateStatus(id, s.label());
        rebuild();
        note("#" + id + " -> " + s.label() + "  rebuild heap O(n)");
        return true;
    }

    public synchronized int pendingSize() { return pending.size(); }

    public synchronized Map<String, Object> snapshot() {
        // heap sort: build a heap of everything, then poll it in priority order
        List<Alert> sorted = MaxHeap.heapify(byId.values(), PRIORITY).sortedDesc();
        Map<String, Integer> bySev = new LinkedHashMap<>(), byStatus = new LinkedHashMap<>();
        for (Severity s : Severity.values()) bySev.put(s.label(), 0);
        for (Alert.Status s : Alert.Status.values()) byStatus.put(s.label(), 0);
        for (Alert a : sorted) {
            byStatus.merge(a.status().label(), 1, Integer::sum);
            if (a.status() == Alert.Status.NEW || a.status() == Alert.Status.INVESTIGATING) bySev.merge(a.severity().label(), 1, Integer::sum);
        }
        List<Map<String, Object>> nodes = new ArrayList<>();
        List<Alert> arr = pending.toList();
        for (int i = 0; i < Math.min(15, arr.size()); i++) {
            Alert a = arr.get(i);
            nodes.add(Json.obj("i", i, "id", a.id(), "severity", a.severity().label(), "score", a.score(), "event", a.event()));
        }
        Alert top = pending.peek();
        Map<String, Object> heap = Json.obj("size", pending.size(), "height", pending.height(), "nodes", nodes,
                "top", top == null ? null : top.toMap(), "log", new ArrayList<>(log));
        return Json.obj("total", sorted.size(), "alerts", sorted.size() > 300 ? sorted.subList(0, 300) : sorted,
                "bySeverity", bySev, "byStatus", byStatus, "heap", heap);
    }
}
