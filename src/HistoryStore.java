import java.util.List;

/** Where scan history is kept. Two implementations: file (default) and MySQL. */
public interface HistoryStore {
    /** Stores the entry, assigns its id and returns the stored copy. */
    HistoryEntry save(HistoryEntry entry) throws Exception;
    /** Every stored scan, newest first. */
    List<HistoryEntry> all() throws Exception;
    boolean updateStatus(long id, String status) throws Exception;
    /** Deletes every saved scan (resets the history). */
    void clear() throws Exception;
    String name();

    default List<HistoryEntry> recent(int limit) throws Exception {
        List<HistoryEntry> a = all();
        return a.subList(0, Math.min(limit, a.size()));
    }
}
