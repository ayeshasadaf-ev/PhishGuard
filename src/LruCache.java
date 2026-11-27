import java.util.LinkedHashMap;
import java.util.Map;

/**
 * DSA: least-recently-used cache = hash map + doubly linked list (LinkedHashMap in access order).
 * get/put are O(1); when full, the entry nobody has touched for longest is evicted.
 */
public class LruCache<K, V> {
    private final int capacity;
    private final LinkedHashMap<K, V> map;
    private long hits, misses;

    public LruCache(int capacity) {
        this.capacity = capacity;
        this.map = new LinkedHashMap<>(16, 0.75f, true) {
            @Override protected boolean removeEldestEntry(Map.Entry<K, V> eldest) { return size() > LruCache.this.capacity; }
        };
    }

    public synchronized V get(K key) {
        V v = map.get(key);
        if (v == null) misses++; else hits++;
        return v;
    }
    public synchronized void put(K key, V value) { map.put(key, value); }
    public synchronized void clear() { map.clear(); }
    public synchronized int size() { return map.size(); }
    public int capacity() { return capacity; }
    public synchronized long hits() { return hits; }
    public synchronized long misses() { return misses; }
    public synchronized int hitRatePercent() { return hits + misses == 0 ? 0 : (int) Math.round(100.0 * hits / (hits + misses)); }
}
