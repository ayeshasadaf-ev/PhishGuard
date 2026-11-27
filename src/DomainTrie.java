import java.util.*;

/**
 * DSA: trie keyed by domain LABELS in reverse order (com -> evil -> login).
 * Blocking "evil.com" therefore also covers "login.evil.com", and a lookup costs
 * O(number of labels) no matter how many domains are stored.
 */
public class DomainTrie {
    private static final class Node {
        final Map<String, Node> kids = new TreeMap<>();
        boolean end;
    }

    private final Node root = new Node();
    private int size;

    private static String[] labels(String d) {
        String[] p = d.toLowerCase(Locale.ROOT).split("\\.");
        for (int i = 0; i < p.length / 2; i++) { String t = p[i]; p[i] = p[p.length - 1 - i]; p[p.length - 1 - i] = t; }
        return p;
    }

    public boolean add(String domain) {
        Node cur = root;
        for (String l : labels(domain)) cur = cur.kids.computeIfAbsent(l, k -> new Node());
        if (cur.end) return false;
        cur.end = true;
        size++;
        return true;
    }

    public boolean remove(String domain) {
        Node cur = root;
        for (String l : labels(domain)) { cur = cur.kids.get(l); if (cur == null) return false; }
        if (!cur.end) return false;
        cur.end = false;
        size--;
        return true;
    }

    /** The stored rule that covers this host (itself or a parent domain), or null. */
    public String matchingRule(String host) {
        Node cur = root;
        Deque<String> seen = new ArrayDeque<>();
        for (String l : labels(host)) {
            cur = cur.kids.get(l);
            if (cur == null) return null;
            seen.addFirst(l);
            if (cur.end) return String.join(".", seen);
        }
        return null;
    }

    /** Labels (TLD first) that exist in the trie along this host's path. Used for the lookup visual. */
    public List<String> path(String host) {
        List<String> out = new ArrayList<>();
        Node cur = root;
        for (String l : labels(host)) {
            cur = cur.kids.get(l);
            if (cur == null) break;
            out.add(l);
        }
        return out;
    }

    /** All stored domains ending with the given suffix ("xyz", "evil.com"); empty suffix = everything. */
    public List<String> withSuffix(String suffix) {
        Node cur = root;
        Deque<String> stack = new ArrayDeque<>();
        if (suffix != null && !suffix.isBlank()) {
            for (String l : labels(suffix)) {
                cur = cur.kids.get(l);
                if (cur == null) return List.of();
                stack.addFirst(l);
            }
        }
        List<String> out = new ArrayList<>();
        collect(cur, stack, out);
        Collections.sort(out);
        return out;
    }

    private void collect(Node n, Deque<String> stack, List<String> out) {
        if (n.end) out.add(String.join(".", stack));
        for (Map.Entry<String, Node> e : n.kids.entrySet()) {
            stack.addFirst(e.getKey());
            collect(e.getValue(), stack, out);
            stack.removeFirst();
        }
    }

    public int size() { return size; }
}
