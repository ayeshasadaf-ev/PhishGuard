import java.util.*;

/**
 * DSA: array-based binary max-heap (priority queue written by hand).
 *   add      O(log n)   sift-up
 *   poll     O(log n)   sift-down  (removes the highest-priority element)
 *   peek     O(1)
 *   heapify  O(n)       Floyd's bottom-up build
 * "Highest priority" = the element the comparator says is greatest.
 */
public class MaxHeap<T> {
    private Object[] a = new Object[16];
    private int n;
    private final Comparator<? super T> cmp;

    public MaxHeap(Comparator<? super T> cmp) { this.cmp = cmp; }

    public static <T> MaxHeap<T> heapify(Collection<? extends T> items, Comparator<? super T> cmp) {
        MaxHeap<T> h = new MaxHeap<>(cmp);
        h.a = items.toArray(new Object[Math.max(16, items.size())]);
        h.n = items.size();
        for (int i = h.n / 2 - 1; i >= 0; i--) h.siftDown(i);
        return h;
    }

    @SuppressWarnings("unchecked")
    private T at(int i) { return (T) a[i]; }

    public void add(T x) {
        if (n == a.length) a = Arrays.copyOf(a, n * 2);
        a[n] = x;
        siftUp(n++);
    }

    public T peek() { return n == 0 ? null : at(0); }

    public T poll() {
        if (n == 0) return null;
        T top = at(0);
        a[0] = a[--n];
        a[n] = null;
        if (n > 0) siftDown(0);
        return top;
    }

    public int size() { return n; }
    public boolean isEmpty() { return n == 0; }
    public int height() { return n == 0 ? 0 : 32 - Integer.numberOfLeadingZeros(n); }

    /** Elements in internal array order (index i has children 2i+1 and 2i+2). */
    public List<T> toList() {
        List<T> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) out.add(at(i));
        return out;
    }

    /** Heap sort on a copy: repeatedly poll the max. O(n log n). */
    public List<T> sortedDesc() {
        MaxHeap<T> copy = new MaxHeap<>(cmp);
        copy.a = Arrays.copyOf(a, a.length);
        copy.n = n;
        List<T> out = new ArrayList<>(n);
        while (!copy.isEmpty()) out.add(copy.poll());
        return out;
    }

    private void siftUp(int i) {
        while (i > 0) {
            int p = (i - 1) / 2;
            if (cmp.compare(at(i), at(p)) <= 0) break;
            swap(i, p);
            i = p;
        }
    }

    private void siftDown(int i) {
        while (true) {
            int l = 2 * i + 1, r = l + 1, m = i;
            if (l < n && cmp.compare(at(l), at(m)) > 0) m = l;
            if (r < n && cmp.compare(at(r), at(m)) > 0) m = r;
            if (m == i) return;
            swap(i, m);
            i = m;
        }
    }

    private void swap(int i, int j) { Object t = a[i]; a[i] = a[j]; a[j] = t; }
}
