import java.util.*;

/** Tiny JSON helpers so we need no external libraries. */
public final class Json {
    private Json() {}

    /** Anything that can describe itself as a JSON object. */
    public interface Jsonable { Map<String, Object> toMap(); }

    public static String str(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"'  -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
        return sb.append('"').toString();
    }

    public static String array(List<String> items) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(str(items.get(i)));
        }
        return sb.append(']').toString();
    }

    /** Serialises Maps, Lists, Strings, numbers, booleans, enums and Jsonable objects. */
    public static String of(Object o) {
        if (o == null) return "null";
        if (o instanceof String s) return str(s);
        if (o instanceof Double d) return Double.isFinite(d) ? String.valueOf(Math.round(d * 100.0) / 100.0) : "0";
        if (o instanceof Number || o instanceof Boolean) return o.toString();
        if (o instanceof Enum<?> e) return str(e.name());
        if (o instanceof Jsonable j) return of(j.toMap());
        if (o instanceof Map<?, ?> m) {
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                sb.append(str(String.valueOf(e.getKey()))).append(':').append(of(e.getValue()));
            }
            return sb.append('}').toString();
        }
        if (o instanceof Iterable<?> it) {
            StringBuilder sb = new StringBuilder("[");
            boolean first = true;
            for (Object x : it) {
                if (!first) sb.append(',');
                first = false;
                sb.append(of(x));
            }
            return sb.append(']').toString();
        }
        return str(o.toString());
    }

    /** obj("a", 1, "b", "x") -> ordered map, handy for building responses. */
    public static Map<String, Object> obj(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
        return m;
    }
}
