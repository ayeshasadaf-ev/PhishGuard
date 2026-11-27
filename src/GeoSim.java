import java.util.*;

/**
 * SIMULATED geolocation. There is no GeoIP database: the country comes from the domain's
 * ending (.ru, .cn ...) and otherwise from a hash of the host name, so the same host always
 * lands in the same place. Good enough to drive the threat map; do not treat it as real data.
 */
public final class GeoSim {
    private GeoSim() {}

    public record Place(String code, String name, double lat, double lon) {}

    public static final Place HOME = new Place("PK", "Pakistan", 33.7, 73.05);

    private static final Place[] POOL = {
        new Place("US", "United States", 38, -97), new Place("RU", "Russia", 55.7, 37.6),
        new Place("CN", "China", 35.8, 104), new Place("IN", "India", 21, 78),
        new Place("BR", "Brazil", -10, -52), new Place("DE", "Germany", 51, 10),
        new Place("NG", "Nigeria", 9, 8), new Place("TR", "Turkey", 39, 35),
        new Place("VN", "Vietnam", 14, 108), new Place("ID", "Indonesia", -2, 118),
        new Place("GB", "United Kingdom", 54, -2)
    };
    private static final Map<String, Place> BY_TLD = new HashMap<>();
    static {
        for (Place p : POOL) BY_TLD.put(p.code().toLowerCase(), p);
        BY_TLD.put("uk", BY_TLD.get("gb"));
        BY_TLD.put("pk", HOME);
    }

    public static Place of(String host) {
        String tld = host.contains(".") ? host.substring(host.lastIndexOf('.') + 1).toLowerCase() : "";
        Place p = BY_TLD.get(tld);
        return p != null ? p : POOL[Math.floorMod(host.hashCode(), POOL.length)];
    }
}
