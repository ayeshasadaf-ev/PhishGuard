import java.util.*;
import java.util.regex.Pattern;

/**
 * Looks at ONE host name and explains what is suspicious about it.
 * Used by the link rule while scanning and by the Domain Watch page.
 */
public class DomainAnalyzer {
    /** A brand the host seems to imitate. typo = look-alike spelling, otherwise the brand name is simply inside the host. */
    public record BrandMatch(String brand, String legit, boolean typo, int distance) {}

    public record Profile(String host, int points, List<Finding> findings, BrandMatch brand,
                          String category, String signature) {
        /** 1 (harmless) .. 10 (critical), the score shown in Domain Watch. */
        public int risk10() { return points <= 0 ? 1 : Math.min(10, (points + 9) / 10); }
        public Severity impact() { int r = risk10(); return r >= 8 ? Severity.CRITICAL : r >= 6 ? Severity.HIGH : r >= 3 ? Severity.MEDIUM : Severity.LOW; }
    }

    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");

    static final Set<String> SHORTENERS = Set.of("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
            "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc");
    static final Set<String> RISKY_TLDS = Set.of("xyz", "top", "click", "zip", "tk", "ml", "ga", "cf", "gq", "work",
            "support", "country", "loan", "link", "rest", "monster", "icu");

    /** brand keyword -> its legitimate domains */
    static final Map<String, List<String>> BRANDS = new LinkedHashMap<>();
    static {
        BRANDS.put("paypal",    List.of("paypal.com"));
        BRANDS.put("google",    List.of("google.com", "google.com.pk", "gmail.com", "youtube.com"));
        BRANDS.put("microsoft", List.of("microsoft.com", "live.com", "office.com", "outlook.com"));
        BRANDS.put("apple",     List.of("apple.com", "icloud.com"));
        BRANDS.put("amazon",    List.of("amazon.com"));
        BRANDS.put("facebook",  List.of("facebook.com", "fb.com"));
        BRANDS.put("instagram", List.of("instagram.com"));
        BRANDS.put("netflix",   List.of("netflix.com"));
        BRANDS.put("linkedin",  List.of("linkedin.com"));
        BRANDS.put("daraz",     List.of("daraz.pk"));
        BRANDS.put("jazzcash",  List.of("jazzcash.com.pk"));
        BRANDS.put("easypaisa", List.of("easypaisa.com.pk"));
        BRANDS.put("meezan",    List.of("meezanbank.com"));
        BRANDS.put("hbl",       List.of("hbl.com"));
        BRANDS.put("nadra",     List.of("nadra.gov.pk"));
        BRANDS.put("fbr",       List.of("fbr.gov.pk"));
    }

    private final Blocklist blocklist;

    public DomainAnalyzer(Blocklist blocklist) { this.blocklist = blocklist; }

    public static boolean isLegit(String host, String brand) {
        for (String d : BRANDS.getOrDefault(brand, List.of())) if (host.equals(d) || host.endsWith("." + d)) return true;
        return false;
    }

    /** Does this host imitate a known brand without being the brand's real domain? */
    public BrandMatch brandMatch(String host) {
        String[] chunks = host.split("[.\\-]");
        for (Map.Entry<String, List<String>> e : BRANDS.entrySet()) {
            String brand = e.getKey();
            if (isLegit(host, brand)) continue;
            boolean inside = brand.length() >= 4 ? host.contains(brand) : Arrays.asList(chunks).contains(brand);
            if (inside) return new BrandMatch(brand, e.getValue().get(0), false, 0);
        }
        // look-alike spellings: skip short brands (apple vs apply) and the TLD label itself
        String[] parts = host.split("\\.");
        String[] typoChunks = String.join(".", Arrays.copyOf(parts, Math.max(1, parts.length - 1))).split("[.\\-]");
        for (Map.Entry<String, List<String>> e : BRANDS.entrySet()) {
            String brand = e.getKey();
            if (brand.length() < 6 || isLegit(host, brand)) continue;
            for (String chunk : typoChunks) {
                if (chunk.length() < 4 || Math.abs(chunk.length() - brand.length()) > 1) continue;
                int d = EditDistance.levenshtein(EditDistance.normalize(chunk), brand);   // dynamic programming
                if (d <= 1) return new BrandMatch(brand, e.getValue().get(0), true, d);
            }
        }
        return null;
    }

    public Profile profile(String hostRaw) {
        String host = hostRaw == null ? "" : hostRaw.toLowerCase(Locale.ROOT);
        List<Finding> f = new ArrayList<>();
        if (host.isEmpty() || blocklist.isSafe(host)) return new Profile(host, 0, f, null, "Allowlisted", "marked safe by you");

        String sig = "";
        String cat = null;
        String tld = host.contains(".") ? host.substring(host.lastIndexOf('.') + 1) : "";

        BrandMatch bm = brandMatch(host);
        if (bm != null) {
            String title = bm.typo() ? "Typosquatting Domain" : "Brand Impersonation";
            String detail = bm.typo()
                ? "The name is one character away from \"" + bm.brand() + "\" (edit distance " + bm.distance() + ") but it is not " + bm.legit() + "."
                : "The domain uses the name \"" + bm.brand() + "\" but it is not " + bm.legit() + ".";
            f.add(new Finding(title, Dimension.DOMAIN, 30, host, detail, List.of(host)));
            cat = "Brand Impersonation";
            sig = bm.typo() ? "edit distance " + bm.distance() + " from '" + bm.brand() + "'" : "contains brand '" + bm.brand() + "' (real: " + bm.legit() + ")";
        }
        if (IPV4.matcher(host).matches()) {
            f.add(new Finding("Raw IP Address", Dimension.DOMAIN, 25, host, "Real companies use domain names, not bare IP addresses.", List.of(host)));
            if (cat == null) { cat = "Raw IP Host"; sig = "IPv4 address instead of a domain"; }
        }
        if (host.contains("xn--")) {
            f.add(new Finding("Look-alike Characters", Dimension.DOMAIN, 15, host, "Punycode (xn--) can hide look-alike letters from other alphabets.", List.of(host)));
            if (cat == null) { cat = "Look-alike Domain"; sig = "punycode (xn--) label"; }
        }
        if (SHORTENERS.contains(host)) {
            f.add(new Finding("URL Shortener", Dimension.LINKS, 15, host, "A shortener hides the real destination of the link.", List.of(host)));
            if (cat == null) { cat = "URL Shortener"; sig = "link shortening service"; }
        }
        if (RISKY_TLDS.contains(tld)) {
            f.add(new Finding("High-Abuse TLD", Dimension.DOMAIN, 15, "." + tld, "The ." + tld + " ending is heavily used for throw-away phishing sites.", List.of(host)));
            if (cat == null) { cat = "Risky TLD"; sig = "TLD ." + tld; }
        }
        if (host.split("\\.").length > 4) {
            f.add(new Finding("Excessive Subdomains", Dimension.DOMAIN, 10, host, "Long subdomain chains are used to bury the real domain.", List.of(host)));
            if (cat == null) { cat = "Suspicious Structure"; sig = "more than 4 labels"; }
        }
        if (host.chars().filter(c -> c == '-').count() >= 2) {
            f.add(new Finding("Hyphen-Heavy Domain", Dimension.DOMAIN, 10, host, "Several hyphens (secure-login-verify) are typical of fake sites.", List.of(host)));
            if (cat == null) { cat = "Suspicious Structure"; sig = "2 or more hyphens"; }
        }
        String rule = blocklist.matchingRule(host);
        if (rule != null) {
            f.add(new Finding("Blocklisted Domain", Dimension.DOMAIN, 40, host, "Matches your blocklist rule \"" + rule + "\".", List.of(host)));
            if (cat == null) { cat = "Blocklisted"; sig = "blocklist rule " + rule; }
        }
        int pts = 0;
        for (Finding x : f) pts += x.points();
        return new Profile(host, pts, f, bm, cat == null ? "Low Signal" : cat, sig);
    }
}
