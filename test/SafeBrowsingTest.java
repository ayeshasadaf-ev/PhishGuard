import java.nio.file.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;

/** Plain-Java test (no JUnit needed). Uses a FAKE Google reply, so it needs no key and no internet. */
public class SafeBrowsingTest {
    static int passed = 0, failed = 0;

    static void check(String name, boolean ok) {
        if (ok) { passed++; System.out.println("  PASS  " + name); }
        else    { failed++; System.out.println("  FAIL  " + name); }
    }

    static final String BAD = "http://example-bad.xyz/login";
    static final String LISTED_REPLY = "{\"matches\":[{\"threatType\":\"SOCIAL_ENGINEERING\",\"platformType\":\"ANY_PLATFORM\","
        + "\"threatEntryType\":\"URL\",\"threat\":{\"url\":\"http://example-bad.xyz/login\"},\"cacheDuration\":\"300s\"}]}";

    static PhishingDetector detector(SafeBrowsing sb) throws Exception {
        Path tmp = Files.createTempFile("lists", ".tsv");
        DomainAnalyzer analyzer = new DomainAnalyzer(new Blocklist(tmp));
        return PhishingDetector.standard(analyzer, sb);
    }

    static boolean hasRule(ScanResult r) {
        return r.toMap().toString().contains(DetectionRules.SafeBrowsingRule.TITLE);
    }

    public static void main(String[] args) throws Exception {
        System.out.println("SafeBrowsing tests");

        // 1. empty reply = not listed
        SafeBrowsing none = new SafeBrowsing("k", (u, b) -> "{}");
        check("empty {} reply means not listed", none.check(List.of(BAD)).isEmpty());

        // 2. a match is read correctly
        SafeBrowsing hit = new SafeBrowsing("k", (u, b) -> LISTED_REPLY);
        check("match is returned as SOCIAL_ENGINEERING", "SOCIAL_ENGINEERING".equals(hit.check(List.of(BAD)).get(BAD)));

        // 3. the request has the right shape
        StringBuilder seen = new StringBuilder();
        SafeBrowsing spy = new SafeBrowsing("MYKEY", (u, b) -> { seen.append(u).append('\n').append(b); return "{}"; });
        spy.check(List.of(BAD));
        String req = seen.toString();
        check("request goes to threatMatches:find with the key", req.contains("v4/threatMatches:find?key=MYKEY"));
        check("request body has the URL and threat types", req.contains(BAD) && req.contains("SOCIAL_ENGINEERING") && req.contains("\"threatEntryTypes\":[\"URL\"]"));

        // 4. cache: the second check makes no new call
        AtomicInteger calls = new AtomicInteger();
        SafeBrowsing cached = new SafeBrowsing("k", (u, b) -> { calls.incrementAndGet(); return LISTED_REPLY; });
        cached.check(List.of(BAD)); cached.check(List.of(BAD));
        check("repeat URL is served from the cache (1 call)", calls.get() == 1);

        // 5. errors and bad replies = no information, and they are not cached
        AtomicInteger errCalls = new AtomicInteger();
        SafeBrowsing broken = new SafeBrowsing("k", (u, b) -> { errCalls.incrementAndGet(); throw new java.io.IOException("timeout"); });
        check("a network error gives an empty result, no crash", broken.check(List.of(BAD)).isEmpty());
        broken.check(List.of(BAD));
        check("an error is not cached (asked again next time)", errCalls.get() == 2);
        SafeBrowsing html = new SafeBrowsing("k", (u, b) -> "<html>quota exceeded</html>");
        check("a non-JSON reply is treated as an error", html.check(List.of(BAD)).isEmpty());

        // 6. no key = disabled, no call is made
        AtomicInteger offCalls = new AtomicInteger();
        SafeBrowsing off = new SafeBrowsing("", (u, b) -> { offCalls.incrementAndGet(); return LISTED_REPLY; });
        check("no key: disabled", !off.enabled());
        check("no key: no call is made", off.check(List.of(BAD)).isEmpty() && offCalls.get() == 0);

        // 7. end to end through the real detector
        String msg = "Please log in at " + BAD;
        ScanResult base = detector(null).analyze(msg);
        ScanResult withSb = detector(new SafeBrowsing("k", (u, b) -> LISTED_REPLY)).analyze(msg);
        check("without a key the rule is absent (app behaves as before)", !hasRule(base));
        check("with a listed URL the rule fires", hasRule(withSb));
        check("score rises by 50 (or hits the cap of 100)", withSb.score() == Math.min(100, base.score() + 50));
        check("the link is shown as DANGEROUS", withSb.links().size() == 1 && withSb.links().get(0).risk().equals("DANGEROUS"));
        ScanResult errored = detector(new SafeBrowsing("k", (u, b) -> { throw new java.io.IOException("down"); })).analyze(msg);
        check("when Google fails the score equals the no-key score", errored.score() == base.score());

        System.out.println("\n" + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
