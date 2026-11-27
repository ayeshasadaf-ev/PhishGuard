import java.util.*;

/**
 * Rule-based phishing detector. It owns a list of DetectionRule objects, runs each one,
 * adds up the points (0-100) and explains every signal it found.
 * This is heuristic detection, not machine learning.
 */
public class PhishingDetector {
    private final List<DetectionRule> rules;

    public PhishingDetector(List<DetectionRule> rules) { this.rules = List.copyOf(rules); }

    /** The standard rule set. */
    public static PhishingDetector standard(DomainAnalyzer domains) { return standard(domains, null); }

    /** Same rules, plus the Google Safe Browsing rule when it is enabled (SB_KEY is set). */
    public static PhishingDetector standard(DomainAnalyzer domains, SafeBrowsing safeBrowsing) {
        List<DetectionRule> r = new ArrayList<>();
        r.add(new DetectionRules.KeywordRule("Urgency Language", Dimension.URGENCY, 6, 20,
            "Pressure wording tries to rush you into acting before you think.",
            "urgent", "immediately", "act now", "within 24 hours", "expires today",
            "last warning", "final notice", "right away", "limited time", "verify now"));
        r.add(new DetectionRules.KeywordRule("Credential Theft Request", Dimension.CONTENT, 10, 30,
            "The message asks for passwords, codes or personal data.",
            "password", "verify your account", "confirm your identity", "login details",
            "otp", "pin code", "cnic", "card number", "cvv", "security code",
            "update your information", "account number", "click here to login"));
        r.add(new DetectionRules.KeywordRule("Account Threat", Dimension.CONTENT, 8, 20,
            "Threats of suspension or loss are used to frighten you into clicking.",
            "account suspended", "account will be closed", "account locked",
            "unauthorized activity", "suspicious activity", "blocked", "deactivated",
            "legal action", "will be terminated"));
        r.add(new DetectionRules.KeywordRule("Prize or Money Bait", Dimension.CONTENT, 8, 20,
            "Unexpected rewards are bait to make you hand over details.",
            "you have won", "winner", "lottery", "prize", "claim your reward",
            "free gift", "cash reward", "refund", "inheritance", "bonus",
            "benazir income support", "bisp"));
        r.add(new DetectionRules.KeywordRule("Generic Greeting", Dimension.SENDER, 4, 8,
            "Real organisations usually address you by name.",
            "dear customer", "dear user", "dear client", "dear account holder",
            "dear sir/madam", "valued customer"));
        r.add(new DetectionRules.KeywordRule("Payment Pressure", Dimension.CONTENT, 8, 16,
            "Gift cards, crypto and wire transfers are hard to reverse.",
            "gift card", "bitcoin", "wire transfer", "send money", "western union", "jazzcash", "easypaisa"));
        r.add(new DetectionRules.UrlRule(domains));
        if (safeBrowsing != null && safeBrowsing.enabled()) r.add(new DetectionRules.SafeBrowsingRule(safeBrowsing));   // must come after UrlRule
        r.add(new DetectionRules.LinkVolumeRule());
        r.add(new DetectionRules.AttachmentRule());
        r.add(new DetectionRules.SenderRule(domains));
        r.add(new DetectionRules.StyleRule());
        return new PhishingDetector(r);
    }

    public List<String> ruleNames() {
        List<String> out = new ArrayList<>();
        for (DetectionRule r : rules) out.add(r.name());
        return out;
    }

    public ScanResult analyze(String input) {
        ScanContext ctx = ScanContext.of(input);
        List<Finding> findings = new ArrayList<>();
        for (DetectionRule rule : rules) findings.addAll(rule.evaluate(ctx));    // polymorphism: every rule looks the same
        findings.sort(Comparator.comparingInt(Finding::points).reversed());

        int total = 0;
        EnumMap<Dimension, Integer> perDim = new EnumMap<>(Dimension.class);
        for (Finding f : findings) { total += f.points(); perDim.merge(f.dimension(), f.points(), Integer::sum); }
        int score = Math.min(100, total);
        String verdict = score >= 60 ? "High Risk" : score >= 30 ? "Suspicious" : "Safe";

        List<ScanResult.Breakdown> breakdown = new ArrayList<>();
        for (Dimension d : Dimension.values()) {
            int pct = d.percent(perDim.getOrDefault(d, 0));
            breakdown.add(new ScanResult.Breakdown(d.label(), pct, Dimension.level(pct)));
        }
        return new ScanResult(score, verdict, Severity.fromScore(score), findings, ctx.links,
                tipsFor(verdict), breakdown, narrative(score, verdict, findings));
    }

    private static String narrative(int score, String verdict, List<Finding> f) {
        if (f.isEmpty())
            return "The rule engine found no common phishing signals in this text. That is not a guarantee, so still check the sender and the link before you act.";
        List<String> top = new ArrayList<>();
        for (Finding x : f) if (!top.contains(x.title().toLowerCase()) && top.size() < 3) top.add(x.title().toLowerCase());
        String s = "The rule engine scored this message " + score + "/100 (" + verdict.toLowerCase() + "). The strongest signals are "
                 + String.join(", ", top) + ".";
        if (score >= 60) s += " Treat it as an active phishing attempt: do not click, reply or open attachments.";
        else if (score >= 30) s += " Confirm the sender through an official channel before you act.";
        else s += " The signals are weak, but double-check anything that asks for personal data.";
        return s;
    }

    private static List<String> tipsFor(String verdict) {
        return switch (verdict) {
            case "High Risk" -> List.of(
                "Do not click any links or open attachments.",
                "Never share passwords, OTPs, card numbers or your CNIC.",
                "Contact the organisation through its official website or app instead.",
                "Report the message as phishing and delete it.");
            case "Suspicious" -> List.of(
                "Verify the sender before acting on this message.",
                "Hover over links to check the real address before clicking.",
                "Go to the official website by typing it yourself.",
                "When unsure, ask your IT team or the organisation directly.");
            default -> List.of(
                "No strong signals found, but stay careful: no tool is perfect.",
                "Never share OTPs or passwords, even with people you trust.",
                "Enable two-factor authentication on important accounts.");
        };
    }
}
