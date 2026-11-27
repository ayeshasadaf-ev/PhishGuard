import java.net.URI;
import java.util.*;
import java.util.regex.*;

/** The concrete rules (each one implements DetectionRule). */
public final class DetectionRules {
    private DetectionRules() {}

    // ---------- keyword families ----------
    public static class KeywordRule implements DetectionRule {
        private final String title, detail;
        private final Dimension dimension;
        private final int pointsEach, maxPoints;
        private final String[] words;

        public KeywordRule(String title, Dimension dimension, int pointsEach, int maxPoints, String detail, String... words) {
            this.title = title; this.dimension = dimension; this.pointsEach = pointsEach;
            this.maxPoints = maxPoints; this.detail = detail; this.words = words;
        }

        @Override public String name() { return title; }

        @Override public List<Finding> evaluate(ScanContext ctx) {
            List<String> hits = new ArrayList<>();
            for (String w : words) if (containsWord(ctx.lower, w)) hits.add(w);
            if (hits.isEmpty()) return List.of();
            int pts = Math.min(maxPoints, pointsEach * hits.size());
            return List.of(new Finding(title, dimension, pts, String.join(", ", hits), detail, hits));
        }

        // short tokens like "otp"/"pin"/"hbl" must match as whole words
        private static boolean containsWord(String haystack, String needle) {
            if (needle.length() <= 4) return Pattern.compile("\\b" + Pattern.quote(needle) + "\\b").matcher(haystack).find();
            return haystack.contains(needle);
        }
    }

    // ---------- links ----------
    public static class UrlRule implements DetectionRule {
        private final DomainAnalyzer domains;
        public UrlRule(DomainAnalyzer domains) { this.domains = domains; }
        @Override public String name() { return "Link and domain checks"; }

        @Override public List<Finding> evaluate(ScanContext ctx) {
            List<Finding> out = new ArrayList<>();
            for (String raw : ctx.urls) {
                List<Finding> mine = new ArrayList<>();
                String withScheme = raw.matches("(?i)^[a-z]+://.*") ? raw : "http://" + raw;
                boolean https = withScheme.toLowerCase(Locale.ROOT).startsWith("https://");
                String host;
                try {
                    URI uri = new URI(withScheme);
                    host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
                } catch (Exception e) {
                    mine.add(new Finding("Malformed Link", Dimension.LINKS, 10, raw, "The link is not a valid web address.", List.of(raw)));
                    host = withScheme.replaceFirst("(?i)^[a-z]+://", "").split("[/?#]")[0].toLowerCase(Locale.ROOT);
                }
                if (!https) mine.add(new Finding("Insecure Link (no HTTPS)", Dimension.LINKS, 10, host, "The link is not encrypted.", List.of(raw)));
                if (withScheme.replaceFirst("(?i)^[a-z]+://", "").split("[/?#]")[0].contains("@"))
                    mine.add(new Finding("Deceptive '@' in Link", Dimension.LINKS, 20, host, "Text before '@' is ignored by browsers and used to disguise the real destination.", List.of(raw)));
                if (raw.length() > 75)
                    mine.add(new Finding("Very Long Link", Dimension.LINKS, 5, host, "Very long links are often used to hide the real address.", List.of(raw)));
                if (!host.isEmpty()) mine.addAll(domains.profile(host).findings());

                int pts = 0;
                List<String> titles = new ArrayList<>();
                for (Finding f : mine) { pts += f.points(); titles.add(f.title()); }
                ctx.links.add(new LinkInfo(raw, host, pts, titles.isEmpty() ? "No issues found" : String.join(", ", titles)));
                // the link itself is the highlight term, so the message view can mark it
                for (Finding f : mine) out.add(new Finding(f.title(), f.dimension(), f.points(), f.evidence(), f.detail(), List.of(raw)));
            }
            return out;
        }
    }

    /** Asks Google Safe Browsing about every link. A listed link is strong evidence, so it is worth 50 points. */
    public static class SafeBrowsingRule implements DetectionRule {
        static final int POINTS = 50;
        static final String TITLE = "Listed by Google Safe Browsing";
        private final SafeBrowsing sb;
        public SafeBrowsingRule(SafeBrowsing sb) { this.sb = sb; }
        @Override public String name() { return TITLE; }

        private static String withScheme(String raw) { return raw.matches("(?i)^[a-z]+://.*") ? raw : "http://" + raw; }

        @Override public List<Finding> evaluate(ScanContext ctx) {
            if (!sb.enabled() || ctx.urls.isEmpty()) return List.of();
            List<String> asked = new ArrayList<>();
            for (String raw : ctx.urls) asked.add(withScheme(raw));
            Map<String, String> listed = sb.check(asked);
            if (listed.isEmpty()) return List.of();

            List<Finding> out = new ArrayList<>();
            for (String raw : ctx.urls) {
                String type = listed.get(withScheme(raw));
                if (type == null) continue;
                String what = switch (type) {
                    case "SOCIAL_ENGINEERING" -> "phishing";
                    case "MALWARE" -> "malware";
                    case "UNWANTED_SOFTWARE" -> "unwanted software";
                    default -> "a threat";
                };
                out.add(new Finding(TITLE, Dimension.DOMAIN, POINTS, raw,
                    "Google Safe Browsing lists this link as " + what + ".", List.of(raw)));
                // make the link table show it as dangerous too
                for (int i = 0; i < ctx.links.size(); i++) {
                    LinkInfo li = ctx.links.get(i);
                    if (li.url().equals(raw)) {
                        String reason = li.reason().equals("No issues found") ? TITLE : li.reason() + ", " + TITLE;
                        ctx.links.set(i, new LinkInfo(li.url(), li.host(), li.points() + POINTS, reason));
                    }
                }
            }
            return out;
        }
    }

    public static class LinkVolumeRule implements DetectionRule {
        @Override public String name() { return "Link volume"; }
        @Override public List<Finding> evaluate(ScanContext ctx) {
            if (ctx.urls.size() < 4) return List.of();
            return List.of(new Finding("Many Links", Dimension.LINKS, 5, ctx.urls.size() + " links", "Many links in one message is common in mass phishing.", List.of()));
        }
    }

    public static class AttachmentRule implements DetectionRule {
        private static final Pattern ATTACHMENT =
            Pattern.compile("(?i)\\b[\\w\\-. ]+\\.(exe|scr|bat|js|vbs|zip|rar|iso|apk|docm|xlsm)\\b");
        @Override public String name() { return "Risky attachments"; }
        @Override public List<Finding> evaluate(ScanContext ctx) {
            Matcher a = ATTACHMENT.matcher(ctx.text);
            if (!a.find()) return List.of();
            String file = a.group().trim();
            return List.of(new Finding("Risky Attachment", Dimension.CONTENT, 15, file, "Executable and archive files are a common way to deliver malware.", List.of(file)));
        }
    }

    /** Checks the "From:" line: does the display name claim a brand the sender domain does not own? */
    public static class SenderRule implements DetectionRule {
        private static final Pattern FROM = Pattern.compile("(?im)^from:\\s*(?:\"?([^<\"\\n]*?)\"?\\s*)?<?([\\w.+-]+@([\\w.-]+\\.[a-z]{2,}))>?");
        private final DomainAnalyzer domains;
        public SenderRule(DomainAnalyzer domains) { this.domains = domains; }
        @Override public String name() { return "Sender check"; }

        @Override public List<Finding> evaluate(ScanContext ctx) {
            Matcher m = FROM.matcher(ctx.text);
            if (!m.find()) return List.of();
            String display = m.group(1) == null ? "" : m.group(1).toLowerCase(Locale.ROOT);
            String email = m.group(2), domain = m.group(3).toLowerCase(Locale.ROOT);
            DomainAnalyzer.BrandMatch bm = domains.brandMatch(domain);
            if (bm != null)
                return List.of(new Finding("Sender Mismatch", Dimension.SENDER, 25, email,
                    "The sender domain imitates " + bm.brand() + " but is not " + bm.legit() + ".", List.of(email)));
            for (String brand : DomainAnalyzer.BRANDS.keySet()) {
                if (display.contains(brand) && !DomainAnalyzer.isLegit(domain, brand))
                    return List.of(new Finding("Sender Mismatch", Dimension.SENDER, 25, email,
                        "The display name claims " + brand + ", but the sender domain " + domain + " is not owned by it.", List.of(email)));
            }
            return List.of();
        }
    }

    public static class StyleRule implements DetectionRule {
        @Override public String name() { return "Writing style"; }
        @Override public List<Finding> evaluate(ScanContext ctx) {
            List<Finding> out = new ArrayList<>();
            long letters = ctx.text.chars().filter(Character::isLetter).count();
            long upper = ctx.text.chars().filter(Character::isUpperCase).count();
            if (letters > 20 && upper * 1.0 / letters > 0.4)
                out.add(new Finding("Excessive Capitals", Dimension.CONTENT, 5, Math.round(100.0 * upper / letters) + "% capital letters", "Shouting is a pressure tactic.", List.of()));
            long bangs = ctx.text.chars().filter(ch -> ch == '!').count();
            if (bangs >= 3)
                out.add(new Finding("Excessive Exclamation", Dimension.CONTENT, 5, bangs + " exclamation marks", "Legitimate notices rarely use several exclamation marks.", List.of()));
            return out;
        }
    }
}
