import java.util.*;
import java.util.regex.*;

/** Everything a rule needs to look at: the text, a lower-case copy and the links found in it. */
public final class ScanContext {
    private static final Pattern URL_PATTERN = Pattern.compile("(?i)\\b((?:https?://|www\\.)[^\\s<>\"')\\]]+)");
    private static final Pattern BARE_DOMAIN = Pattern.compile("(?i)^[a-z0-9.-]+\\.[a-z]{2,}(/\\S*)?$");

    public final String text, lower;
    public final List<String> urls;
    /** Filled in by the link rule so the result can list every link with its risk. */
    public final List<LinkInfo> links = new ArrayList<>();

    private ScanContext(String text, List<String> urls) {
        this.text = text;
        this.lower = text.toLowerCase(Locale.ROOT);
        this.urls = urls;
    }

    public static ScanContext of(String input) {
        String text = input == null ? "" : input.trim();
        LinkedHashSet<String> found = new LinkedHashSet<>();
        Matcher m = URL_PATTERN.matcher(text);
        while (m.find()) found.add(stripTrailing(m.group(1)));
        if (found.isEmpty() && !text.contains(" ") && BARE_DOMAIN.matcher(text).matches()) found.add(text);   // bare "evil.xyz/login"
        return new ScanContext(text, new ArrayList<>(found));
    }

    private static String stripTrailing(String s) {
        while (!s.isEmpty() && ".,;:!?".indexOf(s.charAt(s.length() - 1)) >= 0) s = s.substring(0, s.length() - 1);
        return s;
    }
}
