/** DSA: dynamic programming (Levenshtein edit distance) for catching typosquatted domains. */
public final class EditDistance {
    private EditDistance() {}

    /** Minimum number of insertions, deletions or substitutions to turn a into b. O(|a|*|b|), two rows of memory. */
    public static int levenshtein(String a, String b) {
        int[] prev = new int[b.length() + 1], cur = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) prev[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            cur[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int sub = prev[j - 1] + (a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1);
                cur[j] = Math.min(sub, Math.min(prev[j] + 1, cur[j - 1] + 1));
            }
            int[] t = prev; prev = cur; cur = t;
        }
        return prev[b.length()];
    }

    /** Undo common look-alike tricks: paypa1 -> paypal, micros0ft -> microsoft, rn -> m. */
    public static String normalize(String s) {
        StringBuilder sb = new StringBuilder();
        for (char c : s.toLowerCase().toCharArray()) {
            sb.append(switch (c) { case '0' -> 'o'; case '1' -> 'l'; case '3' -> 'e'; case '4' -> 'a';
                                   case '5' -> 's'; case '7' -> 't'; case '$' -> 's'; case '@' -> 'a'; default -> c; });
        }
        return sb.toString().replace("rn", "m").replace("vv", "w");
    }
}
