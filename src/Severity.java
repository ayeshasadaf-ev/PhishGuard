/** How serious something is. The rank is what the alert max-heap sorts on. */
public enum Severity {
    LOW(1, "Low"), MEDIUM(2, "Medium"), HIGH(3, "High"), CRITICAL(4, "Critical");

    private final int rank;
    private final String label;

    Severity(int rank, String label) { this.rank = rank; this.label = label; }

    public int rank() { return rank; }
    public String label() { return label; }

    public static Severity fromScore(int score) {
        return score >= 85 ? CRITICAL : score >= 60 ? HIGH : score >= 30 ? MEDIUM : LOW;
    }
    public static Severity fromPoints(int points) {
        return points >= 25 ? CRITICAL : points >= 15 ? HIGH : points >= 8 ? MEDIUM : LOW;
    }
    public static Severity parse(String s) {
        for (Severity v : values()) if (v.label.equalsIgnoreCase(s) || v.name().equalsIgnoreCase(s)) return v;
        return LOW;
    }
}
