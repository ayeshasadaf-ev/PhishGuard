/** The five risk dimensions shown in the forensic report's "Risk breakdown". */
public enum Dimension {
    URGENCY("Urgency Language", 20),
    DOMAIN("Domain Integrity", 60),
    LINKS("Link Safety", 40),
    SENDER("Sender Authenticity", 30),
    CONTENT("Content Deception", 50);

    private final String label;
    private final int maxPoints;

    Dimension(String label, int maxPoints) { this.label = label; this.maxPoints = maxPoints; }

    public String label() { return label; }
    public int percent(int points) { return Math.min(100, points * 100 / maxPoints); }

    public static String level(int pct) {
        return pct >= 70 ? "CRITICAL" : pct >= 45 ? "HIGH" : pct >= 20 ? "MEDIUM" : pct > 0 ? "LOW" : "CLEAR";
    }
}
