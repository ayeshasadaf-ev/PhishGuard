/** Published after every scan so other parts of the app can react (Observer pattern). */
public record ScanEvent(HistoryEntry entry, ScanResult result) {}
