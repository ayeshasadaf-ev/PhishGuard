/** Observer interface: AlertService and Blocklist both listen for finished scans. */
public interface ScanListener {
    void onScan(ScanEvent event);
}
