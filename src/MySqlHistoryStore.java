import java.sql.*;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * Optional storage: MySQL through plain JDBC (table "scans", created automatically).
 * Needs the MySQL Connector/J jar in the lib/ folder at runtime (not at compile time).
 */
public class MySqlHistoryStore implements HistoryStore {
    private final String url, user, pass;

    public MySqlHistoryStore(String url, String user, String pass) throws SQLException {
        this.url = url;
        this.user = user;
        this.pass = pass;
        try (Connection c = connect(); Statement st = c.createStatement()) {
            st.executeUpdate("""
                CREATE TABLE IF NOT EXISTS scans (
                  id BIGINT AUTO_INCREMENT PRIMARY KEY,
                  scanned_at DATETIME NOT NULL,
                  score INT NOT NULL,
                  verdict VARCHAR(20) NOT NULL,
                  text VARCHAR(700) NOT NULL,
                  severity VARCHAR(10) NOT NULL,
                  findings INT NOT NULL,
                  tags VARCHAR(500) NOT NULL,
                  domains VARCHAR(700) NOT NULL,
                  status VARCHAR(20) NOT NULL
                )""");
        }
    }

    private Connection connect() throws SQLException { return DriverManager.getConnection(url, user, pass); }

    @Override
    public HistoryEntry save(HistoryEntry e) throws SQLException {
        String sql = "INSERT INTO scans (scanned_at, score, verdict, text, severity, findings, tags, domains, status) VALUES (?,?,?,?,?,?,?,?,?)";
        try (Connection c = connect(); PreparedStatement ps = c.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setTimestamp(1, Timestamp.valueOf(e.when()));      // PreparedStatement => safe from SQL injection
            ps.setInt(2, e.score());
            ps.setString(3, e.verdict());
            ps.setString(4, e.text());
            ps.setString(5, e.severity());
            ps.setInt(6, e.findings());
            ps.setString(7, e.tags());
            ps.setString(8, e.domains());
            ps.setString(9, e.status());
            ps.executeUpdate();
            try (ResultSet k = ps.getGeneratedKeys()) {
                return e.withId(k.next() ? k.getLong(1) : 0);
            }
        }
    }

    @Override
    public List<HistoryEntry> all() throws SQLException {
        String sql = "SELECT id, scanned_at, score, verdict, text, severity, findings, tags, domains, status FROM scans ORDER BY id DESC LIMIT 5000";
        List<HistoryEntry> out = new ArrayList<>();
        try (Connection c = connect(); Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            while (rs.next()) {
                LocalDateTime t = rs.getTimestamp(2).toLocalDateTime();
                out.add(new HistoryEntry(rs.getLong(1), HistoryEntry.FMT.format(t), rs.getInt(3), rs.getString(4),
                        rs.getString(5), rs.getString(6), rs.getInt(7), rs.getString(8), rs.getString(9), rs.getString(10)));
            }
        }
        return out;
    }

    @Override
    public boolean updateStatus(long id, String status) throws SQLException {
        try (Connection c = connect(); PreparedStatement ps = c.prepareStatement("UPDATE scans SET status = ? WHERE id = ?")) {
            ps.setString(1, status);
            ps.setLong(2, id);
            return ps.executeUpdate() > 0;
        }
    }

    @Override
    public void clear() throws SQLException {
        try (Connection c = connect(); Statement st = c.createStatement()) {
            st.executeUpdate("TRUNCATE TABLE scans");   // also resets the id counter
        }
    }

    @Override public String name() { return "MySQL"; }
}
