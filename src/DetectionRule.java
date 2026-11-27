import java.util.List;

/** Strategy pattern: every check is a small class with the same interface. */
public interface DetectionRule {
    String name();
    List<Finding> evaluate(ScanContext ctx);
}
