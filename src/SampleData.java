import java.time.LocalDateTime;
import java.util.*;

/** Demo messages used by "Load demo data" so the dashboards have something to show. */
public final class SampleData {
    private SampleData() {}

    public record Sample(String text, LocalDateTime when) {}

    private static final String[] HIGH = {
        "Dear Customer,\n\nURGENT: We detected unauthorized activity on your account. Your account will be suspended within 24 hours unless you verify your account and confirm your identity.\n\nClick here to login: http://paypal-secure-verify-%d.xyz/login\n\nPlease enter your password and card number.\n\nSecurity Team",
        "HBL ALERT!!! Your account is blocked. Verify now: http://192.168.%d.12/hbl-login or share your OTP and CNIC to restore access!",
        "From: PayPal Support <support@paypai-security.com>\nSubject: Verify your password\n\nDear Customer, your account limitation begins within 24 hours. Verify now: https://paypai-security-%d.com/login/verify\nReset your password immediately.",
        "Congratulations! You have won a cash reward of Rs 500,000 from BISP. Claim your reward now: http://bit.ly/3xYz%d and send your CNIC and card number!!!",
        "From: Microsoft Security <alert@micros0ft-support.top>\nSuspicious activity detected. Confirm your identity: http://login.micros0ft-support-%d.top/verify and enter your password."
    };
    private static final String[] SUSPICIOUS = {
        "Your Netflix payment did not go through. Review it here: https://netflix-help-%d.tk/payment",
        "Your parcel is on hold. Pay the customs fee at http://bit.ly/parcel-pk-%d to release it right away.",
        "Final notice: your refund is waiting. Claim at http://tinyurl.com/refund-%d",
        "Dear user, please update your information at http://secure-login-portal-%d.xyz/account"
    };
    private static final String[] SAFE = {
        "Hi Sara, are we still meeting tomorrow at 3pm to go over the project slides? I've shared the draft at https://docs.google.com/document/d/abc%d. Thanks!",
        "Reminder: the lab report is due Friday. Upload it to https://github.com/student/lab-report-%d when you are done.",
        "Your Daraz order #%d has shipped. Track it at https://www.daraz.pk/orders. Thanks for shopping with us.",
        "Notes from today's meeting are at https://www.linkedin.com/in/example%d - let's follow up on Monday.",
        "Lunch at 1? The new place near campus has good biryani (table %d)."
    };

    /** Roughly 50% safe, 28% suspicious, 22% high risk, spread over the last 7 days (oldest first). */
    public static List<Sample> generate(int count, long seed) {
        Random rnd = new Random(seed);
        List<Sample> out = new ArrayList<>();
        LocalDateTime now = LocalDateTime.now();
        for (int i = 0; i < count; i++) {
            double r = rnd.nextDouble();
            String[] pool = r < 0.50 ? SAFE : r < 0.78 ? SUSPICIOUS : HIGH;
            String t = String.format(pool[rnd.nextInt(pool.length)], 100 + rnd.nextInt(900));
            out.add(new Sample(t, now.minusMinutes(5 + (long) (rnd.nextDouble() * 7 * 24 * 60))));
        }
        out.sort(Comparator.comparing(Sample::when));
        return out;
    }
}
