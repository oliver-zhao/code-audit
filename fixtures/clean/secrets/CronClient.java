package fixtures.clean.secrets;

/**
 * Sends the job to the scheduler. The request body looks like this:
 *
 * <pre>
 * {"type": "bearer", "token": "&lt;ciphertext&gt;"}
 *   "secrets": { "PASSWORD": "&lt;encrypted&gt;" }
 * </pre>
 */
public class CronClient {
    private static final String TOKEN = "cron-token-abc";

    String header() {
        String token = "some-token-value";
        return "Bearer " + token + TOKEN;
    }
}
