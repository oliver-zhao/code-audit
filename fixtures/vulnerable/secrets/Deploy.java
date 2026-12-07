package fixtures.vulnerable.secrets;

public class Deploy {
    // An entity inside a real value does not make it a placeholder.
    private static final String PASSWORD = "Tq7&amp;Lm20xZwRt5";
    // A provider token in a comment keeps its confidence: AKIAFAKEFIXTURE00001
}
