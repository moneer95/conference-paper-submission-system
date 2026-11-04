package edu.dacs3203.conftrack.config;

/**
 * The numbers an interview can change in one place: lockout threshold,
 * idle timeout, password length, and the Argon2id parameters. SR-01, SR-02, SR-06.
 */
public final class SecurityPolicy {
    public static final int LOCKOUT_THRESHOLD = 5;
    public static final int LOCKOUT_MINUTES = 15;
    public static final int IDLE_MINUTES = 10;
    /** ASVS 5.0.0 V6.2.1 requires at least 8. Twelve is this project's policy. */
    public static final int MIN_PASSWORD_LENGTH = 12;
    public static final int MAX_PASSWORD_LENGTH = 128;
    public static final int ARGON2_MEMORY_KIB = 19_456;
    public static final int ARGON2_ITERATIONS = 2;
    public static final int ARGON2_PARALLELISM = 1;
    public static final int PDF_MAX_BYTES = 8_000_000;
    public static final int MAX_COAUTHORS = 6;

    private SecurityPolicy() {
    }
}
