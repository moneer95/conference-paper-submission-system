package edu.dacs3203.conftrack.validation;

import edu.dacs3203.conftrack.error.AppException;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Allow-list checks and length limits. SR-08. */
public final class Inputs {
    public static final int TITLE_MAX = 180;
    public static final int ABSTRACT_MAX = 4_000;
    public static final int COMMENT_MIN = 20;
    public static final int COMMENT_MAX = 4_000;
    public static final Set<String> TRACKS = Set.of("Security", "Systems", "Applications");
    public static final Set<String> DECISIONS = Set.of("ACCEPT", "REJECT");
    public static final Set<String> REGISTER_ROLES = Set.of("AUTHOR", "REVIEWER");

    private static final Pattern EMAIL = Pattern.compile(
            "^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,189}\\.[A-Za-z]{2,24}$");
    private static final Pattern NAME = Pattern.compile("^[\\p{L}][\\p{L} .'\\-]{0,79}$");
    private static final Pattern FILENAME = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,60}\\.pdf$");

    private Inputs() {
    }

    public static String email(String raw) {
        if (raw == null) {
            throw AppException.validation("Enter an email address.");
        }
        String email = raw.trim().toLowerCase(Locale.ROOT);
        if (email.length() > 254 || !EMAIL.matcher(email).matches()) {
            throw AppException.validation("Enter a valid email address.");
        }
        return email;
    }

    public static String personName(String raw) {
        if (raw == null) {
            throw AppException.validation("Enter a name.");
        }
        String name = raw.trim();
        if (!NAME.matcher(name).matches()) {
            throw AppException.validation("Enter a name using letters, spaces, apostrophes, or hyphens.");
        }
        return name;
    }

    public static String track(String raw) {
        if (raw == null || !TRACKS.contains(raw)) {
            throw AppException.validation("Choose a track: Security, Systems, or Applications.");
        }
        return raw;
    }

    public static String decision(String raw) {
        if (raw == null || !DECISIONS.contains(raw)) {
            throw AppException.validation("The decision must be ACCEPT or REJECT.");
        }
        return raw;
    }

    public static String registerRole(String raw) {
        if (raw == null || !REGISTER_ROLES.contains(raw)) {
            throw AppException.validation("Choose author or reviewer.");
        }
        return raw;
    }

    public static int score(int score) {
        if (score < 1 || score > 5) {
            throw AppException.validation("The score must be from 1 to 5.");
        }
        return score;
    }

    public static String title(String raw) {
        return text(raw, "Title", 8, TITLE_MAX, false);
    }

    public static String abstractText(String raw) {
        return text(raw, "Abstract", 40, ABSTRACT_MAX, true);
    }

    public static String comment(String raw) {
        return text(raw, "Review", COMMENT_MIN, COMMENT_MAX, true);
    }

    /**
     * The original file name is checked and then discarded. A folder, a second extension,
     * or a shell character is rejected rather than cleaned up and stored. SR-17, SR-19.
     */
    public static void pdfFileName(String raw) {
        if (raw == null || raw.isBlank()) {
            throw AppException.validation("Choose a PDF.");
        }
        if (raw.indexOf('/') >= 0 || raw.indexOf('\\') >= 0 || raw.indexOf('\0') >= 0) {
            throw AppException.validation("The file name cannot include a folder.");
        }
        if (!FILENAME.matcher(raw).matches()) {
            throw AppException.validation("The file must be a PDF with a plain file name.");
        }
    }

    public static String text(String raw, String label, int min, int max, boolean allowNewlines) {
        if (raw == null) {
            throw AppException.validation(label + " is required.");
        }
        String value = raw.trim();
        if (value.length() < min || value.length() > max) {
            throw AppException.validation(label + " must be between " + min + " and " + max + " characters.");
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\n' || c == '\r' || c == '\t') {
                if (!allowNewlines) {
                    throw AppException.validation(label + " cannot include line breaks.");
                }
                continue;
            }
            if (Character.isISOControl(c)) {
                throw AppException.validation(label + " contains a character that is not allowed.");
            }
        }
        return value;
    }
}
