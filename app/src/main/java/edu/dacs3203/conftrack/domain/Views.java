package edu.dacs3203.conftrack.domain;

import java.util.UUID;

public final class Views {
    private Views() {
    }

    public record AuthorPaper(UUID id, String track, String title, String filename, String status, String decision) {
    }

    /** Reviewer projection. There is no author field on purpose. SR-14. */
    public record ReviewerPaper(UUID id, String track, String title, String abstractText, String status, boolean reviewed) {
    }

    public record ChairPaper(UUID id, String track, String title, String status, String decision, String authors) {
    }

    public record BlindComment(String label, int score, String comment) {
    }

    public record OtpSetup(String base32Secret, String uri) {
        @Override
        public String toString() {
            return "OtpSetup[redacted]";
        }
    }
}
