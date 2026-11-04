package edu.dacs3203.conftrack.error;

/**
 * A failure the user may see. The message is the whole explanation.
 * Database details stay in the log. SR-12.
 */
public final class AppException extends RuntimeException {
    public enum Kind {
        VALIDATION, AUTHENTICATION, AUTHORIZATION, CONFLICT, UNAVAILABLE
    }

    private final Kind kind;
    private final String publicMessage;

    private AppException(Kind kind, String publicMessage) {
        super(publicMessage);
        this.kind = kind;
        this.publicMessage = publicMessage;
    }

    public Kind kind() {
        return kind;
    }

    public String publicMessage() {
        return publicMessage;
    }

    public static AppException validation(String message) {
        return new AppException(Kind.VALIDATION, message);
    }

    public static AppException authentication() {
        return new AppException(Kind.AUTHENTICATION, "Email or password is incorrect.");
    }

    public static AppException reauthentication() {
        return new AppException(Kind.AUTHENTICATION, "The password or authenticator code was not accepted.");
    }

    public static AppException authorization() {
        return new AppException(Kind.AUTHORIZATION, "You are not allowed to do that.");
    }

    public static AppException mfaRequired() {
        return new AppException(Kind.AUTHORIZATION, "Set up the authenticator before doing this.");
    }

    public static AppException sessionEnded() {
        return new AppException(Kind.AUTHORIZATION, "Your session has ended. Sign in again.");
    }

    public static AppException conflict(String message) {
        return new AppException(Kind.CONFLICT, message);
    }

    public static AppException unavailable() {
        return new AppException(Kind.UNAVAILABLE, "Something went wrong. Please try again.");
    }
}
