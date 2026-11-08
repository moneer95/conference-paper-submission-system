package edu.dacs3203.conftrack.support;

import java.nio.charset.StandardCharsets;

/** Test-only reset. The application role cannot TRUNCATE or change the deadline. */
public final class PostgresAdmin {
    private PostgresAdmin() {
    }

    public static void truncate() {
        exec("""
                TRUNCATE audit_log, notification_letter, review, assignment, paper_author, paper,
                         session_record, user_role, app_user RESTART IDENTITY CASCADE
                """);
    }

    public static void exec(String sql) {
        try {
            ProcessBuilder builder = new ProcessBuilder(
                    "sudo", "-n", "-u", "postgres", "psql", "-d", "conftrack",
                    "-v", "ON_ERROR_STOP=1", "-c", sql);
            builder.redirectErrorStream(true);
            Process process = builder.start();
            String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            int code = process.waitFor();
            if (code != 0) {
                throw new IllegalStateException(output);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("database reset was interrupted", e);
        } catch (java.io.IOException e) {
            throw new IllegalStateException("database reset failed", e);
        }
    }
}
