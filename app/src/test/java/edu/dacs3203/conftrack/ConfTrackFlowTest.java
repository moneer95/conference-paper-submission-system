package edu.dacs3203.conftrack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import edu.dacs3203.conftrack.auth.Session;
import edu.dacs3203.conftrack.config.AppConfig;
import edu.dacs3203.conftrack.config.SecurityPolicy;
import edu.dacs3203.conftrack.demo.DemoAccess;
import edu.dacs3203.conftrack.demo.SamplePdf;
import edu.dacs3203.conftrack.demo.Walkthrough;
import edu.dacs3203.conftrack.domain.Views.ReviewerPaper;
import edu.dacs3203.conftrack.error.AppException;
import edu.dacs3203.conftrack.setup.Seed;
import edu.dacs3203.conftrack.support.IntegrationTestBase;
import edu.dacs3203.conftrack.support.PostgresAdmin;
import java.io.StringWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class ConfTrackFlowTest extends IntegrationTestBase {
    private static final String ABSTRACT = "This abstract is long enough to pass the length rule for a conference submission.";

    @Test
    void T3_ownPaperRefusedAndFR_submitReviewDecision() {
        StringWriter buffer = new StringWriter();
        Walkthrough.run(app, new PrintWriter(buffer));
        String text = buffer.toString();
        assertTrue(text.contains("PASS submit paper"));
        assertTrue(text.contains("cannot be an author"));
        assertTrue(text.contains("PASS reviewer view has no author name"));
        assertTrue(text.contains("PASS chair recorded ACCEPT"));
        assertTrue(text.contains("PASS letter has the decision and no reviewer name"));
        assertFalse(text.contains("FAIL"));
    }

    @Test
    void T1_reviewerViewOmitsAuthorAndT2_letterOmitsReviewer() {
        Session ada = login(Seed.ADA_EMAIL, null);
        UUID paper = submit(ada, "Security", "Blind review of access control", "access.pdf",
                SamplePdf.text("A paper about access control."), "");
        Session chair = chair();
        expect("You are not allowed", () -> app.decisions().decide(
                ada, Seed.DEMO_PASSWORD.toCharArray(), null, paper, "ACCEPT"));
        app.decisions().assign(chair, Seed.DEMO_PASSWORD.toCharArray(), DemoAccess.currentChairCode(app),
                paper, Seed.RAMI_EMAIL);
        Session rami = login(Seed.RAMI_EMAIL, null);
        ReviewerPaper view = app.papers().listAssigned(rami).get(0);
        assertFalse(view.toString().contains("Ada"));
        assertFalse(view.toString().contains("Mansour"));
        assertFalse(view.toString().contains(Seed.ADA_EMAIL));
        app.reviews().submit(rami, paper, 5, "The argument is clear and the controls are specific enough.");
        chair = chair();
        app.decisions().decide(chair, Seed.DEMO_PASSWORD.toCharArray(), DemoAccess.currentChairCode(app), paper, "REJECT");
        String letter = app.papers().readLetter(ada, paper);
        assertTrue(letter.contains("REJECT"));
        assertFalse(letter.contains("Rami"));
        assertFalse(letter.contains(Seed.RAMI_EMAIL));
        assertEquals("Reviewer 1", app.papers().comments(ada, paper).get(0).label());
        expect("locked", () -> app.reviews().submit(rami, paper, 1, "A second review after the decision must be refused."));
    }

    @Test
    void T5_sqlInTitleDoesNotDropTheTable() throws Exception {
        Session ada = login(Seed.ADA_EMAIL, null);
        String title = "Title '; DROP TABLE paper; --";
        UUID paper = submit(ada, "Systems", title, "drop.pdf", SamplePdf.text("Systems paper body."), "");
        assertEquals(title, app.papers().listOwn(ada).get(0).title());
        assertEquals(1, countPapers());
        AppException login = assertThrows(AppException.class,
                () -> app.accounts().login("' OR '1'='1", Seed.DEMO_PASSWORD.toCharArray(), null));
        assertTrue(login.publicMessage().contains("email") || login.publicMessage().contains("Email"));
        assertEquals(paper, app.papers().listOwn(ada).get(0).id());
    }

    @Test
    void T8_lockoutAfterThreshold() {
        String email = "new.author@conftrack.test";
        char[] good = "violet-quartz-harbor".toCharArray();
        assertThrows(AppException.class, () -> app.accounts().register("Nour Haddad", email, "password1234".toCharArray(), "AUTHOR"));
        app.accounts().register("Nour Haddad", email, good.clone(), "AUTHOR");
        for (int i = 0; i < SecurityPolicy.LOCKOUT_THRESHOLD; i++) {
            assertThrows(AppException.class, () -> app.accounts().login(email, "wrong-password-value".toCharArray(), null));
        }
        assertThrows(AppException.class, () -> app.accounts().login(email, good.clone(), null));
        Session chair = chair();
        app.accounts().unlock(chair, email);
        Session session = app.accounts().login(email, good.clone(), null);
        assertEquals("Nour Haddad", session.displayName());
    }

    @Test
    void T9_ciphertextHidesPlaintext() throws Exception {
        Session ada = login(Seed.ADA_EMAIL, null);
        submit(ada, "Applications", "Stored only as ciphertext", "cipher.pdf", SamplePdf.text("Applications paper."), "");
        AppConfig config = AppConfig.load();
        try (Connection connection = DriverManager.getConnection(config.dbUrl(), config.dbUser(), config.dbPassword());
             PreparedStatement users = connection.prepareStatement(
                     "SELECT email_ciphertext FROM app_user WHERE id = ?");
             PreparedStatement papers = connection.prepareStatement(
                     "SELECT title_ciphertext FROM paper")) {
            users.setObject(1, Seed.ADA_ID);
            try (ResultSet rs = users.executeQuery()) {
                assertTrue(rs.next());
                assertFalse(new String(rs.getBytes(1), StandardCharsets.ISO_8859_1).contains(Seed.ADA_EMAIL));
            }
            try (ResultSet rs = papers.executeQuery()) {
                assertTrue(rs.next());
                assertFalse(new String(rs.getBytes(1), StandardCharsets.ISO_8859_1).contains("Stored only as ciphertext"));
            }
        }
    }

    @Test
    void T10_auditTamperDetected() throws Exception {
        login(Seed.ADA_EMAIL, null);
        AppConfig config = AppConfig.load();
        try (Connection connection = DriverManager.getConnection(config.dbUrl(), config.dbUser(), config.dbPassword());
             Statement statement = connection.createStatement()) {
            SQLException denied = assertThrows(SQLException.class, () -> statement.execute("DELETE FROM audit_log"));
            assertEquals("42501", denied.getSQLState());
            SQLException rewrite = assertThrows(SQLException.class,
                    () -> statement.execute("UPDATE audit_log SET detail = 'changed'"));
            assertEquals("42501", rewrite.getSQLState());
            SQLException score = assertThrows(SQLException.class,
                    () -> statement.execute("UPDATE review SET score = 1"));
            assertEquals("42501", score.getSQLState());
        }
        Session chair = chair();
        assertTrue(app.decisions().auditIntact(chair));
        PostgresAdmin.exec("UPDATE audit_log SET detail = 'tampered' WHERE id = (SELECT max(id) FROM audit_log)");
        assertFalse(app.decisions().auditIntact(chair()));
    }

    @Test
    void T4_deadlineAndT6_filenameAndT12_pdf() {
        Session ada = login(Seed.ADA_EMAIL, null);
        expect("file name", () -> submit(ada, "Security", "A safe looking title here", "paper.pdf;rm",
                SamplePdf.text("Security paper."), ""));
        expect("not a PDF", () -> app.papers().submit(ada, "Security", "A safe looking title here", ABSTRACT,
                "notes.pdf", "Hello %%EOF".getBytes(StandardCharsets.US_ASCII), ""));
        expect("author name", () -> app.papers().submit(ada, "Security", "A safe looking title here", ABSTRACT,
                "named.pdf", SamplePdf.text("Written by Ada Mansour."), ""));
        PostgresAdmin.exec("UPDATE conference SET submission_deadline = clock_timestamp() - interval '1 minute'");
        try {
            expect("deadline", () -> submit(ada, "Security", "A paper after the deadline", "late.pdf",
                    SamplePdf.text("Too late."), ""));
        } finally {
            PostgresAdmin.exec("UPDATE conference SET submission_deadline = TIMESTAMPTZ '2026-12-15 23:59:00+03'");
        }
    }

    @Test
    void T11_idleSessionEnds() {
        Session ada = login(Seed.ADA_EMAIL, null);
        PostgresAdmin.exec("UPDATE session_record SET last_seen = clock_timestamp() - interval '11 minutes' WHERE user_id = '"
                + Seed.ADA_ID + "'");
        expect("session", () -> app.papers().listOwn(ada));
        Session fresh = login(Seed.ADA_EMAIL, null);
        app.accounts().changePassword(fresh, Seed.DEMO_PASSWORD.toCharArray(), "maple-harbour-lantern".toCharArray());
        expect("session", () -> app.papers().listOwn(fresh));
        loginChanged("maple-harbour-lantern");
    }

    @Test
    void T7_unauthorizedDecisionAndReauth() {
        Session ada = login(Seed.ADA_EMAIL, null);
        UUID paper = submit(ada, "Security", "Chair must confirm again", "again.pdf", SamplePdf.text("Confirm again."), "");
        Session lin = login(Seed.LIN_EMAIL, null);
        expect("not allowed", () -> app.papers().update(lin, paper, "Lin tries to replace the title",
                ABSTRACT, "stolen.pdf", SamplePdf.text("Not Lin's paper.")));
        PostgresAdmin.exec("UPDATE app_user SET totp_confirmed = FALSE WHERE id = '" + Seed.CHAIR_ID + "'");
        try {
            Session chair = app.accounts().login(Seed.CHAIR_EMAIL, Seed.DEMO_PASSWORD.toCharArray(), null);
            expect("authenticator", () -> app.decisions().assign(
                    chair, Seed.DEMO_PASSWORD.toCharArray(), null, paper, Seed.RAMI_EMAIL));
        } finally {
            PostgresAdmin.exec("UPDATE app_user SET totp_confirmed = TRUE WHERE id = '" + Seed.CHAIR_ID + "'");
        }
        Session chair = chair();
        expect("not accepted", () -> app.decisions().decide(
                chair, "wrong-password-xx".toCharArray(), DemoAccess.currentChairCode(app), paper, "ACCEPT"));
    }

    private static Session login(String email, String totp) {
        return app.accounts().login(email, Seed.DEMO_PASSWORD.toCharArray(), totp);
    }

    private static void loginChanged(String password) {
        app.accounts().login(Seed.ADA_EMAIL, password.toCharArray(), null);
    }

    private static Session chair() {
        return login(Seed.CHAIR_EMAIL, DemoAccess.currentChairCode(app));
    }

    private static UUID submit(Session session, String track, String title, String filename, byte[] pdf, String coauthors) {
        return app.papers().submit(session, track, title, ABSTRACT, filename, pdf, coauthors);
    }

    private static int countPapers() {
        return edu.dacs3203.conftrack.db.Tx.in(app.database(), connection -> {
            try (var ps = connection.prepareStatement("SELECT COUNT(*) FROM paper");
                 var rs = ps.executeQuery()) {
                rs.next();
                return rs.getInt(1);
            }
        });
    }

    private static void expect(String snippet, Runnable action) {
        AppException error = assertThrows(AppException.class, action::run);
        assertTrue(error.publicMessage().toLowerCase().contains(snippet.toLowerCase()), error.publicMessage());
    }
}
