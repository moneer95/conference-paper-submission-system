package edu.dacs3203.conftrack.demo;

import edu.dacs3203.conftrack.AppContext;
import edu.dacs3203.conftrack.auth.Session;
import edu.dacs3203.conftrack.domain.Views.BlindComment;
import edu.dacs3203.conftrack.domain.Views.ReviewerPaper;
import edu.dacs3203.conftrack.error.AppException;
import edu.dacs3203.conftrack.setup.Seed;
import java.io.PrintWriter;
import java.util.UUID;

/** One submit, one review, one decision, plus the refusals those steps must produce. */
public final class Walkthrough {
    private Walkthrough() {
    }

    public static void run(AppContext app, PrintWriter out) {
        char[] authorPassword = Seed.DEMO_PASSWORD.toCharArray();
        Session ada = app.accounts().login(Seed.ADA_EMAIL, authorPassword, null);
        UUID paperId = app.papers().submit(
                ada,
                "Security",
                "Access control for 100% of a double blind review",
                "This paper studies how a conference system can keep author identity away from reviewers while the chair still checks conflicts.",
                "access-control.pdf",
                SamplePdf.text("Access control for double blind review."),
                Seed.LIN_EMAIL);
        line(out, "PASS submit paper " + paperId);

        Session rami = app.accounts().login(Seed.RAMI_EMAIL, Seed.DEMO_PASSWORD.toCharArray(), null);
        if (!app.papers().listAssigned(rami).isEmpty()) {
            throw new IllegalStateException("reviewer saw a paper before assignment");
        }
        line(out, "PASS reviewer list is empty before assignment");

        Session noorAuthor = app.accounts().login(Seed.NOOR_EMAIL, Seed.DEMO_PASSWORD.toCharArray(), null);
        UUID ownPaper = app.papers().submit(
                noorAuthor,
                "Systems",
                "Scheduling reviews without a conflict",
                "This short paper is submitted by a person who also holds a reviewer role, so the chair must not assign it back to them.",
                "conflict.pdf",
                SamplePdf.text("Scheduling reviews without a conflict."),
                "");
        line(out, "PASS author-reviewer submitted " + ownPaper);

        Session chair = app.accounts().login(Seed.CHAIR_EMAIL, Seed.DEMO_PASSWORD.toCharArray(), DemoAccess.currentChairCode(app));
        expect(out, "author-reviewer is refused on their own paper", "cannot be an author", () -> app.decisions().assign(
                chair, Seed.DEMO_PASSWORD.toCharArray(), DemoAccess.currentChairCode(app), ownPaper, Seed.NOOR_EMAIL));
        app.decisions().assign(
                chair,
                Seed.DEMO_PASSWORD.toCharArray(),
                DemoAccess.currentChairCode(app),
                paperId,
                Seed.RAMI_EMAIL + ", " + Seed.NOOR_EMAIL);
        line(out, "PASS chair assigned two reviewers");

        Session assignedRami = app.accounts().login(Seed.RAMI_EMAIL, Seed.DEMO_PASSWORD.toCharArray(), null);
        ReviewerPaper view = app.papers().listAssigned(assignedRami).get(0);
        String shown = view.toString();
        if (shown.contains("Ada") || shown.contains("Mansour") || shown.contains(Seed.ADA_EMAIL) || shown.contains("Lin")) {
            throw new IllegalStateException("reviewer view leaked an author: " + shown);
        }
        line(out, "PASS reviewer view has no author name");
        app.reviews().submit(assignedRami, paperId, 4,
                "The threat model is specific and the access rules are testable. I recommend acceptance.");
        line(out, "PASS reviewer submitted a review");

        Session noor = app.accounts().login(Seed.NOOR_EMAIL, Seed.DEMO_PASSWORD.toCharArray(), null);
        app.reviews().submit(noor, paperId, 3,
                "The deadline check should stay on the database clock. The rest of the argument holds.");
        line(out, "PASS second review submitted");

        Session decidingChair = app.accounts().login(Seed.CHAIR_EMAIL, Seed.DEMO_PASSWORD.toCharArray(), DemoAccess.currentChairCode(app));
        app.decisions().decide(decidingChair, Seed.DEMO_PASSWORD.toCharArray(), DemoAccess.currentChairCode(app), paperId, "ACCEPT");
        line(out, "PASS chair recorded ACCEPT");

        expect(out, "review locks after the decision", "locked", () -> app.reviews().submit(
                assignedRami, paperId, 1, "This second review should not be stored after the decision."));
        String letter = app.papers().readLetter(ada, paperId);
        if (letter.contains("Rami") || letter.contains("Noor") || letter.contains(Seed.RAMI_EMAIL)) {
            throw new IllegalStateException("letter named a reviewer: " + letter);
        }
        if (!letter.contains("ACCEPT") || !letter.contains("Access control")) {
            throw new IllegalStateException("letter missing the decision");
        }
        line(out, "PASS letter has the decision and no reviewer name");
        for (BlindComment comment : app.papers().comments(ada, paperId)) {
            if (comment.toString().contains("Rami") || comment.toString().contains(Seed.RAMI_EMAIL)) {
                throw new IllegalStateException("comment label leaked a reviewer");
            }
        }
        line(out, "PASS author comments are labelled Reviewer N");
        expect(out, "update after the decision", "no longer", () -> app.papers().update(
                ada, paperId, "A rewritten title for the paper",
                "This update is long enough to pass the abstract length rule and must still be refused.",
                "revised.pdf", SamplePdf.text("Revised text after the decision.")));
        line(out, "PASS walkthrough finished");
    }

    private static void expect(PrintWriter out, String label, String snippet, Runnable action) {
        try {
            action.run();
            throw new IllegalStateException("expected a refusal: " + label);
        } catch (AppException e) {
            if (!e.publicMessage().toLowerCase().contains(snippet.toLowerCase())) {
                throw new IllegalStateException(label + " -> " + e.publicMessage());
            }
            line(out, "PASS " + label + " -> " + e.publicMessage());
        }
    }

    private static void line(PrintWriter out, String text) {
        out.println(text);
        out.flush();
    }
}
