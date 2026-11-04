package edu.dacs3203.conftrack.service;

import edu.dacs3203.conftrack.auth.Session;
import edu.dacs3203.conftrack.authz.Authorizer;
import edu.dacs3203.conftrack.authz.Permission;
import edu.dacs3203.conftrack.dao.AuditDao;
import edu.dacs3203.conftrack.dao.PaperDao;
import edu.dacs3203.conftrack.dao.ReviewDao;
import edu.dacs3203.conftrack.dao.UserDao;
import edu.dacs3203.conftrack.db.Database;
import edu.dacs3203.conftrack.db.Tx;
import edu.dacs3203.conftrack.error.AppException;
import edu.dacs3203.conftrack.validation.Inputs;
import edu.dacs3203.conftrack.validation.PdfCheck;
import java.util.UUID;

public final class ReviewService {
    private final Database database;
    private final PaperDao papers;
    private final ReviewDao reviews;
    private final UserDao users;
    private final AuditDao audit;
    private final Authorizer authorizer;

    public ReviewService(Database database, PaperDao papers, ReviewDao reviews, UserDao users,
                         AuditDao audit, Authorizer authorizer) {
        this.database = database;
        this.papers = papers;
        this.reviews = reviews;
        this.users = users;
        this.audit = audit;
        this.authorizer = authorizer;
    }

    public void submit(Session session, UUID paperId, int scoreRaw, String commentRaw) {
        Session current = authorizer.require(session, Permission.SUBMIT_REVIEW);
        int score = Inputs.score(scoreRaw);
        String comment = Inputs.comment(commentRaw);
        AppException error = Tx.in(database, connection -> {
            if (!reviews.assigned(connection, paperId, current.userId())) {
                audit.append(connection, current.userId(), "PERMISSION_DENIED", "DENIED", "paper",
                        String.valueOf(paperId), "not-assigned");
                return AppException.authorization();
            }
            PaperDao.PaperHead head = papers.lock(connection, paperId);
            if (head == null) {
                return AppException.authorization();
            }
            if ("DECIDED".equals(head.status())) {
                audit.append(connection, current.userId(), "REVIEW_SUBMITTED", "DENIED", "paper", paperId.toString(), "locked");
                return AppException.conflict("Reviews are locked after the decision.");
            }
            if (reviews.hasReview(connection, paperId, current.userId())) {
                audit.append(connection, current.userId(), "REVIEW_SUBMITTED", "DENIED", "paper", paperId.toString(), "duplicate");
                return AppException.conflict("You have already submitted a review.");
            }
            UserDao.UserRow me = users.findById(connection, current.userId()).orElseThrow(AppException::unavailable);
            try {
                PdfCheck.rejectIdentityInText(comment,
                        PdfCheck.phrases(users.decryptName(me), users.decryptEmail(me)), "review");
            } catch (AppException rejected) {
                audit.append(connection, current.userId(), "REVIEW_SUBMITTED", "DENIED", "paper", paperId.toString(), "identity");
                return rejected;
            }
            PaperDao.Deadline clock = papers.lockDeadline(connection);
            reviews.insertReview(connection, UUID.randomUUID(), paperId, current.userId(), score, comment, clock.now());
            audit.append(connection, current.userId(), "REVIEW_SUBMITTED", "SUCCESS", "paper", paperId.toString(), "score");
            return null;
        });
        if (error != null) {
            throw error;
        }
    }
}
