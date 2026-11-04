package edu.dacs3203.conftrack.service;

import edu.dacs3203.conftrack.auth.Session;
import edu.dacs3203.conftrack.authz.Authorizer;
import edu.dacs3203.conftrack.authz.Permission;
import edu.dacs3203.conftrack.authz.Role;
import edu.dacs3203.conftrack.dao.AuditDao;
import edu.dacs3203.conftrack.dao.PaperDao;
import edu.dacs3203.conftrack.dao.ReviewDao;
import edu.dacs3203.conftrack.dao.UserDao;
import edu.dacs3203.conftrack.db.Database;
import edu.dacs3203.conftrack.db.Tx;
import edu.dacs3203.conftrack.domain.Views.ChairPaper;
import edu.dacs3203.conftrack.error.AppException;
import edu.dacs3203.conftrack.validation.Inputs;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.UUID;

public final class DecisionService {
    private final Database database;
    private final PaperDao papers;
    private final ReviewDao reviews;
    private final UserDao users;
    private final AuditDao audit;
    private final Authorizer authorizer;
    private final AccountService accounts;

    public DecisionService(Database database, PaperDao papers, ReviewDao reviews, UserDao users, AuditDao audit,
                           Authorizer authorizer, AccountService accounts) {
        this.database = database;
        this.papers = papers;
        this.reviews = reviews;
        this.users = users;
        this.audit = audit;
        this.authorizer = authorizer;
        this.accounts = accounts;
    }

    public List<ChairPaper> list(Session session) {
        authorizer.require(session, Permission.LIST_ALL_PAPERS);
        return Tx.in(database, connection -> {
            List<ChairPaper> rows = new ArrayList<>();
            for (PaperDao.ChairRow paper : papers.listForChair(connection)) {
                List<String> names = new ArrayList<>();
                for (UUID authorId : papers.authorIds(connection, paper.id())) {
                    UserDao.UserRow author = users.findById(connection, authorId).orElseThrow(AppException::unavailable);
                    names.add(users.decryptName(author));
                }
                rows.add(new ChairPaper(paper.id(), paper.track(), paper.title(), paper.status(),
                        paper.decision(), String.join(", ", names)));
            }
            return rows;
        });
    }

    public void assign(Session session, char[] password, String totpCode, UUID paperId, String reviewerEmails) {
        Session current = authorizer.require(session, Permission.ASSIGN_REVIEWERS);
        accounts.reauthenticate(current, password, totpCode);
        List<String> emails = split(reviewerEmails);
        if (emails.isEmpty() || emails.size() > 4) {
            throw AppException.validation("Assign between 1 and 4 reviewers.");
        }
        AppException error = Tx.in(database, connection -> {
            PaperDao.PaperHead head = papers.lock(connection, paperId);
            if (head == null) {
                return AppException.validation("That paper was not found.");
            }
            if ("DECIDED".equals(head.status())) {
                return AppException.conflict("This paper can no longer be changed.");
            }
            List<UserDao.UserRow> chosen = new ArrayList<>();
            for (String email : emails) {
                UserDao.UserRow reviewer = users.findByEmail(connection, email).orElse(null);
                if (reviewer == null || !users.roles(connection, reviewer.id()).contains(Role.REVIEWER)) {
                    audit.append(connection, current.userId(), "REVIEWERS_ASSIGNED", "DENIED", "paper",
                            paperId.toString(), "not-reviewer");
                    return AppException.validation("Each reviewer needs a reviewer account.");
                }
                if (papers.isAuthor(connection, paperId, reviewer.id())) {
                    audit.append(connection, current.userId(), "REVIEWERS_ASSIGNED", "DENIED", "paper",
                            paperId.toString(), "conflict");
                    return AppException.conflict("A reviewer cannot be an author of that paper.");
                }
                if (reviews.assigned(connection, paperId, reviewer.id())) {
                    return AppException.conflict("That reviewer is already assigned.");
                }
                chosen.add(reviewer);
            }
            PaperDao.Deadline clock = papers.lockDeadline(connection);
            for (UserDao.UserRow reviewer : chosen) {
                reviews.assign(connection, paperId, reviewer.id(), current.userId(), clock.now());
            }
            papers.markUnderReview(connection, paperId, clock.now());
            audit.append(connection, current.userId(), "REVIEWERS_ASSIGNED", "SUCCESS", "paper",
                    paperId.toString(), String.valueOf(emails.size()));
            return null;
        });
        if (error != null) {
            throw error;
        }
    }

    public void decide(Session session, char[] password, String totpCode, UUID paperId, String decisionRaw) {
        Session current = authorizer.require(session, Permission.RECORD_DECISION);
        accounts.reauthenticate(current, password, totpCode);
        String decision = Inputs.decision(decisionRaw);
        AppException error = Tx.in(database, connection -> {
            PaperDao.PaperHead head = papers.lock(connection, paperId);
            if (head == null) {
                return AppException.validation("That paper was not found.");
            }
            if ("DECIDED".equals(head.status())) {
                audit.append(connection, current.userId(), "DECISION_RECORDED", "DENIED", "paper", paperId.toString(), "duplicate");
                return AppException.conflict("A decision has already been recorded.");
            }
            PaperDao.Deadline clock = papers.lockDeadline(connection);
            reviews.lock(connection, paperId);
            if (papers.decide(connection, paperId, decision, current.userId(), clock.now()) != 1) {
                return AppException.conflict("A decision has already been recorded.");
            }
            String body = "Decision on submission " + paperId + "\n\n"
                    + "Paper: " + head.title() + "\n"
                    + "Track: " + head.track() + "\n"
                    + "Decision: " + decision + "\n\n"
                    + "The programme committee has reached this decision.\n"
                    + "This letter does not name the reviewers.\n";
            reviews.insertLetter(connection, UUID.randomUUID(), paperId, body, clock.now());
            audit.append(connection, current.userId(), "DECISION_RECORDED", "SUCCESS", "paper", paperId.toString(), decision);
            return null;
        });
        if (error != null) {
            throw error;
        }
    }

    public boolean auditIntact(Session session) {
        Session current = authorizer.require(session, Permission.VERIFY_AUDIT);
        boolean intact = Tx.in(database, connection -> audit.verify(connection));
        authorizer.note(current.userId(), "AUDIT_VERIFIED", intact ? "SUCCESS" : "DENIED", "audit", null,
                intact ? "intact" : "broken");
        return intact;
    }

    public int auditCount(Session session) {
        authorizer.require(session, Permission.READ_AUDIT);
        return Tx.in(database, connection -> audit.count(connection));
    }

    private static List<String> split(String raw) {
        LinkedHashSet<String> emails = new LinkedHashSet<>();
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        for (String part : raw.split(",")) {
            if (!part.isBlank()) {
                emails.add(Inputs.email(part));
            }
        }
        return List.copyOf(emails);
    }
}
