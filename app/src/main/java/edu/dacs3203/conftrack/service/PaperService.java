package edu.dacs3203.conftrack.service;

import edu.dacs3203.conftrack.auth.Session;
import edu.dacs3203.conftrack.authz.Authorizer;
import edu.dacs3203.conftrack.authz.Permission;
import edu.dacs3203.conftrack.authz.Role;
import edu.dacs3203.conftrack.config.SecurityPolicy;
import edu.dacs3203.conftrack.dao.AuditDao;
import edu.dacs3203.conftrack.dao.PaperDao;
import edu.dacs3203.conftrack.dao.ReviewDao;
import edu.dacs3203.conftrack.dao.UserDao;
import edu.dacs3203.conftrack.db.Database;
import edu.dacs3203.conftrack.db.Tx;
import edu.dacs3203.conftrack.domain.Views.AuthorPaper;
import edu.dacs3203.conftrack.domain.Views.BlindComment;
import edu.dacs3203.conftrack.domain.Views.ReviewerPaper;
import edu.dacs3203.conftrack.error.AppException;
import edu.dacs3203.conftrack.validation.Inputs;
import edu.dacs3203.conftrack.validation.PdfCheck;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.UUID;

public final class PaperService {
    private final Database database;
    private final PaperDao papers;
    private final ReviewDao reviews;
    private final UserDao users;
    private final AuditDao audit;
    private final Authorizer authorizer;

    public PaperService(Database database, PaperDao papers, ReviewDao reviews, UserDao users,
                        AuditDao audit, Authorizer authorizer) {
        this.database = database;
        this.papers = papers;
        this.reviews = reviews;
        this.users = users;
        this.audit = audit;
        this.authorizer = authorizer;
    }

    public UUID submit(Session session, String trackRaw, String titleRaw, String abstractRaw,
                       String filename, byte[] pdf, String coauthorEmails) {
        Session current = authorizer.require(session, Permission.SUBMIT_PAPER);
        String track = Inputs.track(trackRaw);
        String title = Inputs.title(titleRaw);
        String abstractText = Inputs.abstractText(abstractRaw);
        Inputs.pdfFileName(filename);
        List<String> coauthors = splitEmails(coauthorEmails);
        Outcome<UUID> outcome = Tx.in(database, connection -> {
            PaperDao.Deadline deadline = papers.lockDeadline(connection);
            if (!deadline.open()) {
                audit.append(connection, current.userId(), "PAPER_SUBMITTED", "DENIED", "paper", null, "deadline");
                return Outcome.fail(AppException.validation("The submission deadline has passed."));
            }
            Identity identity = identityOf(connection, current.userId(), coauthors);
            try {
                PdfCheck.rejectIdentityInText(title, identity.phrases(), "title");
                PdfCheck.rejectIdentityInText(abstractText, identity.phrases(), "abstract");
                PdfCheck.rejectIdentityInText(filename, identity.phrases(), "file name");
                PdfCheck.check(pdf, identity.phrases());
            } catch (AppException e) {
                audit.append(connection, current.userId(), "PAPER_SUBMITTED", "DENIED", "paper", null, "content");
                return Outcome.fail(e);
            }
            UUID id = UUID.randomUUID();
            papers.insert(connection, id, track, title, abstractText, filename, pdf, deadline.now());
            papers.addAuthor(connection, id, current.userId(), true);
            for (UUID coauthor : identity.coauthors()) {
                papers.addAuthor(connection, id, coauthor, false);
            }
            audit.append(connection, current.userId(), "PAPER_SUBMITTED", "SUCCESS", "paper", id.toString(), track);
            return Outcome.ok(id);
        });
        return outcome.value();
    }

    public void update(Session session, UUID paperId, String titleRaw, String abstractRaw, String filename, byte[] pdf) {
        Session current = authorizer.require(session, Permission.UPDATE_OWN_PAPER);
        String title = Inputs.title(titleRaw);
        String abstractText = Inputs.abstractText(abstractRaw);
        Inputs.pdfFileName(filename);
        Outcome<UUID> outcome = Tx.in(database, connection -> {
            PaperDao.PaperHead head = papers.lock(connection, paperId);
            if (head == null || !papers.isAuthor(connection, paperId, current.userId())) {
                audit.append(connection, current.userId(), "PERMISSION_DENIED", "DENIED", "paper",
                        paperId.toString(), "not-author");
                return Outcome.fail(AppException.authorization());
            }
            if ("DECIDED".equals(head.status())) {
                audit.append(connection, current.userId(), "PAPER_UPDATED", "DENIED", "paper", paperId.toString(), "decided");
                return Outcome.fail(AppException.conflict("This paper can no longer be changed."));
            }
            PaperDao.Deadline deadline = papers.lockDeadline(connection);
            if (!deadline.open()) {
                audit.append(connection, current.userId(), "PAPER_UPDATED", "DENIED", "paper", paperId.toString(), "deadline");
                return Outcome.fail(AppException.validation("The submission deadline has passed."));
            }
            Identity identity = identityOf(connection, current.userId(), List.of());
            for (UUID authorId : papers.authorIds(connection, paperId)) {
                if (!authorId.equals(current.userId())) {
                    UserDao.UserRow row = users.findById(connection, authorId).orElseThrow(AppException::unavailable);
                    identity.phrases().addAll(PdfCheck.phrases(users.decryptName(row), users.decryptEmail(row)));
                }
            }
            try {
                PdfCheck.rejectIdentityInText(title, identity.phrases(), "title");
                PdfCheck.rejectIdentityInText(abstractText, identity.phrases(), "abstract");
                PdfCheck.check(pdf, identity.phrases());
            } catch (AppException e) {
                audit.append(connection, current.userId(), "PAPER_UPDATED", "DENIED", "paper", paperId.toString(), "content");
                return Outcome.fail(e);
            }
            int updated = papers.updateContent(connection, paperId, current.userId(), title, abstractText, filename, pdf, deadline.now());
            if (updated != 1) {
                audit.append(connection, current.userId(), "PAPER_UPDATED", "DENIED", "paper", paperId.toString(), "deadline");
                return Outcome.fail(AppException.validation("The submission deadline has passed."));
            }
            audit.append(connection, current.userId(), "PAPER_UPDATED", "SUCCESS", "paper", paperId.toString(), "");
            return Outcome.ok(paperId);
        });
        outcome.value();
    }

    public List<AuthorPaper> listOwn(Session session) {
        Session current = authorizer.require(session, Permission.READ_OWN_PAPERS);
        return Tx.in(database, connection -> papers.listForAuthor(connection, current.userId()).stream()
                .map(row -> new AuthorPaper(row.id(), row.track(), row.title(), row.filename(), row.status(), row.decision()))
                .toList());
    }

    public byte[] downloadOwn(Session session, UUID paperId) {
        Session current = authorizer.require(session, Permission.READ_OWN_PAPERS);
        byte[] pdf = Tx.in(database, connection -> papers.pdfForAuthor(connection, paperId, current.userId()));
        if (pdf == null) {
            throw AppException.authorization();
        }
        return pdf;
    }

    public String readLetter(Session session, UUID paperId) {
        Session current = authorizer.require(session, Permission.READ_OWN_LETTER);
        String letter = Tx.in(database, connection -> {
            String body = reviews.letterForAuthor(connection, paperId, current.userId());
            if (body != null) {
                audit.append(connection, current.userId(), "LETTER_READ", "SUCCESS", "paper", paperId.toString(), "");
            }
            return body;
        });
        if (letter == null) {
            throw AppException.validation("There is no decision letter for that paper yet.");
        }
        return letter;
    }

    public List<BlindComment> comments(Session session, UUID paperId) {
        Session current = authorizer.require(session, Permission.READ_OWN_LETTER);
        List<BlindComment> rows = Tx.in(database, connection -> {
            if (!papers.isAuthor(connection, paperId, current.userId())) {
                return null;
            }
            return reviews.commentsForAuthor(connection, paperId, current.userId()).stream()
                    .map(row -> new BlindComment(row.label(), row.score(), row.comment()))
                    .toList();
        });
        if (rows == null) {
            throw AppException.authorization();
        }
        return rows;
    }

    public List<ReviewerPaper> listAssigned(Session session) {
        Session current = authorizer.require(session, Permission.LIST_ASSIGNED);
        return Tx.in(database, connection -> papers.listForReviewer(connection, current.userId()).stream()
                .map(row -> new ReviewerPaper(row.id(), row.track(), row.title(), row.abstractText(), row.status(), row.reviewed()))
                .toList());
    }

    public byte[] downloadAssigned(Session session, UUID paperId) {
        Session current = authorizer.require(session, Permission.READ_ASSIGNED);
        byte[] pdf = Tx.in(database, connection -> papers.pdfForReviewer(connection, paperId, current.userId()));
        if (pdf == null) {
            throw AppException.authorization();
        }
        return pdf;
    }

    private Identity identityOf(java.sql.Connection connection, UUID self, List<String> coauthorEmails) throws java.sql.SQLException {
        UserDao.UserRow mine = users.findById(connection, self).orElseThrow(AppException::unavailable);
        String myEmail = users.decryptEmail(mine);
        List<String> phrases = new ArrayList<>(PdfCheck.phrases(users.decryptName(mine), myEmail));
        List<UUID> coauthors = new ArrayList<>();
        if (coauthorEmails.size() > SecurityPolicy.MAX_COAUTHORS) {
            throw AppException.validation("A paper can list at most " + SecurityPolicy.MAX_COAUTHORS + " co-authors.");
        }
        for (String email : coauthorEmails) {
            if (email.equals(myEmail)) {
                throw AppException.validation("You are already the submitting author.");
            }
            UserDao.UserRow coauthor = users.findByEmail(connection, email).orElse(null);
            if (coauthor == null || !users.roles(connection, coauthor.id()).contains(Role.AUTHOR)) {
                throw AppException.validation("Each co-author needs an author account.");
            }
            coauthors.add(coauthor.id());
            phrases.addAll(PdfCheck.phrases(users.decryptName(coauthor), users.decryptEmail(coauthor)));
        }
        return new Identity(coauthors, phrases);
    }

    private static List<String> splitEmails(String raw) {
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

    private record Identity(List<UUID> coauthors, List<String> phrases) {
    }

    private record Outcome<T>(T body, AppException error) {
        static <T> Outcome<T> ok(T body) {
            return new Outcome<>(body, null);
        }

        static <T> Outcome<T> fail(AppException error) {
            return new Outcome<>(null, error);
        }

        T value() {
            if (error != null) {
                throw error;
            }
            return body;
        }
    }
}
