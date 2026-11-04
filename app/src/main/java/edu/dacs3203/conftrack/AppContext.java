package edu.dacs3203.conftrack;

import edu.dacs3203.conftrack.authz.Authorizer;
import edu.dacs3203.conftrack.config.AppConfig;
import edu.dacs3203.conftrack.crypto.AesGcm;
import edu.dacs3203.conftrack.crypto.KeyRing;
import edu.dacs3203.conftrack.crypto.PasswordHasher;
import edu.dacs3203.conftrack.dao.AuditDao;
import edu.dacs3203.conftrack.dao.PaperDao;
import edu.dacs3203.conftrack.dao.ReviewDao;
import edu.dacs3203.conftrack.dao.SessionDao;
import edu.dacs3203.conftrack.dao.UserDao;
import edu.dacs3203.conftrack.db.Database;
import edu.dacs3203.conftrack.service.AccountService;
import edu.dacs3203.conftrack.service.DecisionService;
import edu.dacs3203.conftrack.service.PaperService;
import edu.dacs3203.conftrack.service.ReviewService;
import edu.dacs3203.conftrack.validation.PasswordPolicy;

public final class AppContext {
    private final Database database;
    private final UserDao users;
    private final AccountService accounts;
    private final PaperService papers;
    private final ReviewService reviews;
    private final DecisionService decisions;
    private final AuditDao audit;

    private AppContext(Database database, UserDao users, AccountService accounts, PaperService papers,
                       ReviewService reviews, DecisionService decisions, AuditDao audit) {
        this.database = database;
        this.users = users;
        this.accounts = accounts;
        this.papers = papers;
        this.reviews = reviews;
        this.decisions = decisions;
        this.audit = audit;
    }

    public static AppContext open(AppConfig config) {
        KeyRing keys = KeyRing.open(config);
        Database database = new Database(config);
        AesGcm aes = new AesGcm(keys.aes());
        UserDao users = new UserDao(aes, keys.hmac());
        SessionDao sessions = new SessionDao();
        AuditDao audit = new AuditDao(keys.hmac());
        Authorizer authorizer = new Authorizer(database, sessions, users, audit);
        PasswordHasher passwords = new PasswordHasher();
        PasswordPolicy policy = PasswordPolicy.load();
        AccountService accounts = new AccountService(database, users, sessions, audit, authorizer, passwords, policy);
        PaperDao paperDao = new PaperDao(aes);
        ReviewDao reviewDao = new ReviewDao(aes);
        PaperService papers = new PaperService(database, paperDao, reviewDao, users, audit, authorizer);
        ReviewService reviews = new ReviewService(database, paperDao, reviewDao, users, audit, authorizer);
        DecisionService decisions = new DecisionService(database, paperDao, reviewDao, users, audit, authorizer, accounts);
        return new AppContext(database, users, accounts, papers, reviews, decisions, audit);
    }

    public Database database() {
        return database;
    }

    public UserDao users() {
        return users;
    }

    public AccountService accounts() {
        return accounts;
    }

    public PaperService papers() {
        return papers;
    }

    public ReviewService reviews() {
        return reviews;
    }

    public DecisionService decisions() {
        return decisions;
    }

    public AuditDao audit() {
        return audit;
    }
}
