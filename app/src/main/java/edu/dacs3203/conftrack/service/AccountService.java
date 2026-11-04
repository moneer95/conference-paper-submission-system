package edu.dacs3203.conftrack.service;

import edu.dacs3203.conftrack.auth.Session;
import edu.dacs3203.conftrack.authz.Authorizer;
import edu.dacs3203.conftrack.authz.Permission;
import edu.dacs3203.conftrack.authz.Role;
import edu.dacs3203.conftrack.crypto.Digests;
import edu.dacs3203.conftrack.crypto.PasswordHasher;
import edu.dacs3203.conftrack.crypto.Totp;
import edu.dacs3203.conftrack.dao.AuditDao;
import edu.dacs3203.conftrack.dao.SessionDao;
import edu.dacs3203.conftrack.dao.UserDao;
import edu.dacs3203.conftrack.db.Database;
import edu.dacs3203.conftrack.db.Tx;
import edu.dacs3203.conftrack.domain.Views.OtpSetup;
import edu.dacs3203.conftrack.error.AppException;
import edu.dacs3203.conftrack.validation.Inputs;
import edu.dacs3203.conftrack.validation.PasswordPolicy;
import java.time.Instant;
import java.util.UUID;

public final class AccountService {
    private final Database database;
    private final UserDao users;
    private final SessionDao sessions;
    private final AuditDao audit;
    private final Authorizer authorizer;
    private final PasswordHasher passwords;
    private final PasswordPolicy policy;

    public AccountService(Database database, UserDao users, SessionDao sessions, AuditDao audit,
                          Authorizer authorizer, PasswordHasher passwords, PasswordPolicy policy) {
        this.database = database;
        this.users = users;
        this.sessions = sessions;
        this.audit = audit;
        this.authorizer = authorizer;
        this.passwords = passwords;
        this.policy = policy;
    }

    public void register(String nameRaw, String emailRaw, char[] password, String roleRaw) {
        try {
            String name = Inputs.personName(nameRaw);
            String email = Inputs.email(emailRaw);
            String role = Inputs.registerRole(roleRaw);
            policy.check(password, email);
            PasswordHasher.StoredPassword stored = passwords.hash(password);
            Tx.in(database, connection -> {
                if (users.findByEmail(connection, email).isPresent()) {
                    throw AppException.validation("That email is already registered.");
                }
                UUID id = UUID.randomUUID();
                users.insert(connection, id, email, name, stored);
                users.insertRole(connection, id, Role.valueOf(role));
                audit.append(connection, id, "REGISTER", "SUCCESS", "account", id.toString(), role);
                return null;
            });
        } finally {
            Digests.wipe(password);
        }
    }

    public Session login(String emailRaw, char[] password, String totpCode) {
        try {
            String email = Inputs.email(emailRaw);
            Session session = Tx.in(database, connection -> authenticate(connection, email, password, totpCode));
            if (session == null) {
                throw AppException.authentication();
            }
            return session;
        } finally {
            Digests.wipe(password);
        }
    }

    private Session authenticate(java.sql.Connection connection, String email, char[] password, String totpCode)
            throws java.sql.SQLException {
        UserDao.UserRow user = users.findByEmail(connection, email).orElse(null);
        if (user == null) {
            passwords.burn(password);
            audit.append(connection, null, "LOGIN_FAILURE", "DENIED", "account", null, "unknown");
            return null;
        }
        boolean passwordOk = passwords.verify(password, user.password());
        if (user.disabled() || user.locked() || !passwordOk) {
            if (!user.disabled() && !user.locked()) {
                users.recordFailure(connection, user.id());
            }
            String reason = user.disabled() ? "disabled" : user.locked() ? "locked" : "password";
            audit.append(connection, user.id(), "LOGIN_FAILURE", "DENIED", "account", user.id().toString(), reason);
            return null;
        }
        java.util.Set<Role> roles = users.roles(connection, user.id());
        boolean chair = roles.contains(Role.CHAIR);
        if (chair && user.totpConfirmed()) {
            byte[] secret = users.decryptTotp(user);
            boolean totpOk = false;
            try {
                totpOk = Totp.verify(secret, totpCode == null ? "" : totpCode.trim(), Instant.now());
            } finally {
                Digests.wipe(secret);
            }
            if (!totpOk) {
                users.recordFailure(connection, user.id());
                audit.append(connection, user.id(), "LOGIN_FAILURE", "DENIED", "account", user.id().toString(), "totp");
                return null;
            }
        }
        users.clearFailures(connection, user.id());
        boolean mfa = !chair || user.totpConfirmed();
        byte[] token = sessions.issue(connection, user.id(), mfa);
        audit.append(connection, user.id(), "LOGIN_SUCCESS", "SUCCESS", "account", user.id().toString(), mfa ? "mfa" : "password");
        return new Session(token, user.id(), users.decryptName(user), roles, mfa);
    }

    public void reauthenticate(Session session, char[] password, String totpCode) {
        try {
            boolean ok = Tx.in(database, connection -> {
                UserDao.UserRow user = users.findById(connection, session.userId()).orElse(null);
                if (user == null || user.disabled() || user.locked() || !passwords.verify(password, user.password())) {
                    if (user != null && !user.disabled() && !user.locked()) {
                        users.recordFailure(connection, user.id());
                    }
                    audit.append(connection, session.userId(), "REAUTH_FAILURE", "DENIED", "account",
                            session.userId().toString(), "password");
                    return false;
                }
                if (session.has(Role.CHAIR)) {
                    byte[] secret = users.decryptTotp(user);
                    boolean totpOk = false;
                    try {
                        totpOk = user.totpConfirmed()
                                && Totp.verify(secret, totpCode == null ? "" : totpCode.trim(), Instant.now());
                    } finally {
                        Digests.wipe(secret);
                    }
                    if (!totpOk) {
                        users.recordFailure(connection, user.id());
                        audit.append(connection, user.id(), "REAUTH_FAILURE", "DENIED", "account",
                                user.id().toString(), "totp");
                        return false;
                    }
                }
                users.clearFailures(connection, user.id());
                return true;
            });
            if (!ok) {
                throw AppException.reauthentication();
            }
        } finally {
            Digests.wipe(password);
        }
    }

    public void changePassword(Session session, char[] current, char[] next) {
        try {
            Session currentSession = authorizer.require(session, Permission.CHANGE_PASSWORD);
            String email = Tx.in(database, connection -> {
                UserDao.UserRow user = users.findById(connection, currentSession.userId()).orElseThrow(AppException::unavailable);
                return users.decryptEmail(user);
            });
            policy.check(next, email);
            boolean ok = Tx.in(database, connection -> {
                UserDao.UserRow user = users.findById(connection, currentSession.userId()).orElseThrow(AppException::unavailable);
                if (!passwords.verify(current, user.password())) {
                    users.recordFailure(connection, user.id());
                    audit.append(connection, user.id(), "REAUTH_FAILURE", "DENIED", "account", user.id().toString(), "password");
                    return false;
                }
                users.updatePassword(connection, user.id(), passwords.hash(next));
                sessions.revokeAll(connection, user.id());
                audit.append(connection, user.id(), "PASSWORD_CHANGED", "SUCCESS", "account", user.id().toString(), "");
                return true;
            });
            if (!ok) {
                throw AppException.authentication();
            }
        } finally {
            Digests.wipe(current);
            Digests.wipe(next);
        }
    }

    public OtpSetup startEnroll(Session session) {
        Session current = authorizer.require(session, Permission.ENROLL_TOTP);
        byte[] secret = Totp.randomSecret();
        try {
            String email = Tx.in(database, connection -> {
                UserDao.UserRow user = users.findById(connection, current.userId()).orElseThrow(AppException::unavailable);
                if (user.totpConfirmed()) {
                    throw AppException.validation("An authenticator is already set up.");
                }
                users.storeTotp(connection, user.id(), secret);
                audit.append(connection, user.id(), "TOTP_ENROLL_STARTED", "SUCCESS", "account", user.id().toString(), "");
                return users.decryptEmail(user);
            });
            return new OtpSetup(Totp.base32(secret), Totp.otpauthUri(email, secret));
        } finally {
            Digests.wipe(secret);
        }
    }

    public Session confirmEnroll(Session session, String code) {
        Session current = authorizer.require(session, Permission.ENROLL_TOTP);
        Session updated = Tx.in(database, connection -> {
            UserDao.UserRow user = users.findById(connection, current.userId()).orElseThrow(AppException::unavailable);
            byte[] secret = users.decryptTotp(user);
            boolean ok = false;
            try {
                ok = secret != null && Totp.verify(secret, code == null ? "" : code.trim(), Instant.now());
            } finally {
                Digests.wipe(secret);
            }
            if (!ok) {
                users.recordFailure(connection, user.id());
                audit.append(connection, user.id(), "REAUTH_FAILURE", "DENIED", "account", user.id().toString(), "totp");
                return null;
            }
            users.confirmTotp(connection, user.id());
            users.clearFailures(connection, user.id());
            sessions.markMfa(connection, current.token());
            audit.append(connection, user.id(), "TOTP_CONFIRMED", "SUCCESS", "account", user.id().toString(), "");
            return new Session(current.token(), user.id(), users.decryptName(user), users.roles(connection, user.id()), true);
        });
        if (updated == null) {
            throw AppException.reauthentication();
        }
        return updated;
    }

    public void unlock(Session session, String emailRaw) {
        Session current = authorizer.require(session, Permission.UNLOCK_ACCOUNT);
        String email = Inputs.email(emailRaw);
        Tx.in(database, connection -> {
            UserDao.UserRow user = users.findByEmail(connection, email).orElse(null);
            if (user == null) {
                throw AppException.validation("No account uses that email.");
            }
            users.clearFailures(connection, user.id());
            audit.append(connection, current.userId(), "ACCOUNT_UNLOCKED", "SUCCESS", "account", user.id().toString(), "");
            return null;
        });
    }

    public void disable(Session session, char[] password, String totpCode, String emailRaw) {
        Session current = authorizer.require(session, Permission.DISABLE_ACCOUNT);
        reauthenticate(current, password, totpCode);
        String email = Inputs.email(emailRaw);
        Tx.in(database, connection -> {
            UserDao.UserRow user = users.findByEmail(connection, email).orElse(null);
            if (user == null) {
                throw AppException.validation("No account uses that email.");
            }
            if (user.id().equals(current.userId())) {
                throw AppException.validation("You cannot disable your own account.");
            }
            users.setDisabled(connection, user.id(), true);
            sessions.revokeAll(connection, user.id());
            audit.append(connection, current.userId(), "ACCOUNT_DISABLED", "SUCCESS", "account", user.id().toString(), "");
            return null;
        });
    }

    public void logout(Session session) {
        if (session == null) {
            return;
        }
        Tx.in(database, connection -> {
            sessions.revoke(connection, session.token());
            audit.append(connection, session.userId(), "LOGOUT", "SUCCESS", "session", null, "");
            return null;
        });
    }
}
