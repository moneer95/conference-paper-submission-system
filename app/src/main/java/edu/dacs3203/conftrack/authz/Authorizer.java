package edu.dacs3203.conftrack.authz;

import edu.dacs3203.conftrack.auth.Session;
import edu.dacs3203.conftrack.dao.AuditDao;
import edu.dacs3203.conftrack.dao.SessionDao;
import edu.dacs3203.conftrack.dao.UserDao;
import edu.dacs3203.conftrack.db.Database;
import edu.dacs3203.conftrack.db.Tx;
import edu.dacs3203.conftrack.error.AppException;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/** Every service operation starts here. The check is not left to the window. SR-04, SR-06. */
public final class Authorizer {
    private final Database database;
    private final SessionDao sessions;
    private final UserDao users;
    private final AuditDao audit;

    public Authorizer(Database database, SessionDao sessions, UserDao users, AuditDao audit) {
        this.database = database;
        this.sessions = sessions;
        this.users = users;
        this.audit = audit;
    }

    public Session require(Session presented, Permission permission) {
        if (presented == null) {
            throw AppException.sessionEnded();
        }
        Held held = Tx.in(database, connection -> {
            Optional<SessionDao.Active> active = sessions.touch(connection, presented.token());
            if (active.isEmpty()) {
                if (sessions.revokeExpired(connection, presented.token())) {
                    audit.append(connection, null, "SESSION_EXPIRED", "DENIED", "session", null, "idle-or-revoked");
                }
                return Held.fail(AppException.sessionEnded());
            }
            UserDao.UserRow user = users.findById(connection, active.get().userId()).orElse(null);
            if (user == null || user.disabled()) {
                sessions.revokeAll(connection, active.get().userId());
                audit.append(connection, active.get().userId(), "SESSION_EXPIRED", "DENIED", "account", null, "disabled");
                return Held.fail(AppException.sessionEnded());
            }
            Set<Role> roles = users.roles(connection, user.id());
            if (!RolePermissions.allows(roles, permission)) {
                audit.append(connection, user.id(), "PERMISSION_DENIED", "DENIED", "permission", permission.name(), "role");
                return Held.fail(AppException.authorization());
            }
            if (roles.contains(Role.CHAIR) && !active.get().mfaVerified() && !RolePermissions.allowedBeforeMfa(permission)) {
                audit.append(connection, user.id(), "PERMISSION_DENIED", "DENIED", "permission", permission.name(), "mfa");
                return Held.fail(AppException.mfaRequired());
            }
            Session session = new Session(
                    presented.token(), user.id(), users.decryptName(user), roles, active.get().mfaVerified());
            return Held.ok(session);
        });
        if (held.failure() != null) {
            throw held.failure();
        }
        return held.session();
    }

    private record Held(Session session, AppException failure) {
        static Held ok(Session session) {
            return new Held(session, null);
        }

        static Held fail(AppException failure) {
            return new Held(null, failure);
        }
    }

    public void note(UUID actor, String event, String outcome, String targetType, String targetId, String detail) {
        Tx.in(database, connection -> {
            audit.append(connection, actor, event, outcome, targetType, targetId, detail);
            return null;
        });
    }
}
