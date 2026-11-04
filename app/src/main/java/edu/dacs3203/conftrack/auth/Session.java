package edu.dacs3203.conftrack.auth;

import edu.dacs3203.conftrack.authz.Role;
import java.util.Set;
import java.util.UUID;

/** The desktop app holds the raw token. The database stores only its SHA-256. */
public final class Session {
    private final byte[] token;
    private final UUID userId;
    private final String displayName;
    private final Set<Role> roles;
    private final boolean mfaVerified;

    public Session(byte[] token, UUID userId, String displayName, Set<Role> roles, boolean mfaVerified) {
        this.token = token.clone();
        this.userId = userId;
        this.displayName = displayName;
        this.roles = Set.copyOf(roles);
        this.mfaVerified = mfaVerified;
    }

    public byte[] token() {
        return token.clone();
    }

    public UUID userId() {
        return userId;
    }

    public String displayName() {
        return displayName;
    }

    public Set<Role> roles() {
        return roles;
    }

    public boolean mfaVerified() {
        return mfaVerified;
    }

    public boolean has(Role role) {
        return roles.contains(role);
    }

    @Override
    public String toString() {
        return "Session[" + userId + "]";
    }
}
