package edu.dacs3203.conftrack.dao;

import edu.dacs3203.conftrack.config.SecurityPolicy;
import edu.dacs3203.conftrack.crypto.Digests;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;
import java.util.UUID;

public final class SessionDao {
    private final SecureRandom random = new SecureRandom();

    public byte[] issue(Connection connection, UUID userId, boolean mfaVerified) throws SQLException {
        byte[] token = new byte[32];
        random.nextBytes(token);
        try (PreparedStatement ps = connection.prepareStatement("""
                INSERT INTO session_record (token_hash, user_id, created_at, last_seen, revoked, mfa_verified)
                VALUES (?, ?, clock_timestamp(), clock_timestamp(), FALSE, ?)
                """)) {
            ps.setBytes(1, Digests.sha256(token));
            ps.setObject(2, userId);
            ps.setBoolean(3, mfaVerified);
            ps.executeUpdate();
        }
        return token;
    }

    public Optional<Active> touch(Connection connection, byte[] token) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                UPDATE session_record
                SET last_seen = clock_timestamp()
                WHERE token_hash = ?
                  AND revoked = FALSE
                  AND last_seen >= clock_timestamp() - (? * INTERVAL '1 minute')
                RETURNING user_id, mfa_verified
                """)) {
            ps.setBytes(1, Digests.sha256(token));
            ps.setInt(2, SecurityPolicy.IDLE_MINUTES);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(new Active(rs.getObject("user_id", UUID.class), rs.getBoolean("mfa_verified")));
            }
        }
    }

    public boolean revokeExpired(Connection connection, byte[] token) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                UPDATE session_record
                SET revoked = TRUE
                WHERE token_hash = ? AND revoked = FALSE
                """)) {
            ps.setBytes(1, Digests.sha256(token));
            return ps.executeUpdate() == 1;
        }
    }

    public void revoke(Connection connection, byte[] token) throws SQLException {
        revokeExpired(connection, token);
    }

    public void revokeAll(Connection connection, UUID userId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE session_record SET revoked = TRUE WHERE user_id = ? AND revoked = FALSE")) {
            ps.setObject(1, userId);
            ps.executeUpdate();
        }
    }

    public void markMfa(Connection connection, byte[] token) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                UPDATE session_record
                SET mfa_verified = TRUE, last_seen = clock_timestamp()
                WHERE token_hash = ? AND revoked = FALSE
                """)) {
            ps.setBytes(1, Digests.sha256(token));
            ps.executeUpdate();
        }
    }

    public record Active(UUID userId, boolean mfaVerified) {
    }
}
