package edu.dacs3203.conftrack.dao;

import edu.dacs3203.conftrack.authz.Role;
import edu.dacs3203.conftrack.config.SecurityPolicy;
import edu.dacs3203.conftrack.crypto.AesGcm;
import edu.dacs3203.conftrack.crypto.Digests;
import edu.dacs3203.conftrack.crypto.PasswordHasher;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.EnumSet;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import javax.crypto.SecretKey;

public final class UserDao {
    private final AesGcm aes;
    private final SecretKey hmac;

    public UserDao(AesGcm aes, SecretKey hmac) {
        this.aes = aes;
        this.hmac = hmac;
    }

    public String lookup(String email) {
        byte[] mac = Digests.hmacSha256(hmac, ("email:" + email).getBytes(StandardCharsets.UTF_8));
        return Digests.hex(mac);
    }

    public void insert(Connection connection, UUID id, String email, String name, PasswordHasher.StoredPassword password)
            throws SQLException {
        byte[] emailCt = aes.encrypt(AesGcm.aad("user-email", id), email.getBytes(StandardCharsets.UTF_8));
        byte[] nameCt = aes.encrypt(AesGcm.aad("user-name", id), name.getBytes(StandardCharsets.UTF_8));
        try (PreparedStatement ps = connection.prepareStatement("""
                INSERT INTO app_user (
                    id, email_lookup, email_ciphertext, name_ciphertext,
                    password_salt, password_hash, password_memory_kib, password_iterations, password_parallelism,
                    created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, clock_timestamp())
                """)) {
            ps.setObject(1, id);
            ps.setString(2, lookup(email));
            ps.setBytes(3, emailCt);
            ps.setBytes(4, nameCt);
            ps.setBytes(5, password.salt());
            ps.setBytes(6, password.hash());
            ps.setInt(7, password.memoryKib());
            ps.setInt(8, password.iterations());
            ps.setInt(9, password.parallelism());
            ps.executeUpdate();
        }
    }

    public void insertRole(Connection connection, UUID userId, Role role) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT INTO user_role (user_id, role) VALUES (?, ?)")) {
            ps.setObject(1, userId);
            ps.setString(2, role.name());
            ps.executeUpdate();
        }
    }

    public Optional<UserRow> findByEmail(Connection connection, String email) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT id, email_ciphertext, name_ciphertext, password_salt, password_hash,
                       password_memory_kib, password_iterations, password_parallelism,
                       failed_attempts, totp_secret_ciphertext, totp_confirmed, disabled,
                       locked_until IS NOT NULL AND locked_until > clock_timestamp() AS locked
                FROM app_user
                WHERE email_lookup = ?
                """)) {
            ps.setString(1, lookup(email));
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(read(rs));
            }
        }
    }

    public Optional<UserRow> findById(Connection connection, UUID id) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT id, email_ciphertext, name_ciphertext, password_salt, password_hash,
                       password_memory_kib, password_iterations, password_parallelism,
                       failed_attempts, totp_secret_ciphertext, totp_confirmed, disabled,
                       locked_until IS NOT NULL AND locked_until > clock_timestamp() AS locked
                FROM app_user
                WHERE id = ?
                """)) {
            ps.setObject(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(read(rs));
            }
        }
    }

    public Set<Role> roles(Connection connection, UUID userId) throws SQLException {
        EnumSet<Role> roles = EnumSet.noneOf(Role.class);
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT role FROM user_role WHERE user_id = ?")) {
            ps.setObject(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    roles.add(Role.valueOf(rs.getString(1)));
                }
            }
        }
        return Set.copyOf(roles);
    }

    public void recordFailure(Connection connection, UUID userId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                UPDATE app_user
                SET failed_attempts = failed_attempts + 1,
                    locked_until = CASE
                        WHEN failed_attempts + 1 >= ? THEN clock_timestamp() + (? * INTERVAL '1 minute')
                        ELSE NULL
                    END
                WHERE id = ?
                """)) {
            ps.setInt(1, SecurityPolicy.LOCKOUT_THRESHOLD);
            ps.setInt(2, SecurityPolicy.LOCKOUT_MINUTES);
            ps.setObject(3, userId);
            ps.executeUpdate();
        }
    }

    public void clearFailures(Connection connection, UUID userId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE app_user SET failed_attempts = 0, locked_until = NULL WHERE id = ?")) {
            ps.setObject(1, userId);
            ps.executeUpdate();
        }
    }

    public void updatePassword(Connection connection, UUID userId, PasswordHasher.StoredPassword password)
            throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                UPDATE app_user
                SET password_salt = ?, password_hash = ?, password_memory_kib = ?,
                    password_iterations = ?, password_parallelism = ?,
                    failed_attempts = 0, locked_until = NULL
                WHERE id = ?
                """)) {
            ps.setBytes(1, password.salt());
            ps.setBytes(2, password.hash());
            ps.setInt(3, password.memoryKib());
            ps.setInt(4, password.iterations());
            ps.setInt(5, password.parallelism());
            ps.setObject(6, userId);
            ps.executeUpdate();
        }
    }

    public void storeTotp(Connection connection, UUID userId, byte[] secret) throws SQLException {
        byte[] stored = aes.encrypt(AesGcm.aad("user-totp", userId), secret);
        try (PreparedStatement ps = connection.prepareStatement("""
                UPDATE app_user
                SET totp_secret_ciphertext = ?, totp_confirmed = FALSE
                WHERE id = ?
                """)) {
            ps.setBytes(1, stored);
            ps.setObject(2, userId);
            ps.executeUpdate();
        }
    }

    public void confirmTotp(Connection connection, UUID userId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE app_user SET totp_confirmed = TRUE WHERE id = ? AND totp_secret_ciphertext IS NOT NULL")) {
            ps.setObject(1, userId);
            if (ps.executeUpdate() != 1) {
                throw new SQLException("totp confirmation updated no row");
            }
        }
    }

    public void setDisabled(Connection connection, UUID userId, boolean disabled) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE app_user SET disabled = ? WHERE id = ?")) {
            ps.setBoolean(1, disabled);
            ps.setObject(2, userId);
            ps.executeUpdate();
        }
    }

    public String decryptEmail(UserRow row) {
        return new String(aes.decrypt(AesGcm.aad("user-email", row.id()), row.emailCiphertext()), StandardCharsets.UTF_8);
    }

    public String decryptName(UserRow row) {
        return new String(aes.decrypt(AesGcm.aad("user-name", row.id()), row.nameCiphertext()), StandardCharsets.UTF_8);
    }

    public byte[] decryptTotp(UserRow row) {
        if (row.totpCiphertext() == null) {
            return null;
        }
        return aes.decrypt(AesGcm.aad("user-totp", row.id()), row.totpCiphertext());
    }

    private static UserRow read(ResultSet rs) throws SQLException {
        return new UserRow(
                rs.getObject("id", UUID.class),
                rs.getBytes("email_ciphertext"),
                rs.getBytes("name_ciphertext"),
                rs.getBytes("password_salt"),
                rs.getBytes("password_hash"),
                rs.getInt("password_memory_kib"),
                rs.getInt("password_iterations"),
                rs.getInt("password_parallelism"),
                rs.getInt("failed_attempts"),
                rs.getBytes("totp_secret_ciphertext"),
                rs.getBoolean("totp_confirmed"),
                rs.getBoolean("disabled"),
                rs.getBoolean("locked"));
    }

    public record UserRow(
            UUID id,
            byte[] emailCiphertext,
            byte[] nameCiphertext,
            byte[] passwordSalt,
            byte[] passwordHash,
            int memoryKib,
            int iterations,
            int parallelism,
            int failedAttempts,
            byte[] totpCiphertext,
            boolean totpConfirmed,
            boolean disabled,
            boolean locked) {

        public PasswordHasher.StoredPassword password() {
            return new PasswordHasher.StoredPassword(passwordSalt, passwordHash, memoryKib, iterations, parallelism);
        }

        @Override
        public String toString() {
            return "UserRow[" + id + "]";
        }
    }
}
