package edu.dacs3203.conftrack.dao;

import edu.dacs3203.conftrack.crypto.Digests;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.UUID;
import javax.crypto.SecretKey;

public final class AuditDao {
    private static final long LOCK_KEY = 3_203_2026L;
    private final SecretKey hmac;

    public AuditDao(SecretKey hmac) {
        this.hmac = hmac;
    }

    public void append(Connection connection, UUID actor, String event, String outcome,
                       String targetType, String targetId, String detail) throws SQLException {
        String safeDetail = detail == null ? "" : detail;
        if (safeDetail.length() > 400) {
            safeDetail = safeDetail.substring(0, 400);
        }
        try (PreparedStatement lock = connection.prepareStatement("SELECT pg_advisory_xact_lock(?)")) {
            lock.setLong(1, LOCK_KEY);
            lock.execute();
        }
        byte[] previous;
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT row_mac FROM audit_log ORDER BY id DESC LIMIT 1")) {
            try (ResultSet rs = ps.executeQuery()) {
                previous = rs.next() ? rs.getBytes(1) : new byte[32];
            }
        }
        OffsetDateTime now;
        try (PreparedStatement ps = connection.prepareStatement("SELECT clock_timestamp()")) {
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                now = rs.getObject(1, OffsetDateTime.class);
            }
        }
        String atText = now.toInstant().toString();
        byte[] mac = Digests.hmacSha256(hmac, canonical(previous, atText, actor, event, outcome, targetType, targetId, safeDetail));
        try (PreparedStatement ps = connection.prepareStatement("""
                INSERT INTO audit_log (
                    prev_mac, row_mac, occurred_at, at_text, actor_id, event_type, outcome,
                    target_type, target_id, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """)) {
            ps.setBytes(1, previous);
            ps.setBytes(2, mac);
            ps.setObject(3, now);
            ps.setString(4, atText);
            if (actor == null) {
                ps.setObject(5, null);
            } else {
                ps.setObject(5, actor);
            }
            ps.setString(6, event);
            ps.setString(7, outcome);
            ps.setString(8, targetType);
            ps.setString(9, targetId);
            ps.setString(10, safeDetail);
            ps.executeUpdate();
        }
    }

    public boolean verify(Connection connection) throws SQLException {
        byte[] previous = new byte[32];
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT prev_mac, row_mac, at_text, actor_id, event_type, outcome, target_type, target_id, detail
                FROM audit_log
                ORDER BY id
                """)) {
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    byte[] prev = rs.getBytes("prev_mac");
                    byte[] mac = rs.getBytes("row_mac");
                    if (!MessageDigest.isEqual(previous, prev)) {
                        return false;
                    }
                    UUID actor = rs.getObject("actor_id", UUID.class);
                    byte[] expected = Digests.hmacSha256(hmac, canonical(
                            prev,
                            rs.getString("at_text"),
                            actor,
                            rs.getString("event_type"),
                            rs.getString("outcome"),
                            rs.getString("target_type"),
                            rs.getString("target_id"),
                            rs.getString("detail")));
                    if (!MessageDigest.isEqual(expected, mac)) {
                        return false;
                    }
                    previous = mac;
                }
            }
        }
        return true;
    }

    public int count(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("SELECT COUNT(*) FROM audit_log");
             ResultSet rs = ps.executeQuery()) {
            rs.next();
            return rs.getInt(1);
        }
    }

    static byte[] canonical(byte[] previous, String atText, UUID actor, String event, String outcome,
                            String targetType, String targetId, String detail) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        put(out, previous);
        put(out, bytes(atText));
        put(out, actor == null ? new byte[0] : actor.toString().getBytes(StandardCharsets.UTF_8));
        put(out, bytes(event));
        put(out, bytes(outcome));
        put(out, bytes(targetType));
        put(out, bytes(targetId));
        put(out, bytes(detail));
        return out.toByteArray();
    }

    private static byte[] bytes(String value) {
        return (value == null ? "" : value).getBytes(StandardCharsets.UTF_8);
    }

    private static void put(ByteArrayOutputStream out, byte[] data) {
        out.write((data.length >> 8) & 0xff);
        out.write(data.length & 0xff);
        out.writeBytes(data);
    }
}
