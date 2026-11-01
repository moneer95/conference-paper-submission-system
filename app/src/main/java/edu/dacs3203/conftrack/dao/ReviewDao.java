package edu.dacs3203.conftrack.dao;

import edu.dacs3203.conftrack.crypto.AesGcm;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

public final class ReviewDao {
    private final AesGcm aes;

    public ReviewDao(AesGcm aes) {
        this.aes = aes;
    }

    public void assign(Connection connection, UUID paperId, UUID reviewerId, UUID chairId, OffsetDateTime now)
            throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                INSERT INTO assignment (paper_id, reviewer_id, assigned_by, assigned_at)
                VALUES (?, ?, ?, ?)
                """)) {
            ps.setObject(1, paperId);
            ps.setObject(2, reviewerId);
            ps.setObject(3, chairId);
            ps.setObject(4, now);
            ps.executeUpdate();
        }
    }

    public boolean assigned(Connection connection, UUID paperId, UUID reviewerId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT 1 FROM assignment WHERE paper_id = ? AND reviewer_id = ?")) {
            ps.setObject(1, paperId);
            ps.setObject(2, reviewerId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    public void insertReview(Connection connection, UUID reviewId, UUID paperId, UUID reviewerId, int score,
                             String comment, OffsetDateTime now) throws SQLException {
        byte[] stored = aes.encrypt(AesGcm.aad("review-comment", reviewId), comment.getBytes(StandardCharsets.UTF_8));
        try (PreparedStatement ps = connection.prepareStatement("""
                INSERT INTO review (id, paper_id, reviewer_id, score, comment_ciphertext, submitted_at, locked)
                VALUES (?, ?, ?, ?, ?, ?, FALSE)
                """)) {
            ps.setObject(1, reviewId);
            ps.setObject(2, paperId);
            ps.setObject(3, reviewerId);
            ps.setInt(4, score);
            ps.setBytes(5, stored);
            ps.setObject(6, now);
            ps.executeUpdate();
        }
    }

    public boolean hasReview(Connection connection, UUID paperId, UUID reviewerId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT 1 FROM review WHERE paper_id = ? AND reviewer_id = ?")) {
            ps.setObject(1, paperId);
            ps.setObject(2, reviewerId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    public void lock(Connection connection, UUID paperId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE review SET locked = TRUE WHERE paper_id = ?")) {
            ps.setObject(1, paperId);
            ps.executeUpdate();
        }
    }

    public void insertLetter(Connection connection, UUID letterId, UUID paperId, String body, OffsetDateTime now)
            throws SQLException {
        byte[] stored = aes.encrypt(AesGcm.aad("letter-body", letterId), body.getBytes(StandardCharsets.UTF_8));
        try (PreparedStatement ps = connection.prepareStatement("""
                INSERT INTO notification_letter (id, paper_id, body_ciphertext, created_at)
                VALUES (?, ?, ?, ?)
                """)) {
            ps.setObject(1, letterId);
            ps.setObject(2, paperId);
            ps.setBytes(3, stored);
            ps.setObject(4, now);
            ps.executeUpdate();
        }
    }

    public String letterForAuthor(Connection connection, UUID paperId, UUID userId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT n.id, n.body_ciphertext
                FROM notification_letter n
                JOIN paper_author pa ON pa.paper_id = n.paper_id
                WHERE n.paper_id = ? AND pa.user_id = ?
                """)) {
            ps.setObject(1, paperId);
            ps.setObject(2, userId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                UUID id = rs.getObject("id", UUID.class);
                return new String(aes.decrypt(AesGcm.aad("letter-body", id), rs.getBytes("body_ciphertext")),
                        StandardCharsets.UTF_8);
            }
        }
    }

    /** Author view: score and comment only. The reviewer id is not selected. SR-14. */
    public List<BlindRow> commentsForAuthor(Connection connection, UUID paperId, UUID userId) throws SQLException {
        List<BlindRow> rows = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT r.id, r.score, r.comment_ciphertext
                FROM review r
                JOIN paper_author pa ON pa.paper_id = r.paper_id
                WHERE r.paper_id = ? AND pa.user_id = ?
                ORDER BY r.submitted_at, r.id
                """)) {
            ps.setObject(1, paperId);
            ps.setObject(2, userId);
            try (ResultSet rs = ps.executeQuery()) {
                int n = 1;
                while (rs.next()) {
                    UUID id = rs.getObject("id", UUID.class);
                    String comment = new String(
                            aes.decrypt(AesGcm.aad("review-comment", id), rs.getBytes("comment_ciphertext")),
                            StandardCharsets.UTF_8);
                    rows.add(new BlindRow("Reviewer " + n, rs.getInt("score"), comment));
                    n++;
                }
            }
        }
        return rows;
    }

    public record BlindRow(String label, int score, String comment) {
    }
}
