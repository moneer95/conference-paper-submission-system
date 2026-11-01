package edu.dacs3203.conftrack.dao;

import edu.dacs3203.conftrack.crypto.AesGcm;
import edu.dacs3203.conftrack.error.AppException;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

public final class PaperDao {
    private final AesGcm aes;

    public PaperDao(AesGcm aes) {
        this.aes = aes;
    }

    /**
     * Reads the deadline and the database clock. A share lock is not taken:
     * PostgreSQL requires UPDATE for FOR SHARE, and this role cannot change the deadline. SR-16.
     */
    public Deadline lockDeadline(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT submission_deadline, clock_timestamp() AS now
                FROM conference
                WHERE id = 1
                """)) {
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    throw AppException.unavailable();
                }
                return new Deadline(
                        rs.getObject("submission_deadline", OffsetDateTime.class),
                        rs.getObject("now", OffsetDateTime.class));
            }
        }
    }

    public void insert(Connection connection, UUID id, String track, String title, String abstractText,
                       String filename, byte[] pdf, OffsetDateTime now) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                INSERT INTO paper (
                    id, track, title_ciphertext, abstract_ciphertext, filename_ciphertext, pdf_ciphertext,
                    status, submitted_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 'SUBMITTED', ?, ?)
                """)) {
            ps.setObject(1, id);
            ps.setString(2, track);
            ps.setBytes(3, aes.encrypt(AesGcm.aad("paper-title", id), title.getBytes(StandardCharsets.UTF_8)));
            ps.setBytes(4, aes.encrypt(AesGcm.aad("paper-abstract", id), abstractText.getBytes(StandardCharsets.UTF_8)));
            ps.setBytes(5, aes.encrypt(AesGcm.aad("paper-filename", id), filename.getBytes(StandardCharsets.UTF_8)));
            ps.setBytes(6, aes.encrypt(AesGcm.aad("paper-pdf", id), pdf));
            ps.setObject(7, now);
            ps.setObject(8, now);
            ps.executeUpdate();
        }
    }

    public void addAuthor(Connection connection, UUID paperId, UUID userId, boolean corresponding) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT INTO paper_author (paper_id, user_id, corresponding) VALUES (?, ?, ?)")) {
            ps.setObject(1, paperId);
            ps.setObject(2, userId);
            ps.setBoolean(3, corresponding);
            ps.executeUpdate();
        }
    }

    public PaperHead lock(Connection connection, UUID paperId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT id, track, status, decision, title_ciphertext
                FROM paper
                WHERE id = ?
                FOR UPDATE
                """)) {
            ps.setObject(1, paperId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                UUID id = rs.getObject("id", UUID.class);
                return new PaperHead(
                        id,
                        rs.getString("track"),
                        rs.getString("status"),
                        rs.getString("decision"),
                        decrypt(id, "paper-title", rs.getBytes("title_ciphertext")));
            }
        }
    }

    public boolean isAuthor(Connection connection, UUID paperId, UUID userId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT 1 FROM paper_author WHERE paper_id = ? AND user_id = ?")) {
            ps.setObject(1, paperId);
            ps.setObject(2, userId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    public List<UUID> authorIds(Connection connection, UUID paperId) throws SQLException {
        List<UUID> ids = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT user_id FROM paper_author WHERE paper_id = ? ORDER BY corresponding DESC, user_id")) {
            ps.setObject(1, paperId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    ids.add(rs.getObject(1, UUID.class));
                }
            }
        }
        return ids;
    }

    public int updateContent(Connection connection, UUID paperId, UUID userId, String title, String abstractText,
                             String filename, byte[] pdf, OffsetDateTime now) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                UPDATE paper
                SET title_ciphertext = ?, abstract_ciphertext = ?, filename_ciphertext = ?,
                    pdf_ciphertext = ?, updated_at = ?
                WHERE id = ?
                  AND status <> 'DECIDED'
                  AND EXISTS (
                      SELECT 1 FROM conference
                      WHERE id = 1 AND clock_timestamp() <= submission_deadline)
                  AND EXISTS (
                      SELECT 1 FROM paper_author
                      WHERE paper_id = paper.id AND user_id = ?)
                """)) {
            ps.setBytes(1, aes.encrypt(AesGcm.aad("paper-title", paperId), title.getBytes(StandardCharsets.UTF_8)));
            ps.setBytes(2, aes.encrypt(AesGcm.aad("paper-abstract", paperId), abstractText.getBytes(StandardCharsets.UTF_8)));
            ps.setBytes(3, aes.encrypt(AesGcm.aad("paper-filename", paperId), filename.getBytes(StandardCharsets.UTF_8)));
            ps.setBytes(4, aes.encrypt(AesGcm.aad("paper-pdf", paperId), pdf));
            ps.setObject(5, now);
            ps.setObject(6, paperId);
            ps.setObject(7, userId);
            return ps.executeUpdate();
        }
    }

    public void markUnderReview(Connection connection, UUID paperId, OffsetDateTime now) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                UPDATE paper SET status = 'UNDER_REVIEW', updated_at = ?
                WHERE id = ? AND status = 'SUBMITTED'
                """)) {
            ps.setObject(1, now);
            ps.setObject(2, paperId);
            ps.executeUpdate();
        }
    }

    public int decide(Connection connection, UUID paperId, String decision, UUID chairId, OffsetDateTime now)
            throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                UPDATE paper
                SET status = 'DECIDED', decision = ?, decided_at = ?, decided_by = ?
                WHERE id = ? AND status <> 'DECIDED'
                """)) {
            ps.setString(1, decision);
            ps.setObject(2, now);
            ps.setObject(3, chairId);
            ps.setObject(4, paperId);
            return ps.executeUpdate();
        }
    }

    public List<AuthorRow> listForAuthor(Connection connection, UUID userId) throws SQLException {
        List<AuthorRow> rows = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT p.id, p.track, p.title_ciphertext, p.filename_ciphertext, p.status, p.decision
                FROM paper p
                JOIN paper_author pa ON pa.paper_id = p.id
                WHERE pa.user_id = ?
                ORDER BY p.submitted_at DESC
                """)) {
            ps.setObject(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    UUID id = rs.getObject("id", UUID.class);
                    rows.add(new AuthorRow(
                            id,
                            rs.getString("track"),
                            decrypt(id, "paper-title", rs.getBytes("title_ciphertext")),
                            decrypt(id, "paper-filename", rs.getBytes("filename_ciphertext")),
                            rs.getString("status"),
                            rs.getString("decision")));
                }
            }
        }
        return rows;
    }

    public byte[] pdfForAuthor(Connection connection, UUID paperId, UUID userId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT p.id, p.pdf_ciphertext
                FROM paper p
                JOIN paper_author pa ON pa.paper_id = p.id
                WHERE p.id = ? AND pa.user_id = ?
                """)) {
            ps.setObject(1, paperId);
            ps.setObject(2, userId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                UUID id = rs.getObject("id", UUID.class);
                return aes.decrypt(AesGcm.aad("paper-pdf", id), rs.getBytes("pdf_ciphertext"));
            }
        }
    }

    public List<ReviewerRow> listForReviewer(Connection connection, UUID reviewerId) throws SQLException {
        List<ReviewerRow> rows = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT p.id, p.track, p.title_ciphertext, p.abstract_ciphertext, p.status,
                       EXISTS (
                           SELECT 1 FROM review r
                           WHERE r.paper_id = p.id AND r.reviewer_id = a.reviewer_id) AS reviewed
                FROM paper p
                JOIN assignment a ON a.paper_id = p.id
                WHERE a.reviewer_id = ?
                ORDER BY p.submitted_at
                """)) {
            ps.setObject(1, reviewerId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    UUID id = rs.getObject("id", UUID.class);
                    rows.add(new ReviewerRow(
                            id,
                            rs.getString("track"),
                            decrypt(id, "paper-title", rs.getBytes("title_ciphertext")),
                            decrypt(id, "paper-abstract", rs.getBytes("abstract_ciphertext")),
                            rs.getString("status"),
                            rs.getBoolean("reviewed")));
                }
            }
        }
        return rows;
    }

    public byte[] pdfForReviewer(Connection connection, UUID paperId, UUID reviewerId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT p.id, p.pdf_ciphertext
                FROM paper p
                JOIN assignment a ON a.paper_id = p.id
                WHERE p.id = ? AND a.reviewer_id = ?
                """)) {
            ps.setObject(1, paperId);
            ps.setObject(2, reviewerId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                return aes.decrypt(AesGcm.aad("paper-pdf", rs.getObject("id", UUID.class)), rs.getBytes("pdf_ciphertext"));
            }
        }
    }

    public List<ChairRow> listForChair(Connection connection) throws SQLException {
        List<ChairRow> rows = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement("""
                SELECT id, track, title_ciphertext, status, decision
                FROM paper
                ORDER BY submitted_at DESC
                """);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                UUID id = rs.getObject("id", UUID.class);
                rows.add(new ChairRow(
                        id,
                        rs.getString("track"),
                        decrypt(id, "paper-title", rs.getBytes("title_ciphertext")),
                        rs.getString("status"),
                        rs.getString("decision")));
            }
        }
        return rows;
    }

    public int count(Connection connection) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("SELECT COUNT(*) FROM paper");
             ResultSet rs = ps.executeQuery()) {
            rs.next();
            return rs.getInt(1);
        }
    }

    private String decrypt(UUID id, String field, byte[] ciphertext) {
        return new String(aes.decrypt(AesGcm.aad(field, id), ciphertext), StandardCharsets.UTF_8);
    }

    public record Deadline(OffsetDateTime deadline, OffsetDateTime now) {
        public boolean open() {
            return !now.isAfter(deadline);
        }
    }

    public record PaperHead(UUID id, String track, String status, String decision, String title) {
    }

    public record AuthorRow(UUID id, String track, String title, String filename, String status, String decision) {
    }

    public record ReviewerRow(UUID id, String track, String title, String abstractText, String status, boolean reviewed) {
    }

    public record ChairRow(UUID id, String track, String title, String status, String decision) {
    }
}
