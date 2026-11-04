package edu.dacs3203.conftrack.db;

import edu.dacs3203.conftrack.error.AppException;
import java.sql.Connection;
import java.sql.SQLException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class Tx {
    private static final Logger LOG = LoggerFactory.getLogger(Tx.class);

    @FunctionalInterface
    public interface Work<T> {
        T run(Connection connection) throws SQLException;
    }

    private Tx() {
    }

    public static <T> T in(Database database, Work<T> work) {
        try (Connection connection = database.open()) {
            connection.setAutoCommit(false);
            try {
                T result = work.run(connection);
                connection.commit();
                return result;
            } catch (AppException e) {
                rollback(connection);
                throw e;
            } catch (SQLException e) {
                rollback(connection);
                LOG.warn("database error sqlstate={} {}", e.getSQLState(), e.getMessage());
                throw AppException.unavailable();
            } catch (RuntimeException e) {
                rollback(connection);
                LOG.warn("transaction failed: {}", e.getClass().getSimpleName());
                throw e;
            }
        } catch (SQLException e) {
            LOG.warn("database session failed sqlstate={}", e.getSQLState());
            throw AppException.unavailable();
        }
    }

    private static void rollback(Connection connection) {
        try {
            connection.rollback();
        } catch (SQLException e) {
            LOG.warn("rollback failed sqlstate={}", e.getSQLState());
        }
    }

}
