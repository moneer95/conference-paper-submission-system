package edu.dacs3203.conftrack.db;

import edu.dacs3203.conftrack.config.AppConfig;
import edu.dacs3203.conftrack.error.AppException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Properties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class Database {
    private static final Logger LOG = LoggerFactory.getLogger(Database.class);
    private final AppConfig config;

    public Database(AppConfig config) {
        this.config = config;
    }

    public Connection open() {
        try {
            Properties properties = new Properties();
            properties.setProperty("user", config.dbUser());
            properties.setProperty("password", config.dbPassword());
            properties.setProperty("ApplicationName", "ConfTrack");
            properties.setProperty("options", "-c statement_timeout=8000");
            return DriverManager.getConnection(config.dbUrl(), properties);
        } catch (SQLException e) {
            LOG.warn("database connection failed sqlstate={}", e.getSQLState());
            throw AppException.unavailable();
        }
    }
}
