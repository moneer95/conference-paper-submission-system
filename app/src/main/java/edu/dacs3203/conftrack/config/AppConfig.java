package edu.dacs3203.conftrack.config;

import java.io.IOException;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

/** Connection settings. The file is created by scripts/setup.sh and is not committed. */
public final class AppConfig {
    private final String dbUrl;
    private final String dbUser;
    private final String dbPassword;
    private final Path keystorePath;
    private final char[] keystorePassword;

    public AppConfig(String dbUrl, String dbUser, String dbPassword, Path keystorePath, char[] keystorePassword) {
        this.dbUrl = dbUrl;
        this.dbUser = dbUser;
        this.dbPassword = dbPassword;
        this.keystorePath = keystorePath;
        this.keystorePassword = keystorePassword.clone();
    }

    public static AppConfig load() {
        String override = System.getenv("CONFTRACK_CONFIG");
        Path path = override == null || override.isBlank()
                ? Path.of("secrets", "local.properties")
                : Path.of(override);
        if (!Files.isRegularFile(path)) {
            throw new IllegalStateException("Missing " + path.toAbsolutePath() + ". Run scripts/setup.sh from the app directory.");
        }
        Properties properties = new Properties();
        try (Reader reader = Files.newBufferedReader(path)) {
            properties.load(reader);
        } catch (IOException e) {
            throw new IllegalStateException("Could not read " + path.toAbsolutePath(), e);
        }
        return new AppConfig(
                required(properties, "db.url"),
                required(properties, "db.user"),
                required(properties, "db.password"),
                Path.of(required(properties, "keystore.path")),
                required(properties, "keystore.password").toCharArray());
    }

    private static String required(Properties properties, String key) {
        String value = properties.getProperty(key);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("Missing config value: " + key);
        }
        return value.trim();
    }

    public String dbUrl() {
        return dbUrl;
    }

    public String dbUser() {
        return dbUser;
    }

    public String dbPassword() {
        return dbPassword;
    }

    public Path keystorePath() {
        return keystorePath;
    }

    public char[] keystorePassword() {
        return keystorePassword.clone();
    }

    @Override
    public String toString() {
        return "AppConfig[redacted]";
    }
}
