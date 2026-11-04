package edu.dacs3203.conftrack.crypto;

import edu.dacs3203.conftrack.config.AppConfig;
import edu.dacs3203.conftrack.error.AppException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.SecureRandom;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Keys live in a PKCS12 file outside the database and the repository.
 * conftrack-aes encrypts confidential fields. conftrack-hmac is random key
 * material used only as an HMAC-SHA256 key (email lookup and the audit chain). SR-10, SR-11.
 */
public final class KeyRing {
    private static final Logger LOG = LoggerFactory.getLogger(KeyRing.class);
    private static final String AES_ALIAS = "conftrack-aes";
    private static final String HMAC_ALIAS = "conftrack-hmac";
    private final SecretKey aes;
    private final SecretKey hmac;

    private KeyRing(SecretKey aes, SecretKey hmac) {
        this.aes = aes;
        this.hmac = hmac;
    }

    public SecretKey aes() {
        return aes;
    }

    public SecretKey hmac() {
        return hmac;
    }

    public static KeyRing open(AppConfig config) {
        try {
            KeyStore store = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(config.keystorePath())) {
                store.load(in, config.keystorePassword());
            }
            SecretKey aesKey = (SecretKey) store.getKey(AES_ALIAS, config.keystorePassword());
            SecretKey hmacCarrier = (SecretKey) store.getKey(HMAC_ALIAS, config.keystorePassword());
            if (aesKey == null || hmacCarrier == null) {
                LOG.warn("keystore is missing a key entry");
                throw AppException.unavailable();
            }
            SecretKey hmac = new SecretKeySpec(hmacCarrier.getEncoded(), "HmacSHA256");
            return new KeyRing(aesKey, hmac);
        } catch (AppException e) {
            throw e;
        } catch (Exception e) {
            LOG.warn("keystore could not be opened: {}", e.getClass().getSimpleName());
            throw AppException.unavailable();
        }
    }

    public static void createIfAbsent(AppConfig config) {
        Path path = config.keystorePath();
        if (Files.exists(path)) {
            return;
        }
        try {
            Path parent = path.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            KeyGenerator aesGen = KeyGenerator.getInstance("AES");
            aesGen.init(256, new SecureRandom());
            KeyGenerator hmacGen = KeyGenerator.getInstance("AES");
            hmacGen.init(256, new SecureRandom());
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, config.keystorePassword());
            store.setKeyEntry(AES_ALIAS, aesGen.generateKey(), config.keystorePassword(), null);
            store.setKeyEntry(HMAC_ALIAS, hmacGen.generateKey(), config.keystorePassword(), null);
            try (OutputStream out = Files.newOutputStream(path)) {
                store.store(out, config.keystorePassword());
            }
        } catch (Exception e) {
            LOG.warn("keystore could not be created: {}", e.getClass().getSimpleName());
            throw AppException.unavailable();
        }
    }
}
