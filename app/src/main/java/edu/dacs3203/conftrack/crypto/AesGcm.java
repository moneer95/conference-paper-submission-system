package edu.dacs3203.conftrack.crypto;

import edu.dacs3203.conftrack.error.AppException;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** AES-256-GCM. The version byte lets a later key be introduced without mixing blobs. SR-10. */
public final class AesGcm {
    private static final Logger LOG = LoggerFactory.getLogger(AesGcm.class);
    private static final int IV_LEN = 12;
    private static final int TAG_BITS = 128;
    private final SecureRandom random = new SecureRandom();
    private final SecretKey key;

    public AesGcm(SecretKey key) {
        this.key = key;
    }

    public byte[] encrypt(byte[] aad, byte[] plaintext) {
        try {
            byte[] iv = new byte[IV_LEN];
            random.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad);
            byte[] body = cipher.doFinal(plaintext);
            byte[] out = new byte[1 + IV_LEN + body.length];
            out[0] = 1;
            System.arraycopy(iv, 0, out, 1, IV_LEN);
            System.arraycopy(body, 0, out, 1 + IV_LEN, body.length);
            Digests.wipe(body);
            return out;
        } catch (GeneralSecurityException e) {
            LOG.warn("encryption failed");
            throw AppException.unavailable();
        }
    }

    public byte[] decrypt(byte[] aad, byte[] stored) {
        try {
            if (stored == null || stored.length < 1 + IV_LEN + (TAG_BITS / 8) || stored[0] != 1) {
                LOG.warn("ciphertext rejected");
                throw AppException.unavailable();
            }
            byte[] iv = Arrays.copyOfRange(stored, 1, 1 + IV_LEN);
            byte[] body = Arrays.copyOfRange(stored, 1 + IV_LEN, stored.length);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad);
            return cipher.doFinal(body);
        } catch (AppException e) {
            throw e;
        } catch (Exception e) {
            LOG.warn("decryption failed");
            throw AppException.unavailable();
        }
    }

    public static byte[] aad(String field, java.util.UUID id) {
        return (field + ":" + id).getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }
}
