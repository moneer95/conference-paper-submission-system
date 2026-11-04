package edu.dacs3203.conftrack.crypto;

import edu.dacs3203.conftrack.config.SecurityPolicy;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/** Argon2id with a fresh salt for every password. SR-01. */
public final class PasswordHasher {
    public static final int SALT_LEN = 16;
    public static final int HASH_LEN = 32;
    private final SecureRandom random = new SecureRandom();

    public StoredPassword hash(char[] password) {
        byte[] salt = new byte[SALT_LEN];
        random.nextBytes(salt);
        byte[] hash = argon2(password, salt, SecurityPolicy.ARGON2_MEMORY_KIB,
                SecurityPolicy.ARGON2_ITERATIONS, SecurityPolicy.ARGON2_PARALLELISM);
        return new StoredPassword(salt, hash, SecurityPolicy.ARGON2_MEMORY_KIB,
                SecurityPolicy.ARGON2_ITERATIONS, SecurityPolicy.ARGON2_PARALLELISM);
    }

    public boolean verify(char[] password, StoredPassword stored) {
        byte[] actual = argon2(password, stored.salt(), stored.memoryKib(),
                stored.iterations(), stored.parallelism());
        boolean matches = MessageDigest.isEqual(actual, stored.hash());
        Digests.wipe(actual);
        return matches;
    }

    private static byte[] argon2(char[] password, byte[] salt, int memoryKib, int iterations, int parallelism) {
        byte[] pw = Digests.utf8(password);
        try {
            Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                    .withSalt(salt)
                    .withMemoryAsKB(memoryKib)
                    .withIterations(iterations)
                    .withParallelism(parallelism)
                    .build();
            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(params);
            byte[] out = new byte[HASH_LEN];
            generator.generateBytes(pw, out);
            return out;
        } finally {
            Digests.wipe(pw);
        }
    }

    public record StoredPassword(byte[] salt, byte[] hash, int memoryKib, int iterations, int parallelism) {
        public StoredPassword {
            salt = salt.clone();
            hash = hash.clone();
        }

        @Override
        public String toString() {
            return "StoredPassword[redacted]";
        }
    }

    /** Used only so an unknown email still pays the Argon2 cost. */
    public void burn(char[] password) {
        StoredPassword discarded = hash(password);
        Digests.wipe(discarded.salt());
        Digests.wipe(discarded.hash());
    }

    public static void wipe(char[] password) {
        Digests.wipe(password);
    }

    public static byte[] copy(byte[] value) {
        return Arrays.copyOf(value, value.length);
    }
}
