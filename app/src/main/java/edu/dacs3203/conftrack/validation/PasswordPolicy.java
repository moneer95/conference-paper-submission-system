package edu.dacs3203.conftrack.validation;

import edu.dacs3203.conftrack.config.SecurityPolicy;
import edu.dacs3203.conftrack.error.AppException;
import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Length floor plus a denylist. There is no rule that demands a symbol or a digit:
 * ASVS 5.0.0 V6.2.5 forbids those composition rules. SR-01.
 */
public final class PasswordPolicy {
    private final Set<String> denied;

    public PasswordPolicy(Set<String> denied) {
        this.denied = Set.copyOf(denied);
    }

    public static PasswordPolicy load() {
        Set<String> denied = new HashSet<>();
        InputStream in = PasswordPolicy.class.getResourceAsStream("/common-passwords.txt");
        if (in == null) {
            throw new IllegalStateException("common-passwords.txt is missing from the build");
        }
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String value = line.trim();
                if (!value.isEmpty() && !value.startsWith("#")) {
                    denied.add(value.toLowerCase(Locale.ROOT));
                }
            }
        } catch (Exception e) {
            throw new IllegalStateException("common-passwords.txt could not be read", e);
        }
        if (denied.size() < 3000) {
            throw new IllegalStateException("the common-password list has fewer than 3000 entries");
        }
        return new PasswordPolicy(denied);
    }

    public void check(char[] password, String email) {
        if (password == null || password.length < SecurityPolicy.MIN_PASSWORD_LENGTH) {
            throw AppException.validation(
                    "Use at least " + SecurityPolicy.MIN_PASSWORD_LENGTH + " characters.");
        }
        if (password.length > SecurityPolicy.MAX_PASSWORD_LENGTH) {
            throw AppException.validation("That password is too long.");
        }
        String exact = new String(password);
        String folded = exact.toLowerCase(Locale.ROOT);
        if (denied.contains(folded)) {
            throw AppException.validation("That password is too common. Choose another.");
        }
        String local = email.substring(0, email.indexOf('@')).toLowerCase(Locale.ROOT);
        if (folded.equals(email.toLowerCase(Locale.ROOT)) || (local.length() >= 4 && folded.equals(local))) {
            throw AppException.validation("Do not use your email address as the password.");
        }
    }

    public int size() {
        return denied.size();
    }
}
