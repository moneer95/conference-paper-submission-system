package edu.dacs3203.conftrack.crypto;

import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * TOTP from RFC 6238, HMAC-SHA1, 30-second step, 6 digits, built on javax.crypto.Mac. SR-03.
 */
public final class Totp {
    public static final int STEP_SECONDS = 30;
    public static final int DIGITS = 6;
    private static final char[] BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".toCharArray();
    private static final SecureRandom RANDOM = new SecureRandom();

    private Totp() {
    }

    public static byte[] randomSecret() {
        byte[] secret = new byte[20];
        RANDOM.nextBytes(secret);
        return secret;
    }

    public static boolean verify(byte[] secret, String code, Instant now) {
        if (code == null || code.length() != DIGITS) {
            return false;
        }
        for (int i = 0; i < code.length(); i++) {
            if (code.charAt(i) < '0' || code.charAt(i) > '9') {
                return false;
            }
        }
        long counter = now.getEpochSecond() / STEP_SECONDS;
        byte[] presented = code.getBytes(StandardCharsets.US_ASCII);
        try {
            for (long delta = -1; delta <= 1; delta++) {
                byte[] expected = codeAt(secret, counter + delta).getBytes(StandardCharsets.US_ASCII);
                if (MessageDigest.isEqual(presented, expected)) {
                    return true;
                }
            }
            return false;
        } finally {
            Digests.wipe(presented);
        }
    }

    public static String currentCode(byte[] secret, Instant now) {
        return codeAt(secret, now.getEpochSecond() / STEP_SECONDS);
    }

    public static String codeAt(byte[] secret, long counter) {
        try {
            byte[] message = ByteBuffer.allocate(8).putLong(counter).array();
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(secret, "HmacSHA1"));
            byte[] hash = mac.doFinal(message);
            int offset = hash[hash.length - 1] & 0x0f;
            int binary = ((hash[offset] & 0x7f) << 24)
                    | ((hash[offset + 1] & 0xff) << 16)
                    | ((hash[offset + 2] & 0xff) << 8)
                    | (hash[offset + 3] & 0xff);
            int otp = binary % 1_000_000;
            return String.format("%06d", otp);
        } catch (Exception e) {
            throw new IllegalStateException("TOTP could not be computed", e);
        }
    }

    public static String base32(byte[] data) {
        StringBuilder out = new StringBuilder();
        int buffer = 0;
        int bits = 0;
        for (byte value : data) {
            buffer = (buffer << 8) | (value & 0xff);
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                out.append(BASE32[(buffer >> bits) & 31]);
            }
        }
        if (bits > 0) {
            out.append(BASE32[(buffer << (5 - bits)) & 31]);
        }
        return out.toString();
    }

    public static String otpauthUri(String email, byte[] secret) {
        String account = URLEncoder.encode(email, StandardCharsets.UTF_8);
        return "otpauth://totp/ConfTrack:" + account
                + "?secret=" + base32(secret)
                + "&issuer=ConfTrack&algorithm=SHA1&digits=6&period=30";
    }
}
