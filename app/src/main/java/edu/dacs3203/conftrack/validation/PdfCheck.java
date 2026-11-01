package edu.dacs3203.conftrack.validation;

import edu.dacs3203.conftrack.config.SecurityPolicy;
import edu.dacs3203.conftrack.error.AppException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;

/** Magic bytes, size, and a plain-text identity scan. SR-14, SR-17. */
public final class PdfCheck {
    private static final byte[] MAGIC = "%PDF-".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] EOF = "%%EOF".getBytes(StandardCharsets.US_ASCII);

    private PdfCheck() {
    }

    public static void check(byte[] pdf, List<String> identityPhrases) {
        if (pdf == null || pdf.length < MAGIC.length + EOF.length) {
            throw AppException.validation("The file is not a PDF.");
        }
        if (pdf.length > SecurityPolicy.PDF_MAX_BYTES) {
            throw AppException.validation("The PDF must be 8 MB or smaller.");
        }
        if (!startsWith(pdf, MAGIC)) {
            throw AppException.validation("The file content is not a PDF.");
        }
        int tail = Math.max(0, pdf.length - 2048);
        if (!contains(pdf, EOF, tail)) {
            throw AppException.validation("The file is not a complete PDF.");
        }
        for (String phrase : identityPhrases) {
            if (phrase == null || phrase.length() < 4) {
                continue;
            }
            if (containsPhrase(pdf, phrase) || containsPhrase(pdf, phrase.toLowerCase(Locale.ROOT))) {
                throw AppException.validation(
                        "The PDF appears to include an author name or email. Remove it for double-blind review.");
            }
        }
    }

    public static void rejectIdentityInText(String text, List<String> phrases, String field) {
        String folded = text.toLowerCase(Locale.ROOT);
        for (String phrase : phrases) {
            if (phrase != null && phrase.length() >= 4 && folded.contains(phrase.toLowerCase(Locale.ROOT))) {
                throw AppException.validation("The " + field + " appears to include an author name or email.");
            }
        }
    }

    public static List<String> phrases(String name, String email) {
        java.util.ArrayList<String> phrases = new java.util.ArrayList<>();
        if (name != null && name.length() >= 4) {
            phrases.add(name);
            for (String token : name.split("\\s+")) {
                if (token.length() >= 4) {
                    phrases.add(token);
                }
            }
        }
        if (email != null && email.length() >= 4) {
            phrases.add(email);
            int at = email.indexOf('@');
            if (at >= 4) {
                phrases.add(email.substring(0, at));
            }
        }
        return List.copyOf(phrases);
    }

    private static boolean containsPhrase(byte[] pdf, String phrase) {
        byte[] utf8 = phrase.getBytes(StandardCharsets.UTF_8);
        byte[] utf16le = encodeUtf16(phrase, true);
        byte[] utf16be = encodeUtf16(phrase, false);
        return contains(pdf, utf8, 0) || contains(pdf, utf16le, 0) || contains(pdf, utf16be, 0);
    }

    private static byte[] encodeUtf16(String phrase, boolean little) {
        byte[] out = new byte[phrase.length() * 2];
        for (int i = 0; i < phrase.length(); i++) {
            char c = phrase.charAt(i);
            if (little) {
                out[i * 2] = (byte) (c & 0xff);
                out[i * 2 + 1] = (byte) ((c >> 8) & 0xff);
            } else {
                out[i * 2] = (byte) ((c >> 8) & 0xff);
                out[i * 2 + 1] = (byte) (c & 0xff);
            }
        }
        return out;
    }

    private static boolean startsWith(byte[] data, byte[] prefix) {
        if (data.length < prefix.length) {
            return false;
        }
        for (int i = 0; i < prefix.length; i++) {
            if (data[i] != prefix[i]) {
                return false;
            }
        }
        return true;
    }

    private static boolean contains(byte[] haystack, byte[] needle, int from) {
        if (needle.length == 0 || haystack.length < needle.length) {
            return false;
        }
        for (int i = from; i <= haystack.length - needle.length; i++) {
            boolean match = true;
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                return true;
            }
        }
        return false;
    }
}
