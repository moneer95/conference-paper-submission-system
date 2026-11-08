package edu.dacs3203.conftrack.validation;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import edu.dacs3203.conftrack.crypto.PasswordHasher;
import edu.dacs3203.conftrack.error.AppException;
import org.junit.jupiter.api.Test;

class PolicyTest {
    @Test
    void denylistHasAtLeastThreeThousandEntries() {
        PasswordPolicy policy = PasswordPolicy.load();
        assertTrue(policy.size() >= 3000);
        assertThrows(AppException.class, () -> policy.check("password1234".toCharArray(), "ada@example.com"));
        assertThrows(AppException.class, () -> policy.check("123456789012".toCharArray(), "ada@example.com"));
        assertThrows(AppException.class, () -> policy.check("short-pass".toCharArray(), "ada@example.com"));
        policy.check("lantern-harbour-maple".toCharArray(), "ada.author@conftrack.test");
    }

    @Test
    void passwordRoundTrip() {
        PasswordHasher hasher = new PasswordHasher();
        char[] password = "lantern-harbour-maple".toCharArray();
        PasswordHasher.StoredPassword stored = hasher.hash(password);
        assertTrue(hasher.verify(password, stored));
    }

    @Test
    void pdfAndFilename() {
        assertThrows(AppException.class, () -> PdfCheck.check("Hello".getBytes(), java.util.List.of()));
        assertThrows(AppException.class, () -> Inputs.pdfFileName("paper.pdf;id"));
        assertThrows(AppException.class, () -> Inputs.pdfFileName("../secret.pdf"));
        assertThrows(AppException.class, () -> Inputs.pdfFileName("folder/paper.pdf"));
        Inputs.pdfFileName("access-control.pdf");
        assertThrows(AppException.class, () -> PdfCheck.rejectIdentityInText(
                "Contact Ada Mansour for the draft", PdfCheck.phrases("Ada Mansour", "ada@example.com"), "title"));
    }
}
