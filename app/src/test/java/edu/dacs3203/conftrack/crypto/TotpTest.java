package edu.dacs3203.conftrack.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class TotpTest {
    @Test
    void rfc6238Sha1Vector() {
        byte[] secret = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
        assertEquals("287082", Totp.codeAt(secret, 59 / 30));
        assertTrue(Totp.verify(secret, "287082", Instant.ofEpochSecond(59)));
    }
}
