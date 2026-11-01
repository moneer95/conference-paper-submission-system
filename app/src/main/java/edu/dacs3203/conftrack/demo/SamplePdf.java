package edu.dacs3203.conftrack.demo;

import java.nio.charset.StandardCharsets;

/** A small PDF-shaped payload. The checker looks at the magic bytes, the trailer, and the raw text. */
public final class SamplePdf {
    private SamplePdf() {
    }

    public static byte[] text(String sentence) {
        String body = "%PDF-1.1\n% " + sentence + "\ntrailer<<>>\n%%EOF\n";
        return body.getBytes(StandardCharsets.UTF_8);
    }
}
