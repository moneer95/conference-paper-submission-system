package edu.dacs3203.conftrack;

import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/** The desktop code does not shell out and does not build SQL by concatenation. */
class ArchitectureTest {
    @Test
    void mainSourcesStayOffTheShellAndOffStatement() throws IOException {
        Path root = Path.of("src", "main", "java");
        try (Stream<Path> files = Files.walk(root)) {
            files.filter(path -> path.toString().endsWith(".java")).forEach(path -> {
                String text;
                try {
                    text = Files.readString(path);
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
                assertFalse(text.contains("ProcessBuilder"), path.toString());
                assertFalse(text.contains("Runtime.getRuntime"), path.toString());
                assertFalse(text.contains("createStatement"), path.toString());
                assertFalse(text.contains("ScriptEngine"), path.toString());
                for (String line : text.split("\n")) {
                    String trimmed = line.trim();
                    boolean sql = trimmed.contains("SELECT ") || trimmed.contains("INSERT ")
                            || trimmed.contains("UPDATE ") || trimmed.contains("DELETE ");
                    assertFalse(sql && trimmed.contains("+"), path + " concatenates SQL");
                }
            });
        }
    }
}
