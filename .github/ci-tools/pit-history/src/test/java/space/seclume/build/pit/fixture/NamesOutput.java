package space.seclume.build.pit.fixture;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Works with files and has literals that are no repository path on Linux. */
public final class NamesOutput {
    public static boolean any() throws IOException {
        return Files.exists(Path.of("target")) || Files.exists(Path.of("POM.XML")) || "...".isEmpty();
    }
}
