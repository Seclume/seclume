package space.seclume.build.pit.fixture;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Works with files, but only one it makes itself. */
public final class TempOnly {
    public static long size() throws IOException {
        Path p = Files.createTempFile("fixture", ".tmp");
        try {
            Files.writeString(p, "x");
            return Files.size(p);
        } finally {
            Files.delete(p);
        }
    }
}
