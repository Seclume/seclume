package space.seclume.build.pit.fixture;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Makes the path of a temporary file absolute: no way into the repository. */
public final class AbsoluteTemp {
    public static String where() throws IOException {
        Path p = Files.createTempFile("fixture", ".tmp");
        Files.delete(p);
        return p.toAbsolutePath().toString();
    }
}
