package space.seclume.build.pit.fixture;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Reads a file of the repository by a literal path. */
public final class ReadsPom {
    public static String read() throws IOException {
        return Files.readString(Path.of("pom.xml"));
    }
}
