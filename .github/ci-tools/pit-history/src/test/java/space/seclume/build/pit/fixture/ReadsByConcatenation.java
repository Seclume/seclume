package space.seclume.build.pit.fixture;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Builds the path to a repository file from pieces. */
public final class ReadsByConcatenation {
    public static String read(String directory) throws IOException {
        return Files.readString(Path.of(directory + "/pom.xml"));
    }
}
