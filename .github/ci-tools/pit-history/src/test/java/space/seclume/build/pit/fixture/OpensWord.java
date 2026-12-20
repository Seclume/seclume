package space.seclume.build.pit.fixture;

import java.nio.file.Files;
import java.nio.file.Path;

/** Hands a single word to a call that makes a path: then it is one. */
public final class OpensWord {
    public static boolean sources() {
        return Files.isDirectory(Path.of("src"));
    }
}
