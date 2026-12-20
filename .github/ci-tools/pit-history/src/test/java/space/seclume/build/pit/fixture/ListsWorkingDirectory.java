package space.seclume.build.pit.fixture;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Lists the working directory. */
public final class ListsWorkingDirectory {
    public static long count() throws IOException {
        try (var s = Files.list(Path.of("."))) {
            return s.count();
        }
    }
}
