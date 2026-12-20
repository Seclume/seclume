package space.seclume.build.pit.fixture;

import java.nio.file.Path;

/** Starts from the working directory. */
public final class ReadsWorkingDirectory {
    public static Path here(String name) {
        return Path.of("").resolve(name);
    }
}
