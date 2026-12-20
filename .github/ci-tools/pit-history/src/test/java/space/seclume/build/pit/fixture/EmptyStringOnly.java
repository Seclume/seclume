package space.seclume.build.pit.fixture;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Works with files it is given, and has "" as a value, not as a path. */
public final class EmptyStringOnly {
    public static String read(Path file) throws IOException {
        String text = Files.readString(file);
        return text.isBlank() ? "" : text.strip();
    }
}
