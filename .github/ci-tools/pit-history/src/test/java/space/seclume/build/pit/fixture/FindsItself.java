package space.seclume.build.pit.fixture;

import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Finds the directory its own class lies in, and walks from there. */
public final class FindsItself {
    public static boolean nextToMe() throws URISyntaxException {
        Path here = Path.of(FindsItself.class.getResource("FindsItself.class").toURI());
        return Files.exists(here.getParent());
    }
}
