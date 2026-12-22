package space.seclume.build.pit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RunInputsTest {

    /**
     * Off a URLClassLoader - the JDK's application class loader is none since
     * JDK 9 - the jars come from the class path; it threw before.
     */
    @Test
    void withoutAUrlClassLoaderTheClassPathNamesTheJars(@TempDir Path dir) throws Exception {
        Path jar = Files.write(dir.resolve("pitest.jar"), new byte[] {'P', 'K'});
        ClassLoader plain = new ClassLoader(null) { };
        assertEquals(List.of(jar), List.copyOf(RunInputs.toolJars(plain,
                jar + File.pathSeparator + dir.resolve("missing.jar") + File.pathSeparator)));
        assertThrows(IllegalStateException.class, () -> RunInputs.toolJars(plain, ""));
    }
}
