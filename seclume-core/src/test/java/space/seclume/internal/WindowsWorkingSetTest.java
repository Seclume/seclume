package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

/** Exercise VirtualLock in disposable JVMs. The test runner keeps its own limits. */
@EnabledOnOs(OS.WINDOWS)
@Timeout(120)
class WindowsWorkingSetTest {
    @TempDir
    Path temporary;

    @Test
    void onlyAnExplicitIncreaseCanRescueTheQuotaFailure() throws Exception {
        String baseline = child("default");
        Assumptions.assumeTrue(baseline.contains("VirtualLock error 1453"),
                "requires the usual small Windows working set. " + baseline);
        assertTrue(baseline.contains("working set quota"), baseline);
        String invalid = child("9223372036854775807");
        assertTrue(invalid.contains("invalid seclume.mlock.windowsMinKiB"), invalid);
        String smaller = child("1");
        assertTrue(smaller.contains("between the current minimum and maximum"), smaller);
        String above = child("2147483648");
        assertTrue(above.contains("between the current minimum and maximum"), above);
        String adjusted = child("1024");
        Assumptions.assumeFalse(adjusted.contains("SetProcessWorkingSetSizeEx error 1314")
                        || adjusted.contains("between the current minimum and maximum"),
                "the account or the process limits do not allow this minimum. " + adjusted);
        assertTrue(adjusted.contains("locked twice"), adjusted);
    }

    private String child(String setting) throws Exception {
        List<String> args = new ArrayList<>(List.of(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "--enable-native-access=ALL-UNNAMED", "-Dseclume.mlock.required=true"));
        if (!setting.equals("default")) {
            args.add("-Dseclume.mlock.windowsMinKiB=" + setting);
        }
        args.addAll(List.of("-cp", System.getProperty("surefire.test.class.path",
                System.getProperty("java.class.path")), WindowsWorkingSetTest.class.getName()));
        Path log = temporary.resolve(setting + ".log");
        Process child = new ProcessBuilder(args).redirectErrorStream(true).redirectOutput(log.toFile()).start();
        try {
            assertTrue(child.waitFor(20, TimeUnit.SECONDS));
            String result = Files.readString(log);
            assertEquals(0, child.exitValue(), result);
            return result;
        } finally {
            child.destroyForcibly();
        }
    }

    public static void main(String[] args) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment block = arena.allocate(512 * 1024, MemoryLock.pageSize());
            for (int i = 0; i < 2; i++) {
                boolean pinned;
                try {
                    pinned = MemoryLock.lock(block);
                } catch (IllegalStateException refused) {
                    // A refusal leaves nothing counted, so there is nothing to unlock.
                    assertEquals(0, MemoryLock.pagesInUse());
                    assertEquals(0, i, "the second lock lost the raised limit");
                    System.out.println(refused.getMessage());
                    return;
                }
                try {
                    assertTrue(pinned, "required mode returned an unpinned block");
                    assertEquals(block.byteSize() / MemoryLock.pageSize(), MemoryLock.pagesInUse());
                    // A quota increase still cannot override a failed dump exclusion.
                    MemoryLock.failExcludeForTests = true;
                    var refusal = assertThrows(IllegalStateException.class,
                            () -> MemoryLock.lock(arena.allocate(64)));
                    assertTrue(refusal.getMessage().contains("crash dumps"), refusal.getMessage());
                } finally {
                    MemoryLock.failExcludeForTests = false;
                    MemoryLock.unlock(block);
                }
                assertEquals(0, MemoryLock.pagesInUse());
            }
            System.out.println("locked twice");
        }
    }
}
