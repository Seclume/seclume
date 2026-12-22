package space.seclume.heapcheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import space.seclume.tck.HeapDumpScanner;

/**
 * A heap dump of another process - through {@code jcmd}, also of a process that
 * refuses JMX (a serialization filter that rejects every class, as Helidon sets
 * one). The dump has to be of
 * that process: the text it holds is found in it.
 */
class ProcessHeapTest {

    /** The process to be dumped: holds a text, says so, and waits. */
    public static final class Target {
        static volatile String held;

        public static void main(String[] arguments) throws InterruptedException {
            held = arguments[0] + "-held-" + System.nanoTime();
            System.out.println("ready " + held.length());
            System.out.flush();
            Thread.sleep(TimeUnit.MINUTES.toMillis(3));
        }
    }

    private static Process start(String canary, String... options) throws IOException {
        List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        command.addAll(List.of(options));
        command.addAll(List.of("-cp", System.getProperty("java.class.path"), Target.class.getName(), canary));
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        // Lines before it - "Picked up JAVA_TOOL_OPTIONS" and the like - are the JVM's.
        // The target writes nothing after "ready", so its output can be closed then.
        List<String> before = new ArrayList<>();
        try (BufferedReader output = new BufferedReader(new InputStreamReader(process.getInputStream(),
                StandardCharsets.UTF_8))) {
            for (String line = output.readLine(); line != null; line = output.readLine()) {
                if (line.startsWith("ready")) {
                    return process;
                }
                before.add(line);
            }
        }
        process.destroyForcibly();
        throw new IllegalStateException("the target did not start: " + before);
    }

    private static void assertIsTheDumpOf(Path dump, String canary) throws IOException {
        assertTrue(Files.size(dump) > 1_000_000, "a heap dump, " + Files.size(dump) + " bytes");
        assertFalse(HeapDumpScanner.scan(dump, canary).isEmpty(),
                "the text the target holds is not in the dump - it is not that process's");
    }

    @Test
    void aProcessThatRefusesJmxIsDumpedThroughJcmd(@TempDir Path directory) throws Exception {
        String canary = "zlRefusesJmx" + Long.toHexString(System.nanoTime());
        Process target = start(canary, "-Djdk.serialFilter=!*");
        try {
            Path dump = directory.resolve("refusing.hprof");
            ProcessHeap.dump(Long.toString(target.pid()), dump);
            assertIsTheDumpOf(dump, canary);
        } finally {
            target.destroyForcibly();
        }
    }

    @Test
    void aPlainProcessIsDumpedAsBefore(@TempDir Path directory) throws Exception {
        String canary = "zlPlainJmx" + Long.toHexString(System.nanoTime());
        Process target = start(canary);
        try {
            Path dump = directory.resolve("plain.hprof");
            ProcessHeap.Jvm jvm = ProcessHeap.dump(Long.toString(target.pid()), dump);
            assertIsTheDumpOf(dump, canary);
            assertTrue(jvm.main().endsWith("ProcessHeapTest$Target"), jvm.main());
            assertFalse(jvm.main().contains(canary), "the arguments stay out of the report");
        } finally {
            target.destroyForcibly();
        }
    }

    @Test
    void jcmdAloneDumpsTooAndUnreachableObjectsAreIn(@TempDir Path directory) throws Exception {
        String canary = "zlJcmdAlone" + Long.toHexString(System.nanoTime());
        Process target = start(canary);
        try {
            Path dump = directory.resolve("jcmd.hprof");
            ProcessHeap.jcmd(Long.toString(target.pid()), dump);
            assertIsTheDumpOf(dump, canary);
        } finally {
            target.destroyForcibly();
        }
    }

    @Test
    void jcmdTakesNothingButAProcessId(@TempDir Path directory) {
        for (String pid : List.of("", "12 GC.run", "1;id", "-1", "12345678901", "$(id)")) {
            IOException e = assertThrows(IOException.class,
                    () -> ProcessHeap.jcmd(pid, directory.resolve("x.hprof")), "'" + pid + "'");
            assertTrue(e.getMessage().contains("a process id is a number"), e.getMessage());
        }
    }

    @Test
    void aProcessThatIsNotThereIsReportedNotDumped(@TempDir Path directory) {
        Path dump = directory.resolve("none.hprof");
        assertThrows(IOException.class, () -> ProcessHeap.dump("999999999", dump));
        assertThrows(IOException.class, () -> ProcessHeap.jcmd("999999999", dump));
        assertFalse(Files.exists(dump));
    }

    /** Whether the process's management agent runs - asked through attach alone. */
    private static boolean agentRuns(Process target) throws Exception {
        com.sun.tools.attach.VirtualMachine machine =
                com.sun.tools.attach.VirtualMachine.attach(Long.toString(target.pid()));
        try {
            return machine.getAgentProperties().getProperty(
                    "com.sun.management.jmxremote.localConnectorAddress") != null;
        } finally {
            machine.detach();
        }
    }

    /**
     * The check leaves the process as it found it: no management agent - an
     * RMI connector without authentication, open until the process ends - is
     * started for the dump when jcmd can take it.
     */
    @Test
    void theDumpStartsNoManagementAgentInTheProcess(@TempDir Path directory) throws Exception {
        String canary = "zlNoAgent" + Long.toHexString(System.nanoTime());
        Process target = start(canary);
        try {
            assertFalse(agentRuns(target), "the agent ran before the check");
            Path dump = directory.resolve("no-agent.hprof");
            ProcessHeap.dump(Long.toString(target.pid()), dump);
            assertIsTheDumpOf(dump, canary);
            assertFalse(agentRuns(target), "the check left a management agent running");
        } finally {
            target.destroyForcibly();
        }
    }

    @Test
    void aPathGoesToJcmdAsOneArgument() throws IOException {
        assertEquals("'/a b/x.hprof'", ProcessHeap.quoted("/a b/x.hprof"));
        assertEquals("\"/it's/x.hprof\"", ProcessHeap.quoted("/it's/x.hprof"));
        assertThrows(IOException.class, () -> ProcessHeap.quoted("/'\"/x.hprof"));
    }

    /**
     * jcmd echoes the path - and split it at a space: a folder named for a
     * failure is no failure, and a space no second argument. The
     * dump is judged by the JVM's own word that it was created.
     */
    @Test
    void aPathThatSaysFailedIsNoFailure(@TempDir Path directory) throws Exception {
        String canary = "zlFailedPath" + Long.toHexString(System.nanoTime());
        Process target = start(canary);
        try {
            // a space too: jcmd split the path there
            Path folder = Files.createDirectories(directory.resolve("failed Exception"));
            Path dump = folder.resolve("dump.hprof");
            ProcessHeap.dump(Long.toString(target.pid()), dump);
            assertIsTheDumpOf(dump, canary);
            IOException refused = assertThrows(IOException.class,
                    () -> ProcessHeap.dump(Long.toString(target.pid()), dump));
            assertTrue(refused.getMessage().contains("jcmd"), refused.getMessage());
        } finally {
            target.destroyForcibly();
        }
    }

    /**
     * An agent that runs already is not used either: its address is the
     * process's to say. The dump goes through the attach mechanism.
     */
    @Test
    void aRunningAgentIsNotUsed(@TempDir Path directory) throws Exception {
        String canary = "zlRunningAgent" + Long.toHexString(System.nanoTime());
        Process target = start(canary);
        try {
            com.sun.tools.attach.VirtualMachine machine =
                    com.sun.tools.attach.VirtualMachine.attach(Long.toString(target.pid()));
            try {
                machine.startLocalManagementAgent();
            } finally {
                machine.detach();
            }
            Path dump = directory.resolve("agent.hprof");
            ProcessHeap.dump(Long.toString(target.pid()), dump);
            assertIsTheDumpOf(dump, canary);
        } finally {
            target.destroyForcibly();
        }
    }

    @Test
    void aProcessOfThisFileSystemIsNotInAnother() {
        assertFalse(HeapCheck.otherFileSystem(Long.toString(ProcessHandle.current().pid())));
        assertEquals(HeapCheck.FileSystemSight.SAME,
                HeapCheck.fileSystemOf(Long.toString(ProcessHandle.current().pid())));
    }

    /**
     * A mount namespace that cannot be read is not taken for this one: the
     * dump would stay in the process's file system. Where there are no mount
     * namespaces, every process sees this one.
     */
    @Test
    void aFileSystemThatCannotBeToldIsNotTakenForThisOne() {
        assertEquals(HeapCheck.FileSystemSight.SAME, HeapCheck.fileSystemOf("999999999"),
                "no such process: the attach says so, not this");
        org.junit.jupiter.api.Assumptions.assumeTrue(
                Files.exists(Path.of("/proc/self/ns/mnt"), java.nio.file.LinkOption.NOFOLLOW_LINKS)
                        && !"root".equals(System.getProperty("user.name")),
                "Linux, not as root: init's mount namespace cannot be read");
        // init's namespace cannot be read; whether it is this one, its mount table says
        boolean same;
        try {
            same = HeapCheck.sameMounts(Files.readString(Path.of("/proc/self/mountinfo")),
                    Files.readString(Path.of("/proc/1/mountinfo")));
        } catch (IOException unreadable) {
            same = false;
        }
        assertEquals(same ? HeapCheck.FileSystemSight.SAME : HeapCheck.FileSystemSight.UNKNOWN,
                HeapCheck.fileSystemOf("1"));
        assertEquals(!same, HeapCheck.otherFileSystem("1"));
    }

    @Test
    void mountTablesAreTheSameNamespaceOnlyWhenEqual() {
        String table = "22 1 0:21 / / rw,relatime - overlay overlay rw\n"
                + "23 22 0:5 / /proc rw - proc proc rw\n";
        assertTrue(HeapCheck.sameMounts(table, table));
        assertFalse(HeapCheck.sameMounts(table, table.replace("22 1 ", "41 1 ")),
                "a copy of every mount under ids of its own is another namespace");
        assertFalse(HeapCheck.sameMounts("", ""));
        assertFalse(HeapCheck.sameMounts(table, ""));
    }

    /**
     * A process seclume closed - dumpable 0, as every application with a
     * secret in it is - keeps its namespace from its own user. It is in this
     * file system all the same, and heapcheck checks it.
     */
    @Test
    void aClosedProcessInThisFileSystemIsCheckedHere() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(
                Files.exists(Path.of("/proc/self/ns/mnt"), java.nio.file.LinkOption.NOFOLLOW_LINKS)
                        && !"root".equals(System.getProperty("user.name")),
                "Linux, not as root: root reads every namespace");
        Process target = startClosed();
        try {
            String pid = Long.toString(target.pid());
            assertThrows(IOException.class,
                    () -> Files.readSymbolicLink(Path.of("/proc", pid, "ns", "mnt")),
                    "the child did not close itself - the test proves nothing");
            assertEquals(HeapCheck.FileSystemSight.SAME, HeapCheck.fileSystemOf(pid));
        } finally {
            target.destroyForcibly();
        }
    }

    /** A process that closes itself as seclume does, then waits. */
    public static final class ClosedTarget {
        public static void main(String[] arguments) throws InterruptedException {
            space.seclume.internal.ProcessHardening.apply();
            System.out.println("ready " + space.seclume.internal.ProcessHardening.closed());
            System.out.flush();
            Thread.sleep(TimeUnit.MINUTES.toMillis(3));
        }
    }

    private static Process startClosed() throws IOException {
        Process process = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
                ClosedTarget.class.getName()).redirectErrorStream(true).start();
        try (BufferedReader output = new BufferedReader(new InputStreamReader(
                process.getInputStream(), StandardCharsets.UTF_8))) {
            for (String line = output.readLine(); line != null; line = output.readLine()) {
                if (line.startsWith("ready")) {
                    return process;
                }
            }
        }
        process.destroyForcibly();
        throw new IOException("the closed target never got ready");
    }

    /**
     * A process in another mount namespace - another container - would write
     * its dump where this check cannot see it, and the dump would stay there:
     * refused before the dump, with --in-target as the way. Needs Linux, root
     * and unshare; skipped elsewhere.
     */
    @Test
    void aProcessInAnotherFileSystemIsRefusedAndLeftWithoutADump(@TempDir Path directory)
            throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(Files.isDirectory(Path.of("/proc/self/ns"))
                && "root".equals(System.getProperty("user.name")), "Linux as root");
        Process probe = new ProcessBuilder("unshare", "-m", "--propagation", "private", "true")
                .redirectErrorStream(true).start();
        org.junit.jupiter.api.Assumptions.assumeTrue(probe.waitFor(30, TimeUnit.SECONDS)
                && probe.exitValue() == 0, "unshare -m");
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        Process target = new ProcessBuilder("unshare", "-m", "--propagation", "private", "sh", "-c",
                "mount -t tmpfs tmpfs /tmp && exec \"$0\" -cp \"$1\" \"$2\" \"$3\"", java,
                System.getProperty("java.class.path"), Target.class.getName(), "zlOtherFs")
                .redirectErrorStream(true).start();
        try (BufferedReader output = new BufferedReader(new InputStreamReader(
                target.getInputStream(), StandardCharsets.UTF_8))) {
            for (String line = output.readLine(); line != null && !line.startsWith("ready");
                    line = output.readLine()) {
                // the JVM's own lines
            }
            long pid = target.descendants().filter(p -> p.info().command().orElse("")
                    .endsWith("java")).findFirst().map(ProcessHandle::pid).orElse(target.pid());
            assertTrue(HeapCheck.otherFileSystem(Long.toString(pid)));
            Path secret = Files.writeString(directory.resolve("secret"), "zlOtherFs");
            space.seclume.tck.ChildJvm.Result result = space.seclume.tck.ChildJvm.run(
                    HeapCheck.class, List.of("--pid", Long.toString(pid), "--secret-file",
                            secret.toString(), "--no-attribution"), 120);
            assertTrue(result.exitCode() == 2, result.output());
            assertTrue(result.output().contains("--in-target"), result.output());
            try (var left = Files.list(Path.of("/proc", Long.toString(pid), "root", "tmp"))) {
                assertTrue(left.noneMatch(f -> f.getFileName().toString()
                        .startsWith("seclume-heapcheck-")), "a dump was left in the process");
            }
        } finally {
            target.descendants().forEach(ProcessHandle::destroyForcibly);
            target.destroyForcibly();
        }
    }
}
