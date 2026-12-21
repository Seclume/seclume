package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import space.seclume.secret.SecretScope;

/**
 * A process that holds a secret is closed to other processes of its user, by
 * default - and the proof is the other process trying: a JVM of its own makes
 * a secret, and this one, its parent, reads its memory. On Linux through
 * {@code /proc/<pid>/mem}, which Yama's default {@code ptrace_scope} of 1
 * grants a parent; on Windows through {@code OpenProcess(PROCESS_VM_READ)}.
 * Refused by default, granted with {@code -Dseclume.dumpable=true}: the
 * control, without which a refusal could be the test's own doing. On Windows
 * its threads as well - one made before the secret and one made after it: a
 * thread whose registers another process may read and set is a way into the
 * memory the process DACL closes.
 */
class ProcessHardeningTest {

    private static final int PROCESS_TERMINATE = 0x0001;
    private static final int PROCESS_VM_READ = 0x0010;
    private static final int PROCESS_QUERY_INFORMATION = 0x0400;
    /** THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT: what hijacks a thread. */
    private static final int THREAD_HIJACK = 0x0002 | 0x0008 | 0x0010;

    @Test
    void aProcessWithASecretIsClosedByDefault() throws Throwable {
        try (Child child = Child.start()) {
            assertTrue(child.said.contains("closed: true"), child.said);
            if (Platform.isLinux()) {
                assertTrue(child.said.contains("not dumpable: true"), child.said);
            }
            assumeNoDebugPrivilege();
            assertFalse(readable(child.pid), "another process read its memory");
            if (Platform.isWindows()) {
                // What taskkill and Stop-Process ask for: without the second they
                // refused to end a closed process (11.12.2026).
                assertTrue(opens(child.pid, PROCESS_TERMINATE | PROCESS_QUERY_INFORMATION),
                        "the user can no longer end the process");
                int[] threads = threads(child.pid);
                assertTrue(threads[0] > 1, "no threads listed: " + threads[0]);
                assertEquals(0, threads[1], threads[1] + " of " + threads[0]
                        + " threads opened to suspend them and read and set their registers");
            }
        }
    }

    /**
     * Windows: what the closed process makes from now on is closed too - the token's default
     * DACL - and with it the pipe the JVM makes for a child: a process with pipes does not
     * start ("CreatePipe error=5"). A console program without pipes starts and ends at once,
     * its initialisation failed (0xC0000142): the console host, a process of the user, cannot
     * open it. Measured 11.12.2026; {@code -Dseclume.startsProcesses=true} is the way out.
     */
    @Test
    void aClosedProcessCannotStartProcesses() throws Throwable {
        assumeTrue(Platform.isWindows(), "the default DACL of a token is Windows'");
        try (Child child = Child.start("-Dprobe.spawn=true")) {
            assertTrue(child.said.contains("closed: true"), child.said);
            assertTrue(child.said.contains("pipes refused: ")
                    && child.said.contains("error=5"), "a start with pipes: " + child.said);
            assertTrue(child.said.contains("no pipes: exit " + 0xC0000142), "a console "
                    + "program without pipes ran: " + child.said);
        }
    }

    /**
     * Windows, {@code -Dseclume.startsProcesses=true}: the token's default is left alone. The
     * process and the threads it had stay closed; processes start with pipes again, and they,
     * and threads made later, are open - what the setting gives up.
     */
    @Test
    void startingProcessesLeavesWhatComesLaterOpen() throws Throwable {
        assumeTrue(Platform.isWindows(), "the default DACL of a token is Windows'");
        try (Child child = Child.start("-Dseclume.startsProcesses=true", "-Dprobe.spawn=true")) {
            assertTrue(child.said.contains("closed: true"), child.said);
            assumeNoDebugPrivilege();
            assertFalse(readable(child.pid), "another process read its memory");
            assertTrue(child.said.contains("no pipes: exit 7"), child.said);
            assertTrue(child.said.contains("pipes: hello exit: 7"), "its output and its exit "
                    + "code: " + child.said);
            assertTrue(child.said.contains("\npipes: destroyed true"), "ended by it: "
                    + child.said);
            int[] threads = threads(child.pid);
            assertTrue(threads[1] >= 1 && threads[1] < threads[0], threads[1] + " of "
                    + threads[0] + " threads open: the ones made later, and only those");
            assertTrue(readable(grandchild(child.said)), "a process it started is closed");
        }
        try (Child child = Child.start("-Dseclume.dumpable=true", "-Dprobe.spawn=true")) {
            assertTrue(child.said.contains("closed: false"), child.said);
            long grandchild = grandchild(child.said);
            assertTrue(readable(grandchild), "the control: unreadable even opened up");
            int[] threads = threads(grandchild);
            assertEquals(threads[0], threads[1], "the control: threads closed even opened up");
        }
    }

    /**
     * Windows: the closed process's token carries a protected DACL of its own, read back from
     * the child as another process of the user sees it. Its usual DACL grants the user every
     * right, TOKEN_ADJUST_DEFAULT among them, and the query access that opens the token is what
     * ending the process needs - so the default DACL, and with it every thread made later, could
     * be put back from outside.
     */
    @Test
    void aClosedProcessTokenCannotBeAdjustedByTheUser() throws Throwable {
        assumeTrue(Platform.isWindows(), "a token's DACL is Windows'");
        try (Child child = Child.start()) {
            assertTrue(child.said.contains("closed: true"), child.said);
            assertEquals(canonical(EXPECTED_TOKEN_DACL), tokenDacl(child.pid),
                    "the closed process's token DACL");
        }
    }

    /** SYSTEM everything; the owner READ_CONTROL, TOKEN_QUERY_SOURCE, _QUERY, _DUPLICATE. */
    private static final String EXPECTED_TOKEN_DACL = "D:P(A;;0xF01FF;;;SY)(A;;0x2001A;;;OW)";

    @Test
    void theOwnerMayNotChangeTheTokenOrItsDacl() {
        assertEquals(EXPECTED_TOKEN_DACL, ProcessHardening.TOKEN_DACL);
        Matcher owner = Pattern.compile("\\(A;;0x([0-9A-F]+);;;OW\\)")
                .matcher(ProcessHardening.TOKEN_DACL);
        assertTrue(owner.find());
        int mask = java.util.HexFormat.fromHexDigits(owner.group(1));
        int adjust = 0x0020 | 0x0040 | 0x0080 | 0x0100;   // _PRIVILEGES, _GROUPS, _DEFAULT, _SESSIONID
        int writeDacOrOwner = 0x40000 | 0x80000;
        assertEquals(0, mask & (adjust | writeDacOrOwner), Integer.toHexString(mask));
        assertEquals(0x0008 | 0x0002, mask & (0x0008 | 0x0002),
                "the JDK opens its own token for TOKEN_QUERY and TOKEN_DUPLICATE");
    }

    /**
     * The DACL of the child's token as SDDL: OpenProcess for query (what the closed process
     * keeps), OpenProcessToken for READ_CONTROL, GetSecurityInfo. Reads only.
     */
    private static String tokenDacl(long pid) throws Throwable {
        Linker linker = Linker.nativeLinker();
        java.lang.foreign.Arena global = java.lang.foreign.Arena.global();
        SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32.dll", global);
        SymbolLookup advapi = SymbolLookup.libraryLookup("advapi32.dll", global);
        MethodHandle openProcess = linker.downcallHandle(kernel.find("OpenProcess").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
        MethodHandle close = linker.downcallHandle(kernel.find("CloseHandle").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        MethodHandle openToken = linker.downcallHandle(advapi.find("OpenProcessToken")
                .orElseThrow(), FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                        ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        // DWORD GetSecurityInfo(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID*, PSID*,
        //     PACL*, PACL*, PSECURITY_DESCRIPTOR*);
        MethodHandle getSecurity = linker.downcallHandle(advapi.find("GetSecurityInfo")
                .orElseThrow(), FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                        ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS));
        try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
            MemorySegment process = (MemorySegment) openProcess.invokeExact(0x1000, 0, (int) pid);
            assertFalse(process.equals(MemorySegment.NULL), "the process could not be queried");
            try {
                MemorySegment handleOut = arena.allocate(ValueLayout.ADDRESS);
                assertEquals(1, (int) openToken.invokeExact(process, 0x20000, handleOut),
                        "the token could not be opened to read its DACL");
                MemorySegment handle = handleOut.get(ValueLayout.ADDRESS, 0);
                try {
                    MemorySegment descriptorOut = arena.allocate(ValueLayout.ADDRESS);
                    int error = (int) getSecurity.invokeExact(handle, 6, 0x4, MemorySegment.NULL,
                            MemorySegment.NULL, MemorySegment.NULL, MemorySegment.NULL,
                            descriptorOut);
                    assertEquals(0, error, "GetSecurityInfo");
                    return sddl(descriptorOut.get(ValueLayout.ADDRESS, 0), true);
                } finally {
                    int _ = (int) close.invokeExact(handle);
                }
            } finally {
                int _ = (int) close.invokeExact(process);
            }
        }
    }

    /** A DACL as Windows writes it back, so that both sides of a comparison read the same. */
    private static String canonical(String text) throws Throwable {
        Linker linker = Linker.nativeLinker();
        SymbolLookup advapi = SymbolLookup.libraryLookup("advapi32.dll",
                java.lang.foreign.Arena.global());
        MethodHandle parse = linker.downcallHandle(advapi
                        .find("ConvertStringSecurityDescriptorToSecurityDescriptorW").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                        ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
        try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
            MemorySegment wide = arena.allocateFrom(text + "\0", StandardCharsets.UTF_16LE);
            MemorySegment descriptorOut = arena.allocate(ValueLayout.ADDRESS);
            assertEquals(1, (int) parse.invokeExact(wide, 1, descriptorOut, MemorySegment.NULL),
                    text);
            return sddl(descriptorOut.get(ValueLayout.ADDRESS, 0), true);
        }
    }

    /** SDDL of a descriptor's DACL; frees the descriptor (LocalFree) when asked. */
    private static String sddl(MemorySegment descriptor, boolean free) throws Throwable {
        Linker linker = Linker.nativeLinker();
        java.lang.foreign.Arena global = java.lang.foreign.Arena.global();
        SymbolLookup advapi = SymbolLookup.libraryLookup("advapi32.dll", global);
        SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32.dll", global);
        MethodHandle toText = linker.downcallHandle(advapi
                        .find("ConvertSecurityDescriptorToStringSecurityDescriptorW").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                        ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS));
        MethodHandle localFree = linker.downcallHandle(kernel.find("LocalFree").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS));
        try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
            MemorySegment textOut = arena.allocate(ValueLayout.ADDRESS);
            assertEquals(1, (int) toText.invokeExact(descriptor, 1, 0x4, textOut,
                    MemorySegment.NULL), "ConvertSecurityDescriptorToStringSecurityDescriptorW");
            MemorySegment text = textOut.get(ValueLayout.ADDRESS, 0);
            try {
                return text.reinterpret(Long.MAX_VALUE).getString(0, StandardCharsets.UTF_16LE);
            } finally {
                MemorySegment _ = (MemorySegment) localFree.invokeExact(text);
            }
        } finally {
            if (free) {
                MemorySegment _ = (MemorySegment) localFree.invokeExact(descriptor);
            }
        }
    }

    @Test
    void aStartsProcessesThatIsNoneOfTheValuesIsRefused() throws Exception {
        try (Child child = Child.start("-Dseclume.startsProcesses=yes")) {
            assertTrue(child.said.contains("refused: seclume.startsProcesses is true or false"),
                    child.said);
        }
    }

    /**
     * A memory-lock setting that is neither true nor false - {@code yes}, {@code 1}, a
     * templated {@code on} - is refused at the first secret, as the other settings are. Read
     * as false, it switched locking and the crash-dump exclusion off without a word.
     */
    @Test
    void aMemoryLockSettingThatIsNoneOfTheValuesIsRefused() throws Exception {
        try (Child child = Child.start("-Dseclume.mlock=yes")) {
            assertTrue(child.said.contains("refused: seclume.mlock is true or false"),
                    child.said);
            assertFalse(child.said.contains("closed: "), "a secret was made: " + child.said);
        }
        try (Child child = Child.start("-Dseclume.mlock.required=on")) {
            assertTrue(child.said.contains("refused: seclume.mlock.required is true or false"),
                    child.said);
            assertFalse(child.said.contains("closed: "), "a secret was made: " + child.said);
        }
        // Under strict too: refused for what it is, not as a lock that failed.
        try (Child child = Child.start("-Dseclume.strict=true", "-Dseclume.mlock=1")) {
            assertTrue(child.said.contains("refused: seclume.mlock is true or false"),
                    child.said);
        }
    }

    /** The valid values are read without case or the spaces a template leaves. */
    @Test
    void aMemoryLockSettingIsReadWithoutCaseOrSpaces() throws Exception {
        try (Child child = Child.start("-Dseclume.mlock= TRUE ",
                "-Dseclume.mlock.required=False")) {
            assertTrue(child.said.contains("closed: "), child.said);
            assertFalse(child.said.contains("refused: "), child.said);
        }
    }

    private static long grandchild(String said) {
        Matcher started = Pattern.compile("grandchild: (\\d+)").matcher(said);
        assertTrue(started.find(), "it started nothing: " + said);
        try {
            return Long.parseLong(started.group(1));
        } catch (NumberFormatException invalid) {
            throw new AssertionError("invalid grandchild PID in probe output: " + said, invalid);
        }
    }

    @Test
    void openWhenOptedOut() throws Throwable {
        try (Child child = Child.start("-Dseclume.dumpable=true")) {
            assertTrue(child.said.contains("closed: false"), child.said);
            assertTrue(child.said.contains("not dumpable: false"), child.said);
            if (Platform.isLinux() || Platform.isWindows()) {
                assertTrue(readable(child.pid), "the control: memory unreadable even opened up");
            }
            if (Platform.isWindows()) {
                int[] threads = threads(child.pid);
                assertEquals(threads[0], threads[1], "the control: threads closed even opened up");
            }
        }
    }

    @Test
    void requiredIsHadWhereThePlatformHasAWay() throws Throwable {
        try (Child child = Child.start("-Dseclume.dumpable=false")) {
            if (Platform.isLinux() || Platform.isWindows() || Platform.isMac()) {
                assertTrue(child.said.contains("closed: true"), child.said);
                assumeNoDebugPrivilege();
                assertFalse(readable(child.pid));
            } else {
                assertTrue(child.said.contains("refused: "), child.said);
            }
        }
    }

    @Test
    void aSettingThatIsNoneOfTheValuesIsRefused() throws Exception {
        try (Child child = Child.start("-Dseclume.dumpable=yes")) {
            assertTrue(child.said.contains("refused: seclume.dumpable is true or false"),
                    child.said);
        }
    }

    @Test
    void strictClosesTheProcessOrMakesNoSecret() throws Throwable {
        try (Child child = Child.start("-Dseclume.strict=true")) {
            if (Platform.isMac()) {
                // macOS cannot keep a page out of a core dump: strict refuses the page.
                assertTrue(child.said.contains("refused: "), child.said);
            } else if (Platform.isLinux() || Platform.isWindows()) {
                assertTrue(child.said.contains("closed: true"), child.said);
                assumeNoDebugPrivilege();
                assertFalse(readable(child.pid), "another process read a strict process's memory");
            } else {
                assertTrue(child.said.contains("refused: "), child.said);
            }
        }
    }

    @Test
    void strictAndAnOpenedProcessContradictAndNoSecretIsMade() throws Exception {
        try (Child child = Child.start("-Dseclume.strict=true", "-Dseclume.dumpable=true")) {
            assertTrue(child.said.contains("refused: seclume.strict=true and seclume.dumpable=true"
                    + " contradict each other"), child.said);
            assertFalse(child.said.contains("closed: "), "a secret was made: " + child.said);
        }
    }

    @Test
    void aStrictThatIsNoneOfTheValuesIsRefused() throws Exception {
        try (Child child = Child.start("-Dseclume.strict=yes")) {
            assertTrue(child.said.contains("refused: seclume.strict is true or false"), child.said);
        }
    }

    @Test
    void underStrictNotSetMeansRequired() {
        assertEquals(ProcessHardening.Mode.REQUIRED, ProcessHardening.mode(null, true));
        assertEquals(ProcessHardening.Mode.REQUIRED, ProcessHardening.mode("false", true));
        assertEquals(ProcessHardening.Mode.CLOSE, ProcessHardening.mode(null, false));
    }

    @Test
    void theSettingIsRead() {
        assertEquals(ProcessHardening.Mode.CLOSE, ProcessHardening.mode(null));
        assertEquals(ProcessHardening.Mode.REQUIRED, ProcessHardening.mode(" FALSE "));
        assertEquals(ProcessHardening.Mode.OPEN, ProcessHardening.mode("true"));
        assertNull(ProcessHardening.mode("no"));
        assertEquals(Boolean.FALSE, ProcessHardening.startsProcesses(null));
        assertEquals(Boolean.TRUE, ProcessHardening.startsProcesses(" TRUE "));
        assertEquals(Boolean.FALSE, ProcessHardening.startsProcesses("false"));
        assertNull(ProcessHardening.startsProcesses("no"));
    }

    /**
     * Windows: a process with SeDebugPrivilege enabled opens every process whatever its DACL -
     * an administrator, which the threat model leaves out. A CI runner can be one; there the
     * reads would prove nothing, and are skipped, said why. Anywhere else a read fails the test.
     */
    private static void assumeNoDebugPrivilege() throws Exception {
        if (!Platform.isWindows()) {
            return;
        }
        Process whoami = new ProcessBuilder(systemTool("whoami.exe"), "/priv", "/fo", "csv", "/nh")
                .redirectErrorStream(true).start();
        String privileges;
        try (var output = whoami.getInputStream()) {
            privileges = new String(output.readAllBytes(), StandardCharsets.UTF_8);
        }
        whoami.waitFor();
        boolean enabled = privileges.lines().anyMatch(line -> line.startsWith("\"SeDebugPrivilege\"")
                && !line.contains("Disabled") && !line.contains("Deaktiviert"));
        assumeFalse(enabled, "this process has SeDebugPrivilege enabled (an administrator): it "
                + "opens any process, the DACL notwithstanding");
    }

    private static String systemTool(String name) throws IOException {
        String root = System.getenv("SystemRoot");
        if (root == null || !Path.of(root).isAbsolute()) {
            throw new IOException("expected an absolute Windows SystemRoot");
        }
        return Path.of(root, "System32", name).toString();
    }

    /** Whether another process of the user can read the child's memory. */
    private static boolean readable(long pid) throws Throwable {
        if (Platform.isLinux()) {
            try (RandomAccessFile _ = new RandomAccessFile("/proc/" + pid + "/mem", "r")) {
                return true;
            } catch (IOException refused) {
                return false;
            }
        }
        if (Platform.isWindows()) {
            return opens(pid, PROCESS_VM_READ);
        }
        return false;
    }

    /**
     * The child's threads, listed and opened to hijack them: {listed, opened}. Listing needs
     * no right on the process, opening is what the thread's DACL decides.
     */
    private static int[] threads(long pid) throws Throwable {
        Linker linker = Linker.nativeLinker();
        SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32.dll",
                java.lang.foreign.Arena.global());
        MethodHandle snapshot = linker.downcallHandle(
                kernel.find("CreateToolhelp32Snapshot").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_INT));
        FunctionDescriptor walk = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS, ValueLayout.ADDRESS);
        MethodHandle first = linker.downcallHandle(kernel.find("Thread32First").orElseThrow(),
                walk);
        MethodHandle next = linker.downcallHandle(kernel.find("Thread32Next").orElseThrow(),
                walk);
        MethodHandle open = linker.downcallHandle(kernel.find("OpenThread").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
        MethodHandle close = linker.downcallHandle(kernel.find("CloseHandle").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        int listed = 0;
        int opened = 0;
        try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
            MemorySegment entry = arena.allocate(28, 4);
            entry.set(ValueLayout.JAVA_INT, 0, 28);
            MemorySegment list = (MemorySegment) snapshot.invokeExact(0x4, 0);
            try {
                for (int more = (int) first.invokeExact(list, entry); more != 0;
                        more = (int) next.invokeExact(list, entry)) {
                    if (entry.get(ValueLayout.JAVA_INT, 12) != (int) pid) {
                        continue;
                    }
                    listed++;
                    MemorySegment thread = (MemorySegment) open.invokeExact(THREAD_HIJACK, 0,
                            entry.get(ValueLayout.JAVA_INT, 8));
                    if (!thread.equals(MemorySegment.NULL)) {
                        opened++;
                        int _ = (int) close.invokeExact(thread);
                    }
                }
            } finally {
                int _ = (int) close.invokeExact(list);
            }
        }
        return new int[] {listed, opened};
    }

    private static boolean opens(long pid, int access) throws Throwable {
        Linker linker = Linker.nativeLinker();
        SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32.dll",
                java.lang.foreign.Arena.global());
        MethodHandle open = linker.downcallHandle(kernel.find("OpenProcess").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
        MethodHandle close = linker.downcallHandle(kernel.find("CloseHandle").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        MemorySegment handle = (MemorySegment) open.invokeExact(access, 0, (int) pid);
        if (handle.equals(MemorySegment.NULL)) {
            return false;
        }
        int _ = (int) close.invokeExact(handle);
        return true;
    }

    /** A JVM that makes a secret, says what became of it, and waits until its input ends. */
    private static final class Child implements AutoCloseable {
        final Process process;
        final long pid;
        final String said;

        private Child(Process process, String said) {
            this.process = process;
            this.pid = process.pid();
            this.said = said;
        }

        static Child start(String... options) throws IOException {
            List<String> command = new ArrayList<>(List.of(
                    Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                    "--enable-native-access=ALL-UNNAMED"));
            command.addAll(List.of(options));
            command.addAll(List.of("-cp", System.getProperty("java.class.path"),
                    Probe.class.getName()));
            Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
            StringBuilder said = new StringBuilder();
            try (var out = process.inputReader(StandardCharsets.UTF_8)) {
                for (String line; (line = out.readLine()) != null; ) {
                    said.append(line).append('\n');
                    if (line.startsWith("ready")) {
                        break;
                    }
                }
            } catch (IOException failure) {
                process.destroyForcibly();
                throw failure;
            }
            return new Child(process, said.toString());
        }

        @Override
        public void close() throws IOException {
            process.getOutputStream().close();
            try {
                if (!process.waitFor(30, TimeUnit.SECONDS)) {
                    process.destroyForcibly();
                }
            } catch (InterruptedException interrupted) {
                process.destroyForcibly();
                Thread.currentThread().interrupt();
            }
        }
    }

    /** The child. */
    public static final class Probe {
        public static void main(String[] args) throws Exception {
            try (SecretScope scope = SecretScope.allocate(16)) {
                System.out.println("closed: " + ProcessHardening.closed()
                        + " not dumpable: " + ProcessHardening.notDumpableNow()
                        + " " + scope.segment().byteSize());
            } catch (IllegalStateException refused) {
                System.out.println("refused: " + refused.getMessage());
            }
            // A thread made after the process was closed: the token's default DACL is
            // what closes it.
            Thread later = Thread.ofPlatform().daemon().name("made-after-the-secret")
                    .start(() -> {
                        try {
                            Thread.sleep(Long.MAX_VALUE);
                        } catch (InterruptedException ended) {
                            Thread.currentThread().interrupt();
                        }
                    });
            Process staying = Boolean.getBoolean("probe.spawn") ? spawn() : null;
            System.out.println("ready " + later.isAlive());
            System.out.flush();
            while (System.in.read() >= 0) {
                // until the parent closes our input
            }
            if (staying != null) {
                staying.destroy();
            }
        }

        /**
         * Processes of its own. Without pipes: one waited for, one ended, and one left
         * running, for the test to try. With pipes: one read and waited for, one ended - or
         * what the start said.
         */
        private static Process spawn() throws Exception {
            System.out.println("no pipes: exit " + noPipes("exit 7").start().waitFor());
            Process ended = noPipes("set /p x=").start();
            ended.destroy();
            System.out.println("no pipes: destroyed " + ended.waitFor(10, TimeUnit.SECONDS));
            try {
                Process once = shell("echo hello& exit 7").start();
                try (var output = once.inputReader(StandardCharsets.UTF_8)) {
                    System.out.println("pipes: " + output.readLine() + " exit: " + once.waitFor());
                }
                Process piped = shell("set /p x=").start();
                piped.destroy();
                System.out.println("pipes: destroyed " + piped.waitFor(10, TimeUnit.SECONDS));
            } catch (IOException refused) {
                System.out.println("pipes refused: " + refused.getMessage());
            }
            // Its input is ours: it ends when the parent closes it, if not before.
            Process staying = noPipes("set /p x=").start();
            System.out.println("grandchild: " + staying.pid());
            return staying;
        }

        private static ProcessBuilder shell(String command) throws IOException {
            return new ProcessBuilder(systemTool("cmd.exe"), "/d", "/c", command);
        }

        private static ProcessBuilder noPipes(String command) throws IOException {
            return shell(command)
                    .redirectInput(ProcessBuilder.Redirect.INHERIT)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD);
        }
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledOnOs(org.junit.jupiter.api.condition.OS.WINDOWS)
    void threadAndTokenAccessMasksAreDistinctFromProcessRights() {
        assertEquals("D:P(A;;0x1FFFFF;;;SY)(A;;0x101401;;;OW)", ProcessHardening.WINDOWS_DACL);
        assertEquals("D:P(A;;0x1FFFFF;;;SY)(A;;0x100800;;;OW)", ProcessHardening.THREAD_DACL);
        assertEquals("D:P(A;;0x1FFFFF;;;SY)(A;;0x100000;;;OW)", ProcessHardening.DEFAULT_DACL);
    }
}
