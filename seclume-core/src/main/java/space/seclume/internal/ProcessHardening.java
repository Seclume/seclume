package space.seclume.internal;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

/**
 * The process closed to other processes of the same user, before its first
 * secret - by default, wherever the operating system has a way:
 *
 * <ul>
 *   <li><b>Linux</b>: {@code prctl(PR_SET_DUMPABLE, 0)}. Another process of
 *       the user can no longer {@code ptrace} it or read
 *       {@code /proc/<pid>/mem}, {@code /proc/<pid>/maps} or
 *       {@code /proc/<pid>/root}, and it leaves no core dump. The JVM's attach
 *       mechanism is a socket, not ptrace: {@code jcmd} and
 *       {@code seclume-heapcheck --pid} still attach in the same mount
 *       namespace (measured on JDK 25), {@code heapcheck --in-target} does not.</li>
 *   <li><b>Windows</b>: a process DACL that gives the user - through OWNER
 *       RIGHTS, so the owner's implicit right to change it goes too - only
 *       {@code PROCESS_TERMINATE}, {@code PROCESS_QUERY_INFORMATION} (with
 *       which {@code taskkill} and {@code Stop-Process} end it),
 *       {@code PROCESS_QUERY_LIMITED_INFORMATION} and {@code SYNCHRONIZE};
 *       SYSTEM keeps everything. No {@code ReadProcessMemory}, no thread
 *       injected: {@code jcmd}, {@code jps}, {@code heapcheck --pid} and
 *       debuggers do not reach it either. Its threads get a separate DACL - each
 *       is an object of its own, and one the user may suspend and whose
 *       registers they may read or set is a way into the memory the process
 *       DACL closes: the threads already there, and through the token's
 *       default DACL every thread made later, and every process it starts.
 *       Administrators with SeDebugPrivilege pass any DACL.</li>
 *   <li><b>macOS</b>: {@code ptrace(PT_DENY_ATTACH)}: debuggers cannot attach
 *       (a process already being traced is ended by the call). The JVM's
 *       attach mechanism is a socket there too.</li>
 * </ul>
 *
 * <p>{@code -Dseclume.dumpable}: not set, it is done where it can be and said
 * once, as a warning, where it cannot; {@code false} refuses the first secret
 * where it cannot be had; {@code true} leaves the process as it is - a
 * weakened setting, for a debugger or a profiler that attaches.
 */
public final class ProcessHardening {

    private static final Logger LOG = System.getLogger(ProcessHardening.class.getName());
    private static final int PR_SET_DUMPABLE = 4;
    private static final int PR_GET_DUMPABLE = 3;
    private static final int PT_DENY_ATTACH = 31;

    /** The property and its three answers. */
    static final String PROPERTY = "seclume.dumpable";

    /** What {@code -Dseclume.dumpable} says. */
    enum Mode {
        /** Not set: closed where the platform can, a warning where it cannot. */
        CLOSE,
        /** {@code false}: closed, or no secret. */
        REQUIRED,
        /** {@code true}: left as it is. */
        OPEN
    }

    static final String SETTING = System.getProperty(PROPERTY);

    /** Null for a value that is none of the three; refused at the first secret. */
    static final Mode MODE = mode(SETTING, Strict.requested());

    /**
     * Windows: SYSTEM everything; the owner - whoever owns the process object,
     * the user, or Administrators for an elevated process - only
     * PROCESS_TERMINATE | PROCESS_QUERY_INFORMATION |
     * PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE: taskkill and
     * Stop-Process ask for the second and do not end the process without it,
     * and none of the four reads memory or starts a thread in it. An
     * OWNER RIGHTS entry replaces the owner's implicit READ_CONTROL and
     * WRITE_DAC, so the DACL cannot simply be put back. Protected: nothing
     * inherited.
     */
    static final String WINDOWS_DACL = "D:P(A;;0x1FFFFF;;;SY)(A;;0x101401;;;OW)";
    // Access masks have different meanings on threads and processes.
    static final String THREAD_DACL = "D:P(A;;0x1FFFFF;;;SY)(A;;0x100800;;;OW)";
    // SYNCHRONIZE alone is common to both object types.
    static final String DEFAULT_DACL = "D:P(A;;0x1FFFFF;;;SY)(A;;0x100000;;;OW)";
    /**
     * The token object's own DACL, set where the default DACL is: SYSTEM TOKEN_ALL_ACCESS; the
     * owner only READ_CONTROL | TOKEN_QUERY_SOURCE | TOKEN_QUERY | TOKEN_DUPLICATE - what the
     * JDK itself opens its token for (file access checks, privileges on a thread). Without it a
     * process of the user opens the token through the process (query access, which ending the
     * process needs) and puts the default DACL back: every thread made after that is open. No
     * TOKEN_ADJUST_DEFAULT, _PRIVILEGES, _GROUPS, no WRITE_DAC or WRITE_OWNER.
     */
    static final String TOKEN_DACL = "D:P(A;;0xF01FF;;;SY)(A;;0x2001A;;;OW)";

    /**
     * Windows: {@code true} leaves the token's default DACL as it is - the process can start
     * processes again (ProcessBuilder, Runtime.exec), and threads made later are not closed.
     * Closed, the pipe the JVM makes for a child is closed to the JVM too ("CreatePipe
     * error=5"): the rights a pipe needs to be written are, on a thread, suspend and
     * set-context, so one default cannot allow the one and refuse the other. A console program
     * started without pipes ends at once (0xC0000142, its initialisation failed: the console
     * host, a process of the user, cannot open it).
     */
    static final String STARTS_PROCESSES = "seclume.startsProcesses";
    static final String STARTS_SETTING = System.getProperty(STARTS_PROCESSES);
    /** Null for a value that is neither; refused at the first secret. */
    static final Boolean STARTS = startsProcesses(STARTS_SETTING);

    static Boolean startsProcesses(String setting) {
        if (setting == null) {
            return Boolean.FALSE;
        }
        return switch (setting.strip().toLowerCase(java.util.Locale.ROOT)) {
            case "false" -> Boolean.FALSE;
            case "true" -> Boolean.TRUE;
            default -> null;
        };
    }

    /** This process's closing: once, for every secret after it. */
    private static final Closing PROCESS = new Closing();

    private ProcessHardening() {
    }

    /** As {@link #mode(String)}, but not set under {@code seclume.strict} means false. */
    static Mode mode(String setting, boolean strict) {
        return strict && setting == null ? Mode.REQUIRED : mode(setting);
    }

    static Mode mode(String setting) {
        if (setting == null) {
            return Mode.CLOSE;
        }
        return switch (setting.strip().toLowerCase(java.util.Locale.ROOT)) {
            case "false" -> Mode.REQUIRED;
            case "true" -> Mode.OPEN;
            default -> null;
        };
    }

    /**
     * Closes the process, once, before the first secret: called by every
     * {@link space.seclume.secret.SecretScope}. Throws where
     * {@code -Dseclume.dumpable=false} asked for it and it cannot be had, or
     * a setting is none of its values - this one, {@code seclume.startsProcesses},
     * {@code seclume.strict}, {@code seclume.mlock} or {@code seclume.mlock.required}.
     */
    public static void apply() {
        Strict.checkSettings(); // mutation-equivalent: strict is off in a test JVM, so there is nothing to refuse; ProcessHardeningTest's child JVMs show the refusal before any secret
        MemoryLock.check(); // mutation-equivalent: a test JVM's memory-lock settings are valid; ProcessHardeningTest's child JVMs show the refusal before any secret
        if (MODE == null) {
            throw new IllegalStateException("seclume.dumpable is true or false, or not set, not '"
                    + SETTING + "' - no secret is made");
        }
        if (STARTS == null) {
            throw new IllegalStateException(STARTS_PROCESSES + " is true or false, or not set, "
                    + "not '" + STARTS_SETTING + "' - no secret is made");
        }
        PROCESS.apply(MODE, ProcessHardening::close, LOG::log); // mutation-equivalent: tests run with seclume.dumpable=true, where it returns at once; Closing and the child JVMs test the closing
    }

    /**
     * Closing a process, once: what {@link #apply()} does with this process, apart from it so
     * that a test can do it with a closing of its own - this JVM's is done once and for good.
     */
    static final class Closing {
        private volatile String refused;
        private volatile boolean applied;

        /**
         * Closes with {@code close} - null when done, else why not - the first time it is
         * asked in a mode that closes, says how it went to {@code log}, and throws each time
         * where the mode requires it and it could not be had.
         */
        void apply(Mode mode, java.util.function.Supplier<String> close,
                   java.util.function.BiConsumer<Level, String> log) {
            if (mode == Mode.OPEN) {
                return;
            }
            if (!applied) {
                synchronized (this) {
                    if (!applied) {
                        refused = close.get();
                        applied = true;
                        String said = report(mode, refused, how());
                        if (said != null) {
                            log.accept(refused == null ? Level.INFO : Level.WARNING, said);
                        }
                    }
                }
            }
            if (refused != null && mode == Mode.REQUIRED) {
                throw new IllegalStateException("-Dseclume.dumpable=false asks for a process "
                        + "closed to other processes of its user, and " + refused
                        + " - no secret is made");
            }
        }

        /** Whether it was closed. */
        boolean closed(Mode mode) {
            return applied && refused == null && mode != Mode.OPEN;
        }

        /** Why closing failed, once it was tried in a mode that closes; null otherwise. */
        String refused(Mode mode) {
            return applied && mode != Mode.OPEN ? refused : null;
        }
    }

    /**
     * What is said of a closing: that it was done and how, or - where it is not refused for -
     * that it could not be; null where nothing is said (the refusal throws instead).
     */
    static String report(Mode mode, String refused, String how) {
        if (refused == null) {
            return "seclume: this process is closed to other processes of its user (" + how
                    + "); -Dseclume.dumpable=true leaves it open";
        }
        if (mode == Mode.CLOSE) {
            return "seclume could not close this process to other processes of its user: "
                    + refused + ". They may read its memory, and with it keys the crypto library "
                    + "holds (TLS.md, \"Where each key lives\"). -Dseclume.dumpable=false refuses "
                    + "instead, -Dseclume.dumpable=true says nothing";
        }
        return null;
    }

    /** The JVM's attach socket is not closed by either: what it still lets in (THREAT-MODEL A5). */
    private static final String ATTACH = "the JVM's attach socket still answers - jcmd, and an "
            + "agent that runs code here unless -XX:-EnableDynamicAgentLoading or "
            + "-XX:+DisableAttachMechanism";

    private static String how() {
        return how(Platform.isWindows(), Platform.isLinux(), Boolean.TRUE.equals(STARTS));
    }

    /** How a process is closed, on this kind of system - see {@link #how()}. */
    static String how(boolean windows, boolean linux, boolean starts) {
        if (windows) {
            return starts
                    ? "a DACL on the process and the threads it has now: no memory reads, no "
                    + "registers, no debugger, no jcmd; it can still be ended. -D"
                    + STARTS_PROCESSES + "=true: threads made later, and processes it starts, "
                    + "stay open"
                    : "a DACL on the process, its threads and what it makes from now on: no "
                    + "memory reads, no registers, no debugger, no jcmd; it can still be ended. "
                    + "It cannot start processes: ProcessBuilder and Runtime.exec fail with "
                    + "CreatePipe error=5, and a console program without pipes ends at once "
                    + "(0xC0000142); JFR records no execution samples - -D" + STARTS_PROCESSES
                    + "=true lets processes run and threads made later be sampled, and leaves "
                    + "those threads open";
        }
        if (linux) {
            return "not dumpable: no ptrace, no /proc/<pid>/mem, no core dump; " + ATTACH;
        }
        return "PT_DENY_ATTACH: no debugger; " + ATTACH;
    }

    /** Whether the process was closed - for the diagnostics and the tests. */
    public static boolean closed() {
        return PROCESS.closed(MODE);
    }

    /**
     * Why closing the process failed, where it was tried and only warned
     * about; null where it worked, was not tried yet, or was not asked for.
     */
    public static String closeRefused() {
        return PROCESS.refused(MODE);
    }

    /** Whether the process is not dumpable now: Linux's own answer, for tests and diagnostics. */
    public static boolean notDumpableNow() {
        try {
            return Platform.isLinux() && (int) prctl().invokeExact(PR_GET_DUMPABLE, 0L) == 0; // mutation-equivalent: a test JVM is dumpable; the other answer is the child JVM's, in SecretMemoryTest
        } catch (Throwable t) {
            return false;
        }
    }

    /** Null when done, else why not. */
    private static String close() {
        try {
            if (Platform.isLinux()) { // mutation-equivalent: closing this JVM would close it for every test after; a child JVM proves it, in SecretMemoryTest
                int result = (int) prctl().invokeExact(PR_SET_DUMPABLE, 0L);
                return result == 0 ? null : "prctl(PR_SET_DUMPABLE) failed"; // mutation-equivalent: as above - prctl does not fail for a process setting its own flag
            }
            if (Platform.isWindows()) {
                return restrictDacl();
            }
            if (Platform.isMac()) {
                return denyAttach();
            }
            return "there is no way to do it known here on " + System.getProperty("os.name");
        } catch (Throwable t) {
            return "the call failed: " + t;
        }
    }

    private static MethodHandle prctl() {
        Linker linker = Linker.nativeLinker();
        // int prctl(int option, unsigned long arg2, ...);
        return linker.downcallHandle(linker.defaultLookup().find("prctl").orElseThrow(), // mutation-equivalent: a null handle is a Throwable caught as "not dumpable: no"; the answer that counts is the child JVM's, in SecretMemoryTest
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_LONG), Linker.Option.firstVariadicArg(1));
    }

    private static String denyAttach() throws Throwable {
        Linker linker = Linker.nativeLinker();
        // int ptrace(int request, pid_t pid, caddr_t addr, int data);
        MethodHandle ptrace = linker.downcallHandle(linker.defaultLookup().find("ptrace")
                        .orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
        int result = (int) ptrace.invokeExact(PT_DENY_ATTACH, 0, MemorySegment.NULL, 0);
        return result == 0 ? null : "ptrace(PT_DENY_ATTACH) failed";
    }

    /**
     * The DACL on what is made from now on, on the process and on its threads - in that order,
     * so that no thread is made between the listing and the default. SetSecurityInfo on the
     * process's own pseudo handle, which carries every right whatever the DACL says - the
     * process itself loses nothing; its threads it holds by handles from their creation.
     *
     * <p>The threads are why the default DACL is set: a thread is an object of its own, and
     * with {@code THREAD_SUSPEND_RESUME}, {@code THREAD_GET_CONTEXT} and
     * {@code THREAD_SET_CONTEXT} another process of the user read its registers - key material
     * in the middle of AES-NI - and steered it to write and run what it liked, past the process
     * DACL (measured 11.12.2026: every thread of a closed process opened that way). A thread made
     * without a security descriptor of its own, as the JVM makes them, gets the token's default
     * DACL; so does a process started from here, and its threads. The token object gets a DACL
     * of its own as well ({@code TOKEN_DACL}): its usual one grants the user every right, and
     * the process DACL keeps the query access that opens the token - another process of the
     * user could otherwise put the default back, and every thread made after that is open.
     */
    private static String restrictDacl() throws Throwable {
        Linker linker = Linker.nativeLinker();
        try (Arena arena = Arena.ofConfined()) {
            SymbolLookup advapi = SymbolLookup.libraryLookup("advapi32.dll", arena);
            SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32.dll", arena);
            // BOOL ConvertStringSecurityDescriptorToSecurityDescriptorW(LPCWSTR, DWORD,
            //     PSECURITY_DESCRIPTOR*, PULONG);
            MethodHandle parse = linker.downcallHandle(advapi
                            .find("ConvertStringSecurityDescriptorToSecurityDescriptorW").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                            ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
            // BOOL GetSecurityDescriptorDacl(PSECURITY_DESCRIPTOR, LPBOOL, PACL*, LPBOOL);
            MethodHandle daclOf = linker.downcallHandle(advapi
                            .find("GetSecurityDescriptorDacl").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
            // DWORD SetSecurityInfo(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID, PSID,
            //     PACL, PACL);
            MethodHandle set = linker.downcallHandle(advapi.find("SetSecurityInfo").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                            ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
            // HLOCAL LocalFree(HLOCAL);
            MethodHandle free = linker.downcallHandle(kernel.find("LocalFree").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS));

            if (!STARTS) {
                String failed = withDacl(arena, parse, daclOf, free, TOKEN_DACL,
                        tokenAcl -> withDacl(arena, parse, daclOf, free, DEFAULT_DACL,
                                acl -> defaultDacl(linker, advapi, kernel, set, arena, tokenAcl,
                                        acl)));
                if (failed != null) {
                    return failed;
                }
            }
            // From here a refusal leaves the process partly closed - not opened again,
            // which would weaken it, but said as it is: what a step after the token's
            // default DACL leaves, processes it cannot start included.
            String partly = STARTS ? "" : "; the process is left partly closed: threads made "
                    + "from now on are, and it cannot start processes (-D" + STARTS_PROCESSES
                    + "=true lets it)";
            String process = withDacl(arena, parse, daclOf, free, WINDOWS_DACL, dacl -> {
                int error = (int) set.invokeExact(SELF, SE_KERNEL_OBJECT, PROTECTED_DACL,
                        MemorySegment.NULL, MemorySegment.NULL, dacl, MemorySegment.NULL);
                return error == 0 ? null : "SetSecurityInfo failed with error " + error;
            });
            if (process != null) {
                return process + partly;
            }
            // A second pass over the threads there are then, when the first left one
            // open: a thread that ended between the listing and the DACL fails the
            // set and counted as left (security-platforms, windows-x64, 19.12.2026).
            // An ended thread is not listed again; one that is still there and
            // still refused counts in the second pass as in the first.
            String threads = withDacl(arena, parse, daclOf, free, THREAD_DACL, acl -> {
                String first = closeThreads(linker, kernel, set, arena, acl);
                return first == null ? null : closeThreads(linker, kernel, set, arena, acl);
            });
            return threads == null ? null : threads + "; the process itself is closed"
                    + (STARTS ? "" : ", threads made from now on too, and it cannot start "
                    + "processes (-D" + STARTS_PROCESSES + "=true lets it)");
        }
    }

    @FunctionalInterface
    private interface ApplyDacl {
        String apply(MemorySegment acl) throws Throwable;
    }

    private static String withDacl(Arena arena, MethodHandle parse, MethodHandle daclOf,
                                   MethodHandle free, String text, ApplyDacl apply) throws Throwable {
        MemorySegment sddl = arena.allocate((text.length() + 1L) * 2, 2);
        for (int i = 0; i < text.length(); i++) {
            sddl.set(ValueLayout.JAVA_CHAR, 2L * i, text.charAt(i));
        }
        MemorySegment descriptorOut = arena.allocate(ValueLayout.ADDRESS);
        if ((int) parse.invokeExact(sddl, 1, descriptorOut, MemorySegment.NULL) == 0) {
            return "the security descriptor could not be built";
        }
        MemorySegment descriptor = descriptorOut.get(ValueLayout.ADDRESS, 0);
        try {
            MemorySegment present = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment daclOut = arena.allocate(ValueLayout.ADDRESS);
            MemorySegment defaulted = arena.allocate(ValueLayout.JAVA_INT);
            if ((int) daclOf.invokeExact(descriptor, present, daclOut, defaulted) == 0
                    || present.get(ValueLayout.JAVA_INT, 0) == 0) {
                return "the security descriptor has no DACL";
            }
            MemorySegment dacl = daclOut.get(ValueLayout.ADDRESS, 0);
            return apply.apply(dacl);
        } finally {
            MemorySegment _ = (MemorySegment) free.invokeExact(descriptor);
        }
    }

    /** GetCurrentProcess(): a pseudo handle with every right. */
    private static final MemorySegment SELF = MemorySegment.ofAddress(-1L);
    private static final int SE_KERNEL_OBJECT = 6;
    /** DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION. */
    private static final int PROTECTED_DACL = 0x4 | 0x80000000;
    private static final int TOKEN_ADJUST_DEFAULT = 0x0080;
    /** TOKEN_INFORMATION_CLASS TokenDefaultDacl. */
    private static final int TOKEN_DEFAULT_DACL = 6;
    private static final int TH32CS_SNAPTHREAD = 0x4;
    /** sizeof(THREADENTRY32): dwSize, cntUsage, th32ThreadID, th32OwnerProcessID, two LONGs, dwFlags. */
    private static final int THREADENTRY32 = 28;
    private static final int WRITE_DAC = 0x40000;
    /** THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT: what hijacks a thread. */
    private static final int THREAD_HIJACK = 0x0002 | 0x0008 | 0x0010;
    /** OpenThread on a thread that has ended since it was listed. */
    private static final int ERROR_INVALID_PARAMETER = 87;

    /**
     * The token's default DACL: what a thread or process made from now on without one gets -
     * after the token's own DACL, which keeps other processes of the user from setting the
     * default back. In that order, through one handle opened with both rights: once its own
     * DACL is set nobody else opens the token to change the default, and the handle keeps what
     * it was opened with.
     */
    private static String defaultDacl(Linker linker, SymbolLookup advapi, SymbolLookup kernel,
                                      MethodHandle set, Arena arena, MemorySegment tokenDacl,
                                      MemorySegment dacl) throws Throwable {
        // BOOL OpenProcessToken(HANDLE, DWORD, PHANDLE);
        MethodHandle openToken = linker.downcallHandle(advapi.find("OpenProcessToken")
                        .orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                        ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        // BOOL SetTokenInformation(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD);
        MethodHandle setToken = linker.downcallHandle(advapi.find("SetTokenInformation")
                        .orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                        ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
        MethodHandle close = closeHandle(linker, kernel);
        MemorySegment tokenOut = arena.allocate(ValueLayout.ADDRESS);
        if ((int) openToken.invokeExact(SELF, TOKEN_ADJUST_DEFAULT | WRITE_DAC, tokenOut) == 0) {
            return "the process token could not be opened to set its DACL and its default DACL";
        }
        MemorySegment token = tokenOut.get(ValueLayout.ADDRESS, 0);
        try {
            int error = (int) set.invokeExact(token, SE_KERNEL_OBJECT, PROTECTED_DACL,
                    MemorySegment.NULL, MemorySegment.NULL, tokenDacl, MemorySegment.NULL);
            if (error != 0) {
                return "SetSecurityInfo on the process token failed with error " + error;
            }
            MemorySegment info = arena.allocate(ValueLayout.ADDRESS);   // TOKEN_DEFAULT_DACL
            info.set(ValueLayout.ADDRESS, 0, dacl);
            if ((int) setToken.invokeExact(token, TOKEN_DEFAULT_DACL, info,
                    (int) ValueLayout.ADDRESS.byteSize()) == 0) {
                return "the token's default DACL could not be set";
            }
            return null;
        } finally {
            int _ = (int) close.invokeExact(token);
        }
    }

    /** The DACL on every thread of this process there is now. */
    private static String closeThreads(Linker linker, SymbolLookup kernel, MethodHandle set,
                                       Arena arena, MemorySegment dacl) throws Throwable {
        // HANDLE CreateToolhelp32Snapshot(DWORD, DWORD);
        MethodHandle snapshot = linker.downcallHandle(kernel.find("CreateToolhelp32Snapshot")
                        .orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_INT));
        // BOOL Thread32First(HANDLE, LPTHREADENTRY32); BOOL Thread32Next(...);
        FunctionDescriptor walk = FunctionDescriptor.of(ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS, ValueLayout.ADDRESS);
        MethodHandle first = linker.downcallHandle(kernel.find("Thread32First").orElseThrow(),
                walk);
        MethodHandle next = linker.downcallHandle(kernel.find("Thread32Next").orElseThrow(),
                walk);
        // HANDLE OpenThread(DWORD, BOOL, DWORD);
        Linker.Option lastError = Linker.Option.captureCallState("GetLastError");
        StructLayout stateLayout = Linker.Option.captureStateLayout();
        MethodHandle openThread = linker.downcallHandle(kernel.find("OpenThread").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_INT, ValueLayout.JAVA_INT), lastError);
        MethodHandle close = closeHandle(linker, kernel);
        MemorySegment state = arena.allocate(stateLayout);
        java.lang.invoke.VarHandle errorOf = stateLayout.varHandle(
                MemoryLayout.PathElement.groupElement("GetLastError"));

        MemorySegment threads = (MemorySegment) snapshot.invokeExact(TH32CS_SNAPTHREAD, 0);
        if (threads.address() == -1L) {                       // INVALID_HANDLE_VALUE
            return "the process's threads could not be listed";
        }
        try {
            int pid = (int) ProcessHandle.current().pid();
            MemorySegment entry = arena.allocate(THREADENTRY32, 4);
            entry.set(ValueLayout.JAVA_INT, 0, THREADENTRY32);
            int left = 0;
            for (int more = (int) first.invokeExact(threads, entry); more != 0;
                    more = (int) next.invokeExact(threads, entry)) {
                if (entry.get(ValueLayout.JAVA_INT, 12) != pid) {
                    continue;
                }
                int id = entry.get(ValueLayout.JAVA_INT, 8);
                MemorySegment thread = (MemorySegment) openThread.invokeExact(state, WRITE_DAC, 0,
                        id);
                if (thread.equals(MemorySegment.NULL)) {
                    if ((int) errorOf.get(state, 0L) == ERROR_INVALID_PARAMETER) {
                        continue;                                 // ended since it was listed
                    }
                    // Made after the default DACL, and closed by it - also to this process,
                    // which is why WRITE_DAC is refused. Asked as another process of the user
                    // would ask, to hijack it: refused too, or it counts as left open.
                    MemorySegment probe = (MemorySegment) openThread.invokeExact(state,
                            THREAD_HIJACK, 0, id);
                    if (!probe.equals(MemorySegment.NULL)) {
                        int _ = (int) close.invokeExact(probe);
                        left++;
                    }
                    continue;
                }
                try {
                    int error = (int) set.invokeExact(thread, SE_KERNEL_OBJECT, PROTECTED_DACL,
                            MemorySegment.NULL, MemorySegment.NULL, dacl, MemorySegment.NULL);
                    if (error != 0) {
                        left++;
                    }
                } finally {
                    int _ = (int) close.invokeExact(thread);
                }
            }
            return left == 0 ? null : left + " of the process's threads could not be closed";
        } finally {
            int _ = (int) close.invokeExact(threads);
        }
    }

    // BOOL CloseHandle(HANDLE);
    private static MethodHandle closeHandle(Linker linker, SymbolLookup kernel) {
        return linker.downcallHandle(kernel.find("CloseHandle").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
    }
}
