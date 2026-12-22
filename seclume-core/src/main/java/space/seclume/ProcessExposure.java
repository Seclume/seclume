package space.seclume;

import java.io.ObjectInputFilter;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.UnaryOperator;

/**
 * What in this JVM's own start-up lets somebody else read its memory.
 *
 * <p>seclume keeps secrets off the heap and out of dumps. It cannot keep them
 * from code that runs inside the process, or from a debugger attached to it -
 * the threat model says so. But whether this process <i>invites</i> that is a
 * fact about its command line, and cheap to state: a debug agent on a port, JMX
 * without a login, agents that any process of the same user may load, no
 * filter on deserialisation, heap dumps written as routine. Each finding names
 * the setting, why it matters here, and what to change. Nothing is changed;
 * some of these are on for good reasons in development.
 *
 * <p>The Spring Boot starter shows the list in {@code /actuator/seclume} and
 * logs the serious ones at start-up.
 */
public final class ProcessExposure {

    /** How much a finding opens up. */
    public enum Severity {
        /** Another machine can read or drive this JVM. */
        HIGH,
        /** Another process of the same user, or a crafted input, can run code in it. */
        MEDIUM,
        /** Worth knowing; often deliberate. */
        INFO
    }

    /**
     * One finding.
     *
     * @param id       a stable name, for filters and tests
     * @param severity how much it opens up
     * @param what     the setting as it stands
     * @param fix      what to change
     */
    public record Finding(String id, Severity severity, String what, String fix) {
        @Override
        public String toString() {
            return severity + " " + id + ": " + what + " - " + fix;
        }
    }

    private ProcessExposure() {
    }

    /** This JVM, now. */
    public static List<Finding> check() {
        List<String> arguments = ManagementFactory.getRuntimeMXBean().getInputArguments();
        return check(arguments, System::getProperty, ObjectInputFilter.Config.getSerialFilter() != null,
                coreLimit(), space.seclume.internal.ProcessHardening.notDumpableNow(),
                space.seclume.internal.ProcessHardening.closeRefused());
    }

    /** The rules, on given facts, with the process closed as asked - for the tests. */
    static List<Finding> check(List<String> arguments, UnaryOperator<String> property,
                               boolean serialFilter, String coreLimit, boolean notDumpable) {
        return check(arguments, property, serialFilter, coreLimit, notDumpable, null);
    }

    /**
     * The rules, on given facts - for the tests.
     *
     * @param arguments   the JVM's input arguments
     * @param property    a system property, or null
     * @param serialFilter whether a process-wide deserialisation filter is set
     * @param coreLimit   Linux's "Max core file size" soft limit as written in
     *                    /proc/self/limits ("0", "unlimited", a number), or null
     *                    where that is not known
     * @param notDumpable whether the process is not dumpable now - what keeps a core dump from
     *                    being written, whatever the setting asked for (Linux; false elsewhere)
     * @param closeRefused why closing the process failed, where it was tried and only warned
     *                    about; null otherwise
     */
    static List<Finding> check(List<String> arguments, UnaryOperator<String> property,
                               boolean serialFilter, String coreLimit, boolean notDumpable,
                               String closeRefused) {
        List<Finding> found = new ArrayList<>();
        for (String argument : arguments) {
            String lower = argument.toLowerCase(Locale.ROOT);
            if (lower.startsWith("-agentlib:jdwp") || lower.startsWith("-xrunjdwp")
                    || lower.startsWith("-agentpath:") && lower.contains("jdwp")) {
                // Listening, any local user may drive the JVM; dialling out to
                // another machine, that machine does.
                boolean listens = lower.contains("server=y");
                found.add(new Finding("debug-agent",
                        listens || !loopback(jdwpHost(lower)) ? Severity.HIGH : Severity.MEDIUM,
                        "a JDWP debug agent is loaded (" + argument + ")",
                        "a debugger reads and changes everything in this JVM, and can call into "
                                + "seclume for a secret: remove it outside development"));
            }
        }
        String jmxPort = property.apply("com.sun.management.jmxremote.port");
        String jmxFile = property.apply("com.sun.management.config.file");
        if (jmxPort == null && jmxFile != null) {
            // Remote JMX may be set up there. The file is not read: what is in
            // it is the application's, and could be anything.
            found.add(new Finding("jmx-config-file", Severity.INFO,
                    "the management agent takes its settings from " + jmxFile,
                    "remote JMX set up there can take a heap dump and call any MBean: check "
                            + "that it requires a login and TLS, or binds to localhost"));
        }
        if (jmxPort != null) {
            boolean noAuth = "false".equalsIgnoreCase(
                    strip(property.apply("com.sun.management.jmxremote.authenticate")));
            boolean noSsl = "false".equalsIgnoreCase(
                    strip(property.apply("com.sun.management.jmxremote.ssl")));
            if (noAuth || noSsl) {
                found.add(new Finding("jmx-remote", noAuth ? Severity.HIGH : Severity.MEDIUM,
                        "remote JMX on port " + jmxPort + (noAuth ? " without authentication" : "")
                                + (noSsl ? (noAuth ? " and" : "") + " without TLS" : ""),
                        "JMX can take a heap dump and call any MBean: require a login and TLS, or "
                                + "bind it to localhost"));
            }
        }
        // HotSpot takes the last of a flag given twice - JAVA_TOOL_OPTIONS
        // first, the command line after it.
        boolean attachOff = flag(arguments, "DisableAttachMechanism", false);
        if (flag(arguments, "EnableDynamicAgentLoading", true) && !attachOff) {
            found.add(new Finding("dynamic-agents", Severity.MEDIUM,
                    "Java agents may be loaded into the running JVM",
                    "any process of the same user can load code into this one: start with "
                            + "-XX:-EnableDynamicAgentLoading (agents named at start-up still work)"));
        }
        if (!serialFilter && property.apply("jdk.serialFilter") == null) {
            found.add(new Finding("no-serial-filter", Severity.MEDIUM,
                    "no process-wide deserialisation filter (jdk.serialFilter)",
                    "a gadget chain in a deserialised input runs inside this process, where "
                            + "secrets are used: set -Djdk.serialFilter to the classes you expect "
                            + "(or '!*' if nothing is deserialised)"));
        }
        for (String routine : List.of("HeapDumpBeforeFullGC", "HeapDumpAfterFullGC")) {
            if (flag(arguments, routine, false)) {
                found.add(new Finding("routine-heap-dumps", Severity.MEDIUM,
                        "heap dumps are written at every full GC (-XX:+" + routine + ")",
                        "dumps leave the machine more often than anyone plans: use them only "
                                + "while investigating, and redact them (seclume-heapcheck --watch)"));
            }
        }
        if (flag(arguments, "HeapDumpOnOutOfMemoryError", false)) {
            found.add(new Finding("oom-heap-dumps", Severity.INFO,
                    "a heap dump is written on OutOfMemoryError",
                    "useful; have it redacted where it lands (the starter's "
                            + "seclume.heapdump.oom, or seclume-heapcheck --watch)"));
        }
        boolean open = "true".equalsIgnoreCase(strip(property.apply("seclume.dumpable")));
        if (open) {
            found.add(new Finding("process-open", Severity.MEDIUM,
                    "the process is left open to other processes of its user "
                            + "(-Dseclume.dumpable=true)",
                    "they may read its memory, keys the crypto library holds among it: leave "
                            + "seclume.dumpable unset outside a debugging session"));
        }
        String os = property.apply("os.name");
        if (!open && os != null && os.startsWith("Windows")
                && "true".equalsIgnoreCase(strip(property.apply("seclume.startsProcesses")))) {
            found.add(new Finding("later-threads-open", Severity.MEDIUM,
                    "threads made after the first secret, and processes this one starts, are "
                            + "open to other processes of its user (-Dseclume.startsProcesses=true)",
                    "a thread whose registers they read and set runs their code here: leave "
                            + "seclume.startsProcesses unset unless the application starts "
                            + "processes"));
        }
        if (closeRefused != null) {
            found.add(new Finding("process-not-closed", Severity.MEDIUM,
                    "seclume could not close the process to other processes of its user: "
                            + closeRefused,
                    "they may read its memory, keys the crypto library holds among it: find "
                            + "what refused it (a restricted token, a seccomp or LSM policy), or "
                            + "set -Dseclume.dumpable=false to refuse secrets in a process that "
                            + "cannot be closed"));
        }
        if (!attachOff) {
            found.add(new Finding("attach", Severity.INFO,
                    "processes of the same user can attach (jcmd, jmap, seclume-heapcheck --pid)",
                    "the heap has no seclume secret in it, other data it may; on Linux and macOS "
                            + "the attach mechanism is a socket that a closed process still "
                            + "answers: -XX:+DisableAttachMechanism closes it"));
        }
        // What the process is, not what was asked: closing it may have failed (a warning
        // only, unless seclume.dumpable=false), and before the first secret it is not closed yet.
        if (coreLimit != null && !coreLimit.equals("0") && !notDumpable) {
            found.add(new Finding("core-dumps", Severity.INFO,
                    "core dumps are allowed (limit " + coreLimit + ")",
                    "seclume's secret pages are kept out of them; the rest of the process is "
                            + "not: ulimit -c 0, or let seclume close the process (seclume.dumpable "
                            + "unset or false)"));
        }
        return List.copyOf(found);
    }

    private static String strip(String value) {
        return value == null ? null : value.strip();
    }

    /** A boolean {@code -XX} flag as HotSpot takes it: its last occurrence, else its default. */
    static boolean flag(List<String> arguments, String name, boolean byDefault) {
        boolean value = byDefault;
        for (String argument : arguments) {
            if (argument.equals("-XX:+" + name)) {
                value = true;
            } else if (argument.equals("-XX:-" + name)) {
                value = false;
            }
        }
        return value;
    }

    /** The host of a JDWP agent's {@code address=}, "" where it names none (a port alone). */
    static String jdwpHost(String options) {
        java.util.regex.Matcher option = JDWP_ADDRESS.matcher(options);
        if (!option.find()) {
            return "";
        }
        String address = option.group(1);
        int colon = address.lastIndexOf(':');
        return colon < 0 ? "" : address.substring(0, colon);
    }

    /** {@code address=} as the first option ({@code jdwp=address=}) or a later one. */
    private static final java.util.regex.Pattern JDWP_ADDRESS =
            java.util.regex.Pattern.compile("[,=:]address=([^,]*)");

    /**
     * Whether a host is this machine only. No host is: since JDK 9 a JDWP
     * address of a port alone binds to localhost. {@code *} and every other
     * name are not.
     */
    static boolean loopback(String host) {
        String bare = host.startsWith("[") && host.endsWith("]")
                ? host.substring(1, host.length() - 1) : host;
        // An address of 127.0.0.0/8, not a name that begins like one: 127.example.org
        // is wherever its owner says.
        return bare.isEmpty() || bare.equals("localhost") || bare.equals("::1")
                || bare.matches("127(\\.[0-9]{1,3}){1,3}");
    }

    /** The soft core-size limit from /proc/self/limits, or null off Linux. */
    private static String coreLimit() {
        Path limits = Path.of("/proc/self/limits");
        try {
            if (!Files.isReadable(limits)) {
                return null;
            }
            for (String line : Files.readAllLines(limits)) {
                if (line.startsWith("Max core file size")) {
                    String[] fields = line.substring("Max core file size".length()).trim()
                            .split("\\s+");
                    return fields.length > 0 ? fields[0] : null;
                }
            }
        } catch (java.io.IOException | RuntimeException unreadable) {
            return null;
        }
        return null;
    }
}
