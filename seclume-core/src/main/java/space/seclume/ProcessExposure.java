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
                coreLimit(), space.seclume.internal.ProcessHardening.notDumpableNow());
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
     */
    static List<Finding> check(List<String> arguments, UnaryOperator<String> property,
                               boolean serialFilter, String coreLimit, boolean notDumpable) {
        List<Finding> found = new ArrayList<>();
        for (String argument : arguments) {
            String lower = argument.toLowerCase(Locale.ROOT);
            if (lower.startsWith("-agentlib:jdwp") || lower.startsWith("-xrunjdwp")
                    || lower.startsWith("-agentpath:") && lower.contains("jdwp")) {
                boolean listens = lower.contains("server=y");
                found.add(new Finding("debug-agent", listens ? Severity.HIGH : Severity.MEDIUM,
                        "a JDWP debug agent is loaded (" + argument + ")",
                        "a debugger reads and changes everything in this JVM, and can call into "
                                + "seclume for a secret: remove it outside development"));
            }
        }
        String jmxPort = property.apply("com.sun.management.jmxremote.port");
        if (jmxPort != null) {
            boolean noAuth = "false".equalsIgnoreCase(
                    property.apply("com.sun.management.jmxremote.authenticate"));
            boolean noSsl = "false".equalsIgnoreCase(property.apply("com.sun.management.jmxremote.ssl"));
            if (noAuth || noSsl) {
                found.add(new Finding("jmx-remote", noAuth ? Severity.HIGH : Severity.MEDIUM,
                        "remote JMX on port " + jmxPort + (noAuth ? " without authentication" : "")
                                + (noSsl ? (noAuth ? " and" : "") + " without TLS" : ""),
                        "JMX can take a heap dump and call any MBean: require a login and TLS, or "
                                + "bind it to localhost"));
            }
        }
        if (!arguments.contains("-XX:-EnableDynamicAgentLoading")) {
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
        for (String routine : List.of("-XX:+HeapDumpBeforeFullGC", "-XX:+HeapDumpAfterFullGC")) {
            if (arguments.contains(routine)) {
                found.add(new Finding("routine-heap-dumps", Severity.MEDIUM,
                        "heap dumps are written at every full GC (" + routine + ")",
                        "dumps leave the machine more often than anyone plans: use them only "
                                + "while investigating, and redact them (seclume-heapcheck --watch)"));
            }
        }
        if (arguments.contains("-XX:+HeapDumpOnOutOfMemoryError")) {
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
        if (!arguments.contains("-XX:+DisableAttachMechanism")) {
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
