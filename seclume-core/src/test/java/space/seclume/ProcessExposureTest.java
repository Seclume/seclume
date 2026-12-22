package space.seclume;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

/** The rules of {@link ProcessExposure}, on made-up command lines. */
class ProcessExposureTest {

    /** As if closing the process worked, where it was asked for. */
    private static Map<String, ProcessExposure.Severity> found(List<String> arguments,
            Map<String, String> properties, boolean serialFilter, String coreLimit) {
        return found(arguments, properties, serialFilter, coreLimit,
                !"true".equals(properties.get("seclume.dumpable")));
    }

    private static Map<String, ProcessExposure.Severity> found(List<String> arguments,
            Map<String, String> properties, boolean serialFilter, String coreLimit,
            boolean notDumpable) {
        return ProcessExposure.check(arguments, properties::get, serialFilter, coreLimit,
                        notDumpable).stream()
                .collect(Collectors.toMap(ProcessExposure.Finding::id,
                        ProcessExposure.Finding::severity));
    }

    /**
     * Core dumps are named by what the process is: where closing it failed - only a warning
     * by default - or before the first secret, it still writes them.
     */
    @Test
    void coreDumpsAreNamedWhereTheProcessIsStillDumpable() {
        assertEquals(ProcessExposure.Severity.INFO, found(List.of(), Map.of(), true, "unlimited",
                false).get("core-dumps"));
        assertFalse(found(List.of(), Map.of(), true, "unlimited", true).containsKey("core-dumps"));
        assertFalse(found(List.of(), Map.of(), true, "0", false).containsKey("core-dumps"));
    }

    /** A value with spaces around it is read as the hardening reads it. */
    @Test
    void aSettingWithSpacesIsReadAsTheHardeningReadsIt() {
        assertEquals(ProcessExposure.Severity.MEDIUM, found(List.of(),
                Map.of("seclume.dumpable", " true "), true, null, false).get("process-open"));
        assertEquals(ProcessExposure.Severity.MEDIUM, found(List.of(), Map.of("os.name",
                "Windows 11", "seclume.startsProcesses", " TRUE"), true, null, true)
                .get("later-threads-open"));
    }

    @Test
    void aHardenedProcessHasNothingToSay() {
        assertEquals(Map.of(), found(List.of("-XX:-EnableDynamicAgentLoading",
                        "-XX:+DisableAttachMechanism"), Map.of("jdk.serialFilter", "!*"), false,
                "0"));
    }

    /**
     * HotSpot takes the last of a boolean flag given twice: an option file or
     * JAVA_TOOL_OPTIONS first, the command line after it. With the attach
     * mechanism off, no agent can be loaded later.
     */
    @Test
    void aFlagCountsAsItsLastOccurrence() {
        assertTrue(found(List.of("-XX:-EnableDynamicAgentLoading",
                "-XX:+EnableDynamicAgentLoading"), Map.of(), true, null)
                .containsKey("dynamic-agents"));
        assertFalse(found(List.of("-XX:+EnableDynamicAgentLoading",
                "-XX:-EnableDynamicAgentLoading"), Map.of(), true, null)
                .containsKey("dynamic-agents"));
        Map<String, ProcessExposure.Severity> attachOff = found(List.of(
                "-XX:+DisableAttachMechanism"), Map.of(), true, null);
        assertFalse(attachOff.containsKey("dynamic-agents"), attachOff.toString());
        assertFalse(attachOff.containsKey("attach"), attachOff.toString());
        assertTrue(found(List.of("-XX:+DisableAttachMechanism", "-XX:-DisableAttachMechanism"),
                Map.of(), true, null).containsKey("attach"));
        assertFalse(found(List.of("-XX:+HeapDumpBeforeFullGC", "-XX:-HeapDumpBeforeFullGC",
                "-XX:+HeapDumpOnOutOfMemoryError", "-XX:-HeapDumpOnOutOfMemoryError"),
                Map.of(), true, null).keySet().stream().anyMatch(id -> id.contains("heap-dumps")));
    }

    /**
     * Remote JMX may be set up in the management.properties a system property
     * names. The file is not read - it is the application's - but named.
     */
    @Test
    void aManagementConfigFileIsNamed() {
        assertEquals(ProcessExposure.Severity.INFO, found(List.of(), Map.of(
                "com.sun.management.config.file", "/etc/app/management.properties"), true, null)
                .get("jmx-config-file"));
        assertFalse(found(List.of(), Map.of("com.sun.management.config.file", "/m.properties",
                "com.sun.management.jmxremote.port", "9010"), true, null)
                .containsKey("jmx-config-file"), "the port says more");
    }

    /** A process seclume could not close - a warning only, by default - is a finding. */
    @Test
    void aProcessThatCouldNotBeClosedIsAFinding() {
        List<ProcessExposure.Finding> found = ProcessExposure.check(List.of(), Map.<String, String>of()::get,
                true, null, false, "prctl(PR_SET_DUMPABLE) failed");
        ProcessExposure.Finding open = found.stream()
                .filter(f -> f.id().equals("process-not-closed")).findFirst().orElseThrow();
        assertEquals(ProcessExposure.Severity.MEDIUM, open.severity());
        assertTrue(open.what().contains("PR_SET_DUMPABLE"), open.what());
        assertFalse(ProcessExposure.check(List.of(), Map.<String, String>of()::get, true, null,
                false, null).stream().anyMatch(f -> f.id().equals("process-not-closed")));
    }

    /**
     * A listening debugger is HIGH: any local user, or another machine, may
     * drive the JVM. One that dials out is HIGH when it dials another machine -
     * that machine drives it - and MEDIUM to this one.
     */
    @Test
    void aListeningDebuggerIsHighAndAClientOneMedium() {
        assertEquals(ProcessExposure.Severity.HIGH, found(List.of(
                "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005"),
                Map.of(), true, null).get("debug-agent"));
        assertEquals(ProcessExposure.Severity.HIGH, found(List.of(
                "-agentlib:jdwp=transport=dt_socket,server=n,address=ide:5005"),
                Map.of(), true, null).get("debug-agent"));
        // A name that begins like the loopback's address is another machine all the same.
        for (String there : List.of("127.example.org:5005", "127.0.0.1.example.org:5005")) {
            assertEquals(ProcessExposure.Severity.HIGH, found(List.of(
                    "-agentlib:jdwp=transport=dt_socket,server=n,address=" + there),
                    Map.of(), true, null).get("debug-agent"), there);
        }
        for (String here : List.of("localhost:5005", "127.0.0.1:5005", "[::1]:5005", "5005")) {
            assertEquals(ProcessExposure.Severity.MEDIUM, found(List.of(
                    "-agentlib:jdwp=transport=dt_socket,server=n,address=" + here),
                    Map.of(), true, null).get("debug-agent"), here);
        }
        assertEquals("ide", ProcessExposure.jdwpHost("-agentlib:jdwp=address=ide:5005,server=n"));
        assertEquals("", ProcessExposure.jdwpHost("-xrunjdwp:transport=dt_socket"));
        assertTrue(found(List.of("-Xrunjdwp:transport=dt_socket,server=y"), Map.of(), true, null)
                .containsKey("debug-agent"));
    }

    @Test
    void remoteJmxWithoutALoginIsHighWithoutTlsMedium() {
        assertEquals(ProcessExposure.Severity.HIGH, found(List.of(), Map.of(
                "com.sun.management.jmxremote.port", "9010",
                "com.sun.management.jmxremote.authenticate", "false"), true, null).get("jmx-remote"));
        assertEquals(ProcessExposure.Severity.MEDIUM, found(List.of(), Map.of(
                "com.sun.management.jmxremote.port", "9010",
                "com.sun.management.jmxremote.ssl", "false"), true, null).get("jmx-remote"));
        assertFalse(found(List.of(), Map.of("com.sun.management.jmxremote.port", "9010"), true,
                null).containsKey("jmx-remote"));
    }

    @Test
    void agentsFiltersAndDumpsAreNamed() {
        Map<String, ProcessExposure.Severity> found = found(List.of(
                "-XX:+HeapDumpOnOutOfMemoryError", "-XX:+HeapDumpAfterFullGC"), Map.of(), false,
                "unlimited");
        assertEquals(ProcessExposure.Severity.MEDIUM, found.get("dynamic-agents"));
        assertEquals(ProcessExposure.Severity.MEDIUM, found.get("no-serial-filter"));
        assertEquals(ProcessExposure.Severity.MEDIUM, found.get("routine-heap-dumps"));
        assertEquals(ProcessExposure.Severity.INFO, found.get("oom-heap-dumps"));
        assertEquals(ProcessExposure.Severity.INFO, found.get("attach"));
        assertFalse(found.containsKey("core-dumps"), "a closed process leaves no core dump");
        assertFalse(found.containsKey("process-open"));
    }

    /**
     * Closed is the default; opened up, the process may be read and dumped.
     * The attach mechanism is a finding either way: on Linux a process that is
     * not dumpable still answers it (JDK 25, measured 11.12.2026).
     */
    @Test
    void aProcessLeftOpenIsNamedAndAttachIsNamedEitherWay() {
        Map<String, ProcessExposure.Severity> open = found(List.of(),
                Map.of("seclume.dumpable", "true"), true, "unlimited");
        assertEquals(ProcessExposure.Severity.MEDIUM, open.get("process-open"));
        assertEquals(ProcessExposure.Severity.INFO, open.get("core-dumps"));
        assertEquals(ProcessExposure.Severity.INFO, open.get("attach"));
        Map<String, ProcessExposure.Severity> closed = found(List.of(),
                Map.of("seclume.dumpable", "false"), true, "unlimited");
        assertFalse(closed.containsKey("process-open"));
        assertFalse(closed.containsKey("core-dumps"));
        assertEquals(ProcessExposure.Severity.INFO, closed.get("attach"));
        assertFalse(found(List.of("-XX:+DisableAttachMechanism"), Map.of(), true, "0")
                .containsKey("attach"));
    }

    /** Windows: starting processes leaves the threads made later open - a weakening, named. */
    @Test
    void startingProcessesIsNamedOnWindows() {
        assertEquals(ProcessExposure.Severity.MEDIUM, found(List.of(), Map.of("os.name",
                "Windows 11", "seclume.startsProcesses", "true"), true, null)
                .get("later-threads-open"));
        assertFalse(found(List.of(), Map.of("os.name", "Windows 11"), true, null)
                .containsKey("later-threads-open"));
        assertFalse(found(List.of(), Map.of("os.name", "Linux", "seclume.startsProcesses",
                "true"), true, null).containsKey("later-threads-open"), "it does nothing there");
        assertFalse(found(List.of(), Map.of("os.name", "Windows 11", "seclume.startsProcesses",
                "true", "seclume.dumpable", "true"), true, null).containsKey("later-threads-open"),
                "an open process is named once, as open");
    }

    @Test
    void thisJvmCanBeChecked() {
        List<ProcessExposure.Finding> here = ProcessExposure.check();
        here.forEach(finding -> System.out.println("  " + finding));
        assertTrue(here.stream().allMatch(f -> !f.fix().isBlank() && !f.what().isBlank()));
    }
}
