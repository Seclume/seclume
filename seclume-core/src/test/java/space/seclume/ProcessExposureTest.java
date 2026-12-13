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

    @Test
    void aListeningDebuggerIsHighAndAClientOneMedium() {
        assertEquals(ProcessExposure.Severity.HIGH, found(List.of(
                "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005"),
                Map.of(), true, null).get("debug-agent"));
        assertEquals(ProcessExposure.Severity.MEDIUM, found(List.of(
                "-agentlib:jdwp=transport=dt_socket,server=n,address=ide:5005"),
                Map.of(), true, null).get("debug-agent"));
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
