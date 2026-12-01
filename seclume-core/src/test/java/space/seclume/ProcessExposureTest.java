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

    private static Map<String, ProcessExposure.Severity> found(List<String> arguments,
            Map<String, String> properties, boolean serialFilter, String coreLimit) {
        return ProcessExposure.check(arguments, properties::get, serialFilter, coreLimit).stream()
                .collect(Collectors.toMap(ProcessExposure.Finding::id,
                        ProcessExposure.Finding::severity));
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
        assertEquals(ProcessExposure.Severity.INFO, found.get("core-dumps"));
    }

    @Test
    void aProcessThatIsNotDumpableHasNoAttachOrCoreFinding() {
        Map<String, ProcessExposure.Severity> found = found(List.of(),
                Map.of("seclume.dumpable", "false"), true, "unlimited");
        assertFalse(found.containsKey("attach"));
        assertFalse(found.containsKey("core-dumps"));
    }

    @Test
    void thisJvmCanBeChecked() {
        List<ProcessExposure.Finding> here = ProcessExposure.check();
        here.forEach(finding -> System.out.println("  " + finding));
        assertTrue(here.stream().allMatch(f -> !f.fix().isBlank() && !f.what().isBlank()));
    }
}
