package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * {@code -Dseclume.strict=true} turns the heap promise into refusals: every
 * setting that would weaken it is a contradiction, refused before the first
 * secret, and nothing is overridden in silence.
 */
class StrictTest {

    @Test
    void theSettingIsRead() {
        assertEquals(Boolean.FALSE, Strict.parse(null));
        assertEquals(Boolean.FALSE, Strict.parse(" "));
        assertEquals(Boolean.TRUE, Strict.parse(" TRUE "));
        assertEquals(Boolean.FALSE, Strict.parse("false"));
        assertNull(Strict.parse("yes"));
    }

    @Test
    void aValueThatIsNeitherCountsAsAskedFor() {
        // Whoever wrote strict=yes wanted strict: it is held until the value is refused.
        assertTrue(Strict.requested("yes"));
        assertFalse(Strict.INVALID.contains("yes"), "the message does not repeat a value");
        assertTrue(Strict.requested("true"));
        assertFalse(Strict.requested("false"));
        assertFalse(Strict.requested(null));
    }

    @Test
    void everyWeakeningSettingIsRefusedUnderStrict() {
        for (String[] weakening : Strict.WEAKENING) {
            Map<String, String> set = Map.of(weakening[0], weakening[1]);
            String refused = Strict.refusals(set::get, true);
            assertNotNull(refused, weakening[0] + "=" + weakening[1] + " was let through");
            assertTrue(refused.contains(weakening[0] + "=" + weakening[1]), refused);
            assertTrue(refused.contains("no secret is made"), refused);
        }
    }

    @Test
    void theWeakeningSettingsAreThoseThatOpenWhatStrictHolds() {
        Map<String, String> weakening = new java.util.HashMap<>();
        for (String[] entry : Strict.WEAKENING) {
            weakening.put(entry[0], entry[1]);
        }
        assertEquals(Map.of("seclume.mlock", "false", "seclume.mlock.required", "false",
                "seclume.dumpable", "true", "seclume.startsProcesses", "true",
                "seclume.secretmem", "false"), weakening);
    }

    @Test
    void withoutStrictTheSameSettingsAreLeftAlone() {
        for (String[] weakening : Strict.WEAKENING) {
            Map<String, String> set = Map.of(weakening[0], weakening[1]);
            assertNull(Strict.refusals(set::get, false), weakening[0]);
        }
    }

    @Test
    void settingsThatAgreeWithStrictAreNotRefused() {
        Map<String, String> agreeing = Map.of("seclume.mlock", "true",
                "seclume.mlock.required", "true", "seclume.dumpable", "false",
                "seclume.startsProcesses", "false", "seclume.secretmem", "required");
        assertNull(Strict.refusals(agreeing::get, true));
        assertNull(Strict.refusals(Map.<String, String>of()::get, true));
    }

    @Test
    void theWeakValueIsComparedWithoutCaseOrSpaces() {
        assertNotNull(Strict.refusal("seclume.dumpable", " TRUE ", "true", true));
        assertNull(Strict.refusal("seclume.dumpable", "false", "true", true));
    }

    @Test
    void underStrictAPageMustBePinnedAndExcluded() {
        assertTrue(MemoryLock.required(null, true));
        assertTrue(MemoryLock.required("false", true)); // and refused by checkSettings
        assertFalse(MemoryLock.required(null, false));
        assertTrue(MemoryLock.required("true", false));
    }

    @Test
    void theTestsThemselvesRunWithoutStrict() {
        // The suite opens the process (seclume.dumpable=true) for its child JVMs; under
        // strict every secret of the suite would be refused.
        assertFalse(Strict.requested());
    }
}
