package space.seclume.spring;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * Under -Dseclume.strict=true, log masking that is switched on must work: the
 * start is refused where it masks nothing, as with
 * seclume.logging.redact.strict=true, and a redact.strict=false that says
 * otherwise contradicts strict.
 */
class StrictLogRedactionTest {

    @Test
    void underStrictMaskingThatDoesNotWorkStopsTheStart() {
        assertTrue(SeclumeLogRedactionAutoConfiguration.redactStrict(null, true));
        assertTrue(SeclumeLogRedactionAutoConfiguration.redactStrict(true, true));
    }

    @Test
    void strictAndALenientRedactionContradict() {
        IllegalStateException refused = assertThrows(IllegalStateException.class,
                () -> SeclumeLogRedactionAutoConfiguration.redactStrict(false, true));
        assertTrue(refused.getMessage().contains("contradict"), refused.getMessage());
    }

    @Test
    void withoutStrictTheSettingIsAsItWas() {
        assertFalse(SeclumeLogRedactionAutoConfiguration.redactStrict(null, false));
        assertFalse(SeclumeLogRedactionAutoConfiguration.redactStrict(false, false));
        assertTrue(SeclumeLogRedactionAutoConfiguration.redactStrict(true, false));
    }
}
