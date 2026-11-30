package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** The client-side options a connection writes down beside its transaction state. */
class ConnectionFactsTest {

    @Test
    void factsWithoutOptionsHaveNone() {
        ConnectionFacts facts = new ConnectionFacts(true, false, 2, 0, 0);
        assertEquals(Map.of(), facts.options());
        assertNull(facts.option("connectionTimeZone"));
        assertEquals(facts, ConnectionFacts.fresh(2));
        assertEquals(Map.of(), new ConnectionFacts(true, false, 2, 0, 0, null).options());
    }

    @Test
    void theOptionsAreACopyThatCannotChange() {
        Map<String, String> given = new HashMap<>();
        given.put("zeroDateTimeBehavior", "ROUND");
        ConnectionFacts facts = new ConnectionFacts(true, false, 2, 0, 0, given);
        given.put("zeroDateTimeBehavior", "EXCEPTION");
        assertEquals("ROUND", facts.option("zeroDateTimeBehavior"));
        assertEquals(Map.of("zeroDateTimeBehavior", "ROUND"), facts.options());
        assertThrows(UnsupportedOperationException.class,
                () -> facts.options().put("x", "y"));
    }
}
