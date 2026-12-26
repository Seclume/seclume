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
    void malformedLimitsRejectTheHandoverWithoutQuotingTheValue() {
        for (String name : new String[] {"maxResultBytes", "maxResultRows"}) {
            for (String invalid : new String[] {"unknown", "9223372036854775808"}) {
                var facts = new ConnectionFacts(true, false, 2, 0, 0, Map.of(name, invalid));
                var failure = assertThrows(IllegalArgumentException.class, facts::limit);
                assertEquals("invalid result limit for " + name, failure.getMessage());
                assertNull(failure.getCause());
            }
        }
    }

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

    /** A limit on results is a protection: a session handed over had none any more. */
    @Test
    void theResultLimitGoesAlong() {
        Map<String, String> options = new HashMap<>();
        ConnectionFacts.limit(options, ResultLimit.NONE);
        assertEquals(Map.of(), options);
        assertEquals(ResultLimit.NONE, ConnectionFacts.fresh(2).limit());
        ConnectionFacts.limit(options, ResultLimit.of(1000, 20));
        ResultLimit limit = new ConnectionFacts(true, false, 2, 0, 0, options).limit();
        assertEquals(1000, limit.maxBytes());
        assertEquals(20, limit.maxRows());
        assertEquals(0, new ConnectionFacts(true, false, 2, 0, 0,
                Map.of("maxResultRows", "5")).limit().maxBytes());
        assertEquals(0, new ConnectionFacts(true, false, 2, 0, 0,
                Map.of("maxResultBytes", "5")).limit().maxRows());
    }
}
