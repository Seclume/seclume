package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * The statement cache size a resumed connection takes from the facts the
 * giving connection wrote down: the default when none was written, the size
 * when one was, and a refusal with a reason for anything else.
 */
class ResumedStatementCacheSizeTest {

    @Test
    void noneWrittenDownIsTheDefault() {
        assertEquals(SeclumeUrl.DEFAULT_STATEMENT_CACHE, PgConnection.statementCacheSize(null));
    }

    @Test
    void aWrittenSizeIsKept() {
        assertEquals(0, PgConnection.statementCacheSize("0"));
        assertEquals(7, PgConnection.statementCacheSize("7"));
        assertEquals(Integer.MAX_VALUE,
                PgConnection.statementCacheSize(Integer.toString(Integer.MAX_VALUE)));
    }

    @Test
    void textThatIsNoSizeIsRefusedWithAReason() {
        IllegalArgumentException notANumber = assertThrows(IllegalArgumentException.class,
                () -> PgConnection.statementCacheSize("many"));
        assertTrue(notANumber.getMessage().contains("not a number"), notANumber.getMessage());
        assertInstanceOf(NumberFormatException.class, notANumber.getCause());

        assertThrows(IllegalArgumentException.class,
                () -> PgConnection.statementCacheSize("99999999999"));

        IllegalArgumentException negative = assertThrows(IllegalArgumentException.class,
                () -> PgConnection.statementCacheSize("-1"));
        assertTrue(negative.getMessage().contains("negative"), negative.getMessage());
    }
}
