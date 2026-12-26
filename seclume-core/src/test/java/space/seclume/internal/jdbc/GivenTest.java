package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;

import org.junit.jupiter.api.Test;

/** A parameter nobody set is refused and named, and is not a NULL. */
class GivenTest {

    @Test
    void theFirstOneMissingIsNamed() {
        Given given = new Given();
        given.at(3);
        given.at(1);
        SQLException refused = assertThrows(SQLException.class, () -> given.all(3));
        assertEquals("07001", refused.getSQLState());
        assertTrue(refused.getMessage().contains("parameter 2 of 3"), refused.getMessage());
        assertDoesNotThrow(() -> given.all(1));
        given.at(2);
        assertDoesNotThrow(() -> given.all(3));
        assertThrows(SQLException.class, () -> given.all(4));
        given.clear();
        assertThrows(SQLException.class, () -> given.all(1));
        assertDoesNotThrow(() -> given.all(0));
        assertDoesNotThrow(() -> given.at(0), "the driver's own message is the better one");
    }

    @Test
    void oneIsAskedForByItsNumber() {
        Given given = new Given();
        given.at(2);
        assertTrue(given.has(2));
        assertFalse(given.has(1));
        assertFalse(given.has(0));
    }
}
