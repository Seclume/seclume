package space.seclume.oracle.net;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.SQLException;

import org.junit.jupiter.api.Test;

/** A value no bind carries is refused as it is bound, not half way through writing the call. */
class TtcBindsCheckTest {

    @Test
    void anUnknownTypeIsRefusedWhenBound() {
        SQLException refused = assertThrows(SQLException.class,
                () -> TtcBinds.check(new Object()));
        assertEquals("HY004", refused.getSQLState());
        assertDoesNotThrow(() -> TtcBinds.check(null));
        assertDoesNotThrow(() -> TtcBinds.check("text"));
        assertDoesNotThrow(() -> TtcBinds.check(java.time.LocalDate.EPOCH));
    }
}
