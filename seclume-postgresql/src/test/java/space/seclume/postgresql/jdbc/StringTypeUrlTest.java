package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;

import org.junit.jupiter.api.Test;

/**
 * pgjdbc's {@code stringtype}: {@code unspecified} is what seclume does at
 * any setting; {@code varchar} and anything else are refused, not ignored.
 */
class StringTypeUrlTest {

    private static final String BASE =
            "jdbc:seclume:postgresql://db/app?user=u&provider=file&path=/x";

    @Test
    void unspecifiedIsTaken() throws Exception {
        SeclumeUrl.settings(BASE + "&stringtype=unspecified", null);
        SeclumeUrl.settings(BASE + "&stringtype=UNSPECIFIED", null);
        SeclumeUrl.settings(BASE, null);
        SeclumeDataSource source = new SeclumeDataSource();
        source.setStringType("unspecified");
        assertEquals("unspecified", source.getStringType());
    }

    @Test
    void varcharIsRefusedWithTheReason() {
        SQLException refused = assertThrows(SQLException.class,
                () -> SeclumeUrl.settings(BASE + "&stringtype=varchar", null));
        assertEquals("08001", refused.getSQLState());
        assertTrue(refused.getMessage().contains("unspecified"), refused.getMessage());
        assertThrows(SQLException.class, () -> new SeclumeDataSource().setStringType("varchar"));
        assertThrows(SQLException.class, () -> new SeclumeDataSource()
                .setUrl(BASE + "&stringtype=varchar"));
    }

    @Test
    void anUnknownValueIsRefused() {
        SQLException refused = assertThrows(SQLException.class,
                () -> SeclumeUrl.settings(BASE + "&stringtype=bogus", null));
        assertEquals("08001", refused.getSQLState());
    }

    @Test
    void theDriverNamesTheOption() throws Exception {
        boolean named = false;
        for (java.sql.DriverPropertyInfo info : new SeclumeDriver().getPropertyInfo(BASE, null)) {
            named |= info.name.equals("stringtype");
        }
        assertTrue(named);
    }
}
