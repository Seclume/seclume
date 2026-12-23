package space.seclume.oracle.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.SQLException;
import java.util.Properties;

import org.junit.jupiter.api.Test;

/**
 * {@code sessionUser} goes into the login message as a name: it travels from
 * the URL into the settings, and anything that is not a plain Oracle name is
 * refused before a connection is made.
 */
class OraUrlSessionUserTest {

    private static final String BASE = "jdbc:seclume:oracle://db:1521/FREEPDB1"
            + "?user=pool_login&provider=file&path=/run/secrets/db";

    @Test
    void isNoneUnlessGiven() throws Exception {
        assertNull(OraUrl.settings(BASE, null).sessionUser());
        assertNull(OraUrl.settings(BASE + "&sessionUser=", null).sessionUser());
    }

    @Test
    void travelsFromTheUrlIntoTheSettings() throws Exception {
        assertEquals("app_user", OraUrl.settings(BASE + "&sessionUser=app_user", null).sessionUser());
        Properties properties = new Properties();
        properties.setProperty("sessionUser", "APP$2");
        assertEquals("APP$2", OraUrl.settings(BASE, properties).sessionUser());
    }

    @Test
    void refusesWhatIsNotAPlainName() {
        for (String bad : new String[] {"1app", "app user", "app\"", "app;drop", "a".repeat(129)}) {
            assertThrows(SQLException.class,
                    () -> OraUrl.settings(BASE + "&sessionUser="
                            + java.net.URLEncoder.encode(bad, java.nio.charset.StandardCharsets.UTF_8),
                            null), bad);
        }
    }

    @Test
    void theDataSourceCarriesItToo() throws Exception {
        OraDataSource source = new OraDataSource();
        source.setSessionUser("app_user");
        assertEquals("app_user", source.getSessionUser());
        source.setSessionUser(" ");
        assertNull(source.getSessionUser());
    }
}
