package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** pgjdbc's {@code currentSchema}: the search path to start with, from URL or DataSource. */
class CurrentSchemaUrlTest {

    private static final String BASE =
            "jdbc:seclume:postgresql://db/app?user=u&provider=file&path=/x";

    @Test
    void theUrlNamesTheSchemaOrTheServerChooses() throws Exception {
        assertNull(SeclumeUrl.settings(BASE, null).currentSchema());
        assertEquals("app_schema",
                SeclumeUrl.settings(BASE + "&currentSchema=app_schema", null).currentSchema());
        SeclumeDataSource source = new SeclumeDataSource();
        assertNull(source.getCurrentSchema());
        source.setUrl(BASE + "&currentSchema=app_schema");
        assertEquals("app_schema", source.getCurrentSchema());
    }

    @Test
    void theDriverNamesTheOption() throws Exception {
        boolean named = false;
        for (java.sql.DriverPropertyInfo info : new SeclumeDriver().getPropertyInfo(BASE, null)) {
            named |= info.name.equals("currentSchema");
        }
        assertTrue(named);
    }
}
