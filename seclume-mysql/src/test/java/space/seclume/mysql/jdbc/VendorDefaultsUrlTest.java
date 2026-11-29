package space.seclume.mysql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.time.ZoneId;

import org.junit.jupiter.api.Test;

/**
 * Connector/J's {@code useAffectedRows} and {@code connectionTimeZone}, read
 * as Connector/J reads them: off and the JVM's zone by default.
 */
class VendorDefaultsUrlTest {

    private static final String BASE = "jdbc:seclume:mysql://db/app?user=u&provider=file&path=/x";

    @Test
    void anUpdateCountsTheRowsItMatchedUnlessTold() throws Exception {
        assertFalse(MyUrl.settings(BASE, null).useAffectedRows());
        assertTrue(MyUrl.settings(BASE + "&useAffectedRows=true", null).useAffectedRows());
        MyDataSource source = new MyDataSource();
        assertFalse(source.isUseAffectedRows());
        source.setUrl(BASE + "&useAffectedRows=true");
        assertTrue(source.isUseAffectedRows());
    }

    @Test
    void theZoneIsTheJvmsUnlessNamed() throws Exception {
        assertEquals(ZoneId.systemDefault(), MyUrl.zone(null));
        assertEquals(ZoneId.systemDefault(), MyUrl.zone("LOCAL"));
        assertEquals(ZoneId.of("UTC"), MyUrl.zone("UTC"));
        assertEquals(ZoneId.of("Europe/Vienna"), MyUrl.zone("Europe/Vienna"));
        assertEquals("Europe/Vienna",
                MyUrl.connectionTimeZone(BASE + "&connectionTimeZone=Europe/Vienna", null));
        MyDataSource source = new MyDataSource();
        source.setUrl(BASE + "&connectionTimeZone=UTC");
        assertEquals("UTC", source.getConnectionTimeZone());
    }

    @Test
    void serverAndAnUnknownZoneAreRefusedNotGuessed() {
        SQLException server = assertThrows(SQLException.class, () -> MyUrl.zone("SERVER"));
        assertEquals("08001", server.getSQLState());
        SQLException unknown = assertThrows(SQLException.class, () -> MyUrl.zone("Mars/Base"));
        assertEquals("08001", unknown.getSQLState());
        assertTrue(unknown.getMessage().contains("Mars/Base"), unknown.getMessage());
    }

    @Test
    void theDriverNamesBothOptions() throws Exception {
        java.util.Set<String> named = new java.util.HashSet<>();
        for (java.sql.DriverPropertyInfo info : new MyDriver().getPropertyInfo(BASE, null)) {
            named.add(info.name);
        }
        assertTrue(named.containsAll(java.util.Set.of("useAffectedRows", "connectionTimeZone")),
                String.valueOf(named));
    }
}
