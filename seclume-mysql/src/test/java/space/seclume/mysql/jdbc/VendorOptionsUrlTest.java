package space.seclume.mysql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.time.ZoneId;

import org.junit.jupiter.api.Test;

/**
 * Connector/J's {@code serverTimezone} and {@code zeroDateTimeBehavior}, read
 * as Connector/J reads them - and refused where it would guess.
 */
class VendorOptionsUrlTest {

    private static final String BASE = "jdbc:seclume:mysql://db/app?user=u&provider=file&path=/x";

    @Test
    void serverTimezoneIsConnectionTimeZoneUnderItsOlderName() throws Exception {
        assertNull(MyUrl.connectionTimeZone(BASE, null));
        assertEquals("UTC", MyUrl.connectionTimeZone(BASE + "&serverTimezone=UTC", null));
        // Both given: connectionTimeZone wins, as in Connector/J.
        assertEquals("Europe/Vienna", MyUrl.connectionTimeZone(
                BASE + "&serverTimezone=UTC&connectionTimeZone=Europe/Vienna", null));
        MyDataSource source = new MyDataSource();
        source.setUrl(BASE + "&serverTimezone=UTC");
        assertEquals("UTC", source.getConnectionTimeZone());
        source = new MyDataSource();
        source.setServerTimezone("America/New_York");
        assertEquals("America/New_York", source.getServerTimezone());
    }

    @Test
    void aMariaDbUrlCarriesTheOptionsToo() throws Exception {
        // They were read under the mysql prefix only, and fell back to their
        // defaults without a word on a mariadb URL.
        String mariadb = "jdbc:seclume:mariadb://db/app?user=u&provider=file&path=/x";
        assertEquals("UTC", MyUrl.connectionTimeZone(mariadb + "&serverTimezone=UTC", null));
        assertEquals("ROUND", MyUrl.zeroDateTimeBehavior(mariadb + "&zeroDateTimeBehavior=ROUND",
                null));
        assertTrue(MyUrl.rewriteBatchedInserts(mariadb + "&rewriteBatchedInserts=true", null));
    }

    @Test
    void theShortZoneIdsAreTakenAsTimeZoneTakesThem() throws Exception {
        // EST is five hours behind all year - a fixed zone or Panama, by JDK.
        java.time.Instant july = java.time.Instant.parse("2026-07-01T00:00:00Z");
        assertEquals(java.time.ZoneOffset.ofHours(-5),
                MyUrl.zone("EST").getRules().getOffset(july));
        assertEquals(ZoneId.of("GMT+2"), MyUrl.zone("GMT+2"));
        SQLException server = assertThrows(SQLException.class, () -> MyUrl.zone("SERVER"));
        assertTrue(server.getMessage().contains("serverTimezone"), server.getMessage());
    }

    @Test
    void zeroDateTimeBehaviorTakesConnectorJsSpellings() throws Exception {
        assertEquals(MyResultSet.ZeroDates.EXCEPTION, MyUrl.zeroDates(null));
        assertEquals(MyResultSet.ZeroDates.EXCEPTION, MyUrl.zeroDates("EXCEPTION"));
        assertEquals(MyResultSet.ZeroDates.ROUND, MyUrl.zeroDates("round"));
        assertEquals(MyResultSet.ZeroDates.CONVERT_TO_NULL, MyUrl.zeroDates("CONVERT_TO_NULL"));
        assertEquals(MyResultSet.ZeroDates.CONVERT_TO_NULL, MyUrl.zeroDates("convertToNull"));
        MyDataSource source = new MyDataSource();
        source.setUrl(BASE + "&zeroDateTimeBehavior=CONVERT_TO_NULL");
        assertEquals("CONVERT_TO_NULL", source.getZeroDateTimeBehavior());
    }

    @Test
    void anUnknownZeroDateTimeBehaviorIsRefusedNotTakenAsTheDefault() {
        SQLException refused = assertThrows(SQLException.class, () -> MyUrl.zeroDates("null"));
        assertEquals("08001", refused.getSQLState());
        SQLException driver = assertThrows(SQLException.class, () -> new MyDriver().connect(
                BASE + "&zeroDateTimeBehavior=bogus", null));
        assertEquals("08001", driver.getSQLState());
    }

    @Test
    void theDriverNamesBothOptions() throws Exception {
        java.util.Set<String> named = new java.util.HashSet<>();
        for (java.sql.DriverPropertyInfo info : new MyDriver().getPropertyInfo(BASE, null)) {
            named.add(info.name);
        }
        assertTrue(named.containsAll(java.util.Set.of("serverTimezone", "zeroDateTimeBehavior")),
                String.valueOf(named));
    }
}
