package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Time;
import java.time.LocalDateTime;
import java.time.LocalTime;

import org.junit.jupiter.api.Test;

/**
 * mssql-jdbc's {@code sendTimeAsDatetime}: on by default, a {@code java.sql.Time}
 * goes as a date and time on 1970-01-01.
 */
class SendTimeAsDatetimeTest {

    private static final String BASE = "jdbc:seclume:sqlserver://db/app?user=u&provider=file&path=/x";

    @Test
    void onByDefaultAndOffWhenTold() throws Exception {
        assertTrue(TdsUrl.sendTimeAsDatetime(BASE, null));
        assertFalse(TdsUrl.sendTimeAsDatetime(BASE + "&sendTimeAsDatetime=false", null));
        TdsDataSource source = new TdsDataSource();
        assertTrue(source.isSendTimeAsDatetime());
        source.setUrl(BASE + "&sendTimeAsDatetime=false");
        assertFalse(source.isSendTimeAsDatetime());
    }

    @Test
    void aTimeGoesOnTheEpochDayKeepingItsMilliseconds() {
        Time time = new Time(Time.valueOf("10:00:00").getTime() + 123);
        assertEquals(LocalDateTime.of(1970, 1, 1, 10, 0, 0, 123_000_000),
                TdsConnection.bindable(time, true));
        assertSame(time, TdsConnection.bindable(time, false), "off: the time as it is");
        LocalTime local = LocalTime.of(10, 0);
        assertSame(local, TdsConnection.bindable(local, true), "only java.sql.Time, as there");
    }

    @Test
    void theDriverNamesTheOption() throws Exception {
        boolean named = false;
        for (java.sql.DriverPropertyInfo info : new TdsDriver().getPropertyInfo(BASE, null)) {
            named |= info.name.equals("sendTimeAsDatetime");
        }
        assertTrue(named);
    }
}
