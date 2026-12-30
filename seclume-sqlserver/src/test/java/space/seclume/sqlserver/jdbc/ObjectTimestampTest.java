package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Timestamp;
import java.time.LocalDate;
import java.util.List;
import java.util.TimeZone;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.internal.WireBuffer;
import space.seclume.sqlserver.tds.TdsColumn;
import space.seclume.sqlserver.tds.TdsRow;
import space.seclume.sqlserver.tds.TdsTypes;

/** {@code getObject} on a datetime2 is the Timestamp of its text and getTimestamp's, in any zone. */
@Isolated("sets the JVM's default time zone")
class ObjectTimestampTest {

    private static final long TICKS_PER_HOUR = 36_000_000_000L;

    @Test
    void theObjectIsTheTimestampOfTheText() throws Exception {
        TimeZone before = TimeZone.getDefault();
        List<TdsColumn> columns = List.of(new TdsColumn("t", TdsTypes.DATETIME2N, 8, 27, 7, true,
                false, null, null));
        try {
            for (String zone : new String[] {"UTC", "Europe/Vienna", "America/Sao_Paulo",
                    "Australia/Lord_Howe", "Pacific/Apia"}) {
                TimeZone.setDefault(TimeZone.getTimeZone(zone));
                for (LocalDate day : new LocalDate[] {LocalDate.of(1, 1, 1),
                        LocalDate.of(1582, 10, 10), LocalDate.of(1969, 12, 31),
                        LocalDate.of(1970, 1, 1), LocalDate.of(2011, 12, 30),    // Apia has none
                        LocalDate.of(2024, 3, 31), LocalDate.of(2024, 10, 27),
                        LocalDate.of(2024, 10, 6), LocalDate.of(9999, 12, 31)}) {
                    for (int hour = 0; hour < 24; hour++) {
                        same(columns, day, hour * TICKS_PER_HOUR + TICKS_PER_HOUR / 2 + 1);
                    }
                }
            }
        } finally {
            TimeZone.setDefault(before);
        }
    }

    private static void same(List<TdsColumn> columns, LocalDate day, long ticks) throws Exception {
        try (WireBuffer in = new WireBuffer(32); TdsResultBlock block = new TdsResultBlock(columns)) {
            in.putByte((byte) 8);
            in.putUnsignedLe(ticks, 5);
            in.putUnsignedLe(day.toEpochDay() + 719_162, 3);
            in.putByte((byte) 0);                           // and a row of NULL
            TdsRow row = new TdsRow(in, columns);
            int next = row.read(0, false);
            block.append(row);
            row.read(next, false);
            block.append(row);
            try (TdsResultSet rows = new TdsResultSet(block, null)) {
                assertTrue(rows.next());
                Timestamp expected = Timestamp.valueOf(rows.getString(1));
                assertEquals(expected, rows.getObject(1));
                assertEquals(expected, rows.getTimestamp(1));
                assertTrue(rows.next());
                assertNull(rows.getObject(1));
            }
        }
    }
}
