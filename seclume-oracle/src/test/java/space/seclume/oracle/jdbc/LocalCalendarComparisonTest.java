package space.seclume.oracle.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Calendar;
import java.util.TimeZone;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

class LocalCalendarComparisonTest {

    @Test
    void theCalendarsWallTimeMatchesAColumnWithoutAZone() throws Exception {
        Path password = Path.of("..", ".local-oracle-password").toAbsolutePath().normalize();
        Assumptions.assumeTrue(Files.isRegularFile(password));
        String host = System.getProperty("seclume.oracle.host", space.seclume.tck.TestHosts.database());
        int port = Integer.getInteger("seclume.oracle.port", 1521);
        String url = "jdbc:seclume:oracle://" + host + ":" + port + "/FREEPDB1?tls=off&user=seclume_test"
                + "&provider=file&path=" + password.toString().replace('\\', '/');
        try (var connection = DriverManager.getConnection(url);
             var setup = connection.createStatement()) {
            setup.execute("alter session set time_zone = '-04:00'");
            try (var find = connection.prepareStatement("select count(*) from ("
                    + "select timestamp '2024-06-01 10:00:00 +00:00' as stamp from dual) times where stamp = ?")) {
                find.setObject(1, java.time.OffsetDateTime.parse("2024-06-01T15:45:00+05:45"));
                try (var result = find.executeQuery()) {
                    assertTrue(result.next());
                    assertEquals(1, result.getInt(1));
                }
            }
            try (var find = connection.prepareStatement("select count(*) from ("
                    + "select timestamp '2024-06-01 15:45:00' as stamp from dual) times where stamp = ?")) {
                Calendar calendar = Calendar.getInstance(TimeZone.getTimeZone("Asia/Kathmandu"));
                find.setTimestamp(1, Timestamp.from(Instant.parse("2024-06-01T10:00:00Z")), calendar);
                try (var result = find.executeQuery()) {
                    assertTrue(result.next());
                    assertEquals(1, result.getInt(1));
                }
            }
        }
    }
}
