package space.seclume.sqlserver.jdbc;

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
        Path password = Path.of("..", ".local-mssql-password").toAbsolutePath().normalize();
        Assumptions.assumeTrue(Files.isRegularFile(password));
        String host = System.getProperty("seclume.mssql.host", space.seclume.tck.TestHosts.database());
        int port = Integer.getInteger("seclume.mssql.port", 1433);
        String url = "jdbc:seclume:sqlserver://" + host + ":" + port + "/master?user=sa&trustServerCertificate=true"
                + "&provider=file&path=" + password.toString().replace('\\', '/');
        try (var connection = DriverManager.getConnection(url);
             var setup = connection.createStatement()) {
            setup.execute("set dateformat ymd");
            try (var find = connection.prepareStatement("select count(*) from ("
                    + "select cast('2024-06-01T10:00:00+00:00' as datetimeoffset) as stamp) times where stamp = ?")) {
                find.setObject(1, java.time.OffsetDateTime.parse("2024-06-01T15:45:00+05:45"));
                try (var result = find.executeQuery()) {
                    assertTrue(result.next());
                    assertEquals(1, result.getInt(1));
                }
            }
            try (var find = connection.prepareStatement("select count(*) from ("
                    + "select cast('2024-06-01T15:45:00' as datetime2(6)) as stamp) times where stamp = ?")) {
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
