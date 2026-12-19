package space.seclume.verify;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class HikariMigrationTest {
    @Test
    void standaloneFileIncludesThePoolAndDriverButNoCredentialsOrSql(@TempDir Path dir)
            throws Exception {
        Path file = dir.resolve("hikari.properties");
        Files.writeString(file, """
                jdbcUrl=jdbc:postgresql://db/shop
                username=orders
                password=never-print-this
                maximumPoolSize=9
                minimumIdle=2
                connectionTimeout=1500
                connectionInitSql=SET ROLE never-print-this
                dataSource.ApplicationName=cart
                dataSource.sslmode=verify-full
                dataSource.connectTimeout=4
                """);
        var buffer = new ByteArrayOutputStream();
        try (var stream = new PrintStream(buffer)) {
            assertEquals(1, Migrate.run(file.toString(), stream, stream));
        }
        String text = buffer.toString();
        assertTrue(text.contains("main.url=jdbc:seclume:postgresql://db:5432/shop"
                + "?tls=verify-full&applicationName=cart&connectTimeout=4000"));
        assertTrue(text.contains("main.username=orders"));
        assertTrue(text.contains("main.pool.maximum-pool-size=9"));
        assertTrue(text.contains("main.pool.minimum-idle=2"));
        assertTrue(text.contains("main.pool.connection-timeout=1500ms"));
        assertTrue(text.contains("connection-init-sql omitted"));
        assertFalse(text.contains("never-print-this"));
    }

    @Test
    void springDirectBindingKeepsTheSourcesApart() {
        var result = Migrate.translate(Map.of(
                "app.orders.hikari.jdbc-url", "jdbc:postgresql://db/orders",
                "app.orders.hikari.dataSourceProperties.sslmode", "verify-full",
                "app.orders.hikari.maximumPoolSize", "12",
                "app.reports.hikari.jdbcUrl", "jdbc:postgresql://db/reports?ssl=true",
                "app.reports.hikari.username", "reader",
                "app.reports.hikari.minimum-idle", "1"));
        assertFalse(result.unsafe());
        assertTrue(result.properties().contains("seclume.datasources.orders.pool.maximum-pool-size=12"));
        assertTrue(result.properties().contains("seclume.datasources.reports.username=reader"));
        assertTrue(result.properties().contains("seclume.datasources.reports.pool.minimum-idle=1"));
        assertFalse(result.render().contains("orders.pool.minimum-idle"));
    }

    @Test
    void urlWinsForPgJdbcAndTheConflictIsVisible() {
        var result = Migrate.translate(Map.of("jdbcUrl", "jdbc:postgresql://db/app?sslmode=disable",
                "dataSource.sslmode", "verify-full", "dataSource.password", "jdbc:secret:hidden"));
        assertTrue(result.unsafe());
        assertTrue(result.render().contains("tls=off"));
        assertTrue(result.render().contains("conflicting driver property"));
        assertFalse(result.render().contains("hidden"));
    }

    @Test
    void conflictingSourcesAndUsersAreRefusedWithoutPrintingEitherValue() {
        for (var input : java.util.List.of(
                Map.of("spring.datasource.url", "jdbc:postgresql://db/shop",
                        "spring.datasource.hikari.jdbc-url", "jdbc:postgresql://db/hidden"),
                Map.of("jdbcUrl", "jdbc:postgresql://db/hidden",
                        "spring.datasource.url", "jdbc:postgresql://db/shop"),
                Map.of("jdbcUrl", "jdbc:postgresql://db/app?user=hidden", "username", "other"))) {
            var failure = assertThrows(IllegalArgumentException.class, () -> Migrate.translate(input));
            assertFalse(failure.getMessage().contains("hidden"));
        }
    }

    @Test
    void customTrustCodeIsNotSilentlyLost() {
        var result = Migrate.translate(Map.of("jdbcUrl", "jdbc:postgresql://db/app?ssl=true",
                "dataSource.sslhostnameverifier", "custom.Hidden",
                "dataSource.sslfactory", "other.Hidden"));
        assertTrue(result.unsafe());
        assertTrue(result.render().contains("sslhostnameverifier"));
        assertTrue(result.render().contains("sslfactory"));
        assertFalse(result.render().contains("Hidden"));
    }
}
