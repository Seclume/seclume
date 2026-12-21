package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.temporal.Temporal;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;

import io.r2dbc.spi.Blob;
import io.r2dbc.spi.Clob;
import io.r2dbc.spi.R2dbcNonTransientResourceException;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * A row read straight from the JDBC result set: R2DBC's indexes from 0,
 * java.time for JDBC's java.sql types, a ByteBuffer for bytes, a LOB as its
 * value, and a type asked for that the value is not refused.
 */
class RowTest {

    private static final List<FakeJdbc.Column> COLUMNS = List.of(
            new FakeJdbc.Column("id", Types.INTEGER, "int4"),
            new FakeJdbc.Column("name", Types.VARCHAR, "text"),
            new FakeJdbc.Column("data", Types.VARBINARY, "bytea"),
            new FakeJdbc.Column("created", Types.TIMESTAMP, "timestamp"),
            new FakeJdbc.Column("note", Types.VARCHAR, "text"));

    private static SeclumeRow onFirstRow(FakeJdbc.Table table) throws SQLException {
        ResultSet rows = table.resultSet();
        assertTrue(rows.next());
        return new SeclumeRow(rows, SeclumeRowMetadata.of(rows.getMetaData()));
    }

    private static SeclumeRow row() throws SQLException {
        return onFirstRow(new FakeJdbc.Table(COLUMNS, new Object[] {7, "Ada", new byte[] {1, 2, 3},
            java.sql.Timestamp.valueOf("2026-11-28 10:15:30"), null}));
    }

    @Test
    void valuesComeAsR2dbcHandsThemOut() throws Exception {
        SeclumeRow row = row();
        assertEquals(7, row.get(0));
        assertEquals("Ada", row.get("NAME"));
        assertEquals(ByteBuffer.wrap(new byte[] {1, 2, 3}), row.get(2), "bytes as a ByteBuffer");
        assertEquals(LocalDateTime.of(2026, 11, 28, 10, 15, 30), row.get("created"),
                "a timestamp as java.time");
        assertNull(row.get(4));
        assertSame(row.getMetadata(), row.getMetadata());
        assertEquals("name", row.getMetadata().getColumnMetadata(1).getName());
    }

    @Test
    void aTypeAskedForIsTheDriversConversion() throws Exception {
        SeclumeRow row = row();
        assertEquals(7, row.get(0, Integer.class));
        assertEquals(7, row.get(0, int.class), "a primitive is asked for as its box");
        assertEquals(7L, row.get("id", Long.class));
        assertEquals(new BigDecimal("7"), row.get(0, BigDecimal.class));
        assertEquals("7", row.get(0, String.class));
        assertNull(row.get(4, String.class));
        R2dbcNonTransientResourceException refused = assertThrows(
                R2dbcNonTransientResourceException.class, () -> row.get(1, LocalDate.class),
                "a conversion the driver refuses is an R2DBC exception");
        assertEquals("22018", refused.getSqlState());
    }

    /** byte[] and other arrays, asked for by their class: as the copied row of a script answers them. */
    @Test
    void bytesAndArraysComeAsTheArrayAskedFor() throws Exception {
        List<FakeJdbc.Column> columns = List.of(
                new FakeJdbc.Column("data", Types.VARBINARY, "bytea"),
                new FakeJdbc.Column("empty", Types.VARBINARY, "bytea"),
                new FakeJdbc.Column("none", Types.VARBINARY, "bytea"),
                new FakeJdbc.Column("tags", Types.ARRAY, "_text"));
        Object[] values = {new byte[] {1, 2, 3}, new byte[0], null, new String[] {"a", "b"}};
        SeclumeRow row = onFirstRow(new FakeJdbc.Table(columns, values));
        assertArrayEquals(new byte[] {1, 2, 3}, row.get(0, byte[].class));
        assertArrayEquals(new byte[] {1, 2, 3}, row.get("DATA", byte[].class));
        assertArrayEquals(new byte[0], row.get("empty", byte[].class));
        assertNull(row.get(2, byte[].class));
        assertArrayEquals(new String[] {"a", "b"}, row.get("tags", String[].class));

        io.r2dbc.spi.Row copied = Flux.from(MaterializedResult.ofRows(
                new FakeJdbc.Table(columns, values).resultSet()).map((r, metadata) -> r)).blockFirst();
        for (int i = 0; i < 3; i++) {
            assertArrayEquals(copied.get(i, byte[].class), row.get(i, byte[].class),
                    "a live row and a copied one answer alike");
        }
    }

    @Test
    void bytesComeAsAByteBufferBlobOrTextAsAClob() throws Exception {
        SeclumeRow row = row();
        assertEquals(ByteBuffer.wrap(new byte[] {1, 2, 3}), row.get(2, ByteBuffer.class));
        Blob blob = row.get("data", Blob.class);
        ByteBuffer streamed = Mono.from(blob.stream()).block();
        assertEquals(ByteBuffer.wrap(new byte[] {1, 2, 3}), streamed);
        Clob clob = row.get(1, Clob.class);
        assertEquals("Ada", Flux.from(clob.stream()).map(String::valueOf).collectList().block()
                .stream().reduce("", String::concat));
        assertNull(row.get(4, ByteBuffer.class));
        assertNull(row.get(4, Blob.class));
        assertNull(row.get(4, Clob.class));
    }

    @Test
    void anInterfaceOrAbstractTypeTakesTheValueIfItIsOne() throws Exception {
        SeclumeRow row = row();
        assertEquals(7, row.get(0, Number.class));
        assertEquals("Ada", row.get(1, CharSequence.class));
        assertEquals(LocalDateTime.of(2026, 11, 28, 10, 15, 30), row.get(3, Temporal.class));
        assertNull(row.get(4, CharSequence.class));
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> row.get(1, Number.class));
        assertTrue(refused.getMessage().contains("java.lang.String")
                && refused.getMessage().contains("java.lang.Number"), refused.getMessage());
    }

    @Test
    void anIndexOutsideTheRowOrAnUnknownNameIsRefused() throws Exception {
        SeclumeRow row = row();
        IndexOutOfBoundsException outside = assertThrows(IndexOutOfBoundsException.class,
                () -> row.get(5));
        assertTrue(outside.getMessage().contains("from 0"), outside.getMessage());
        assertThrows(IndexOutOfBoundsException.class, () -> row.get(-1));
        assertThrows(NoSuchElementException.class, () -> row.get("email"));
    }

    @Test
    void aFailingReadIsAnR2dbcException() throws Exception {
        FakeJdbc.Table table = new FakeJdbc.Table(COLUMNS, new Object[] {1, "a", null, null, null});
        ResultSet rows = table.resultSet();
        SeclumeRow row = new SeclumeRow(rows, SeclumeRowMetadata.of(rows.getMetaData()));
        // Not on a row yet: the driver's SQLSTATE 24000, not a raw SQLException.
        io.r2dbc.spi.R2dbcException failed = assertInstanceOf(io.r2dbc.spi.R2dbcException.class,
                assertThrows(RuntimeException.class, () -> row.get(0)));
        assertEquals("24000", failed.getSqlState());
    }

    @Test
    void jdbcsDatesTimesAndBytesAreR2dbcs() throws Exception {
        assertEquals(LocalDate.of(2026, 11, 28),
                SeclumeRow.natural(java.sql.Date.valueOf("2026-11-28")));
        assertEquals(LocalTime.of(10, 15, 30), SeclumeRow.natural(java.sql.Time.valueOf("10:15:30")));
        assertEquals(ByteBuffer.wrap(new byte[] {9}), SeclumeRow.natural(new byte[] {9}));
        assertNull(SeclumeRow.natural(null));
        Object other = new Object();
        assertSame(other, SeclumeRow.natural(other));
    }

    @Test
    void aLobIsReadAsItsValueAndFreed() throws Exception {
        AtomicBoolean blobFreed = new AtomicBoolean();
        java.sql.Blob blob = (java.sql.Blob) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {java.sql.Blob.class}, (self, method, args) -> switch (method.getName()) {
                    case "length" -> 3L;
                    case "getBytes" -> {
                        assertEquals(1L, args[0], "JDBC counts a LOB's bytes from 1");
                        yield new byte[] {4, 5, 6};
                    }
                    case "free" -> {
                        blobFreed.set(true);
                        yield null;
                    }
                    default -> throw new UnsupportedOperationException(method.getName());
                });
        assertEquals(ByteBuffer.wrap(new byte[] {4, 5, 6}), SeclumeRow.natural(blob));
        assertTrue(blobFreed.get(), "the BLOB was not freed");

        AtomicBoolean clobFreed = new AtomicBoolean();
        java.sql.Clob clob = (java.sql.Clob) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {java.sql.Clob.class}, (self, method, args) -> switch (method.getName()) {
                    case "length" -> 5L;
                    case "getSubString" -> "hello";
                    case "free" -> {
                        clobFreed.set(true);
                        yield null;
                    }
                    default -> throw new UnsupportedOperationException(method.getName());
                });
        assertEquals("hello", SeclumeRow.natural(clob));
        assertTrue(clobFreed.get(), "the CLOB was not freed");
    }

    @Test
    void aLobIsFreedEvenWhenReadingItFails() {
        AtomicBoolean freed = new AtomicBoolean();
        java.sql.Blob blob = (java.sql.Blob) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {java.sql.Blob.class}, (self, method, args) -> switch (method.getName()) {
                    case "length" -> throw new SQLException("the LOB locator is gone", "0F001");
                    case "free" -> {
                        freed.set(true);
                        yield null;
                    }
                    default -> throw new UnsupportedOperationException(method.getName());
                });
        assertThrows(SQLException.class, () -> SeclumeRow.natural(blob));
        assertTrue(freed.get(), "a BLOB that failed to read was not freed");
    }
}
