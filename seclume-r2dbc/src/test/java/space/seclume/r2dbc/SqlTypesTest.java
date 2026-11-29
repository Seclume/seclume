package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.sql.Types;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.OffsetTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import io.r2dbc.spi.Blob;
import io.r2dbc.spi.Clob;
import reactor.core.publisher.Flux;

/**
 * What R2DBC binds, as JDBC takes it: the SQL type of a typed null, which
 * values are bindable at all, and the form each value reaches setObject in.
 */
class SqlTypesTest {

    private enum Colour { RED }

    @Test
    void aNullsJavaTypeIsItsSqlType() {
        Map<Class<?>, Integer> expected = new java.util.LinkedHashMap<>();
        expected.put(String.class, Types.VARCHAR);
        expected.put(Character.class, Types.VARCHAR);
        expected.put(UUID.class, Types.VARCHAR);
        expected.put(Integer.class, Types.INTEGER);
        expected.put(int.class, Types.INTEGER);
        expected.put(Long.class, Types.BIGINT);
        expected.put(long.class, Types.BIGINT);
        expected.put(java.math.BigInteger.class, Types.BIGINT); // seclume-allow: a bound value's type
        expected.put(Short.class, Types.SMALLINT);
        expected.put(short.class, Types.SMALLINT);
        expected.put(Byte.class, Types.TINYINT);
        expected.put(byte.class, Types.TINYINT);
        expected.put(Boolean.class, Types.BOOLEAN);
        expected.put(boolean.class, Types.BOOLEAN);
        expected.put(Double.class, Types.DOUBLE);
        expected.put(double.class, Types.DOUBLE);
        expected.put(Float.class, Types.REAL);
        expected.put(float.class, Types.REAL);
        expected.put(BigDecimal.class, Types.NUMERIC);
        expected.put(LocalDate.class, Types.DATE);
        expected.put(LocalTime.class, Types.TIME);
        expected.put(OffsetTime.class, Types.TIME_WITH_TIMEZONE);
        expected.put(LocalDateTime.class, Types.TIMESTAMP);
        expected.put(OffsetDateTime.class, Types.TIMESTAMP_WITH_TIMEZONE);
        expected.put(ZonedDateTime.class, Types.TIMESTAMP_WITH_TIMEZONE);
        expected.put(Instant.class, Types.TIMESTAMP_WITH_TIMEZONE);
        expected.put(byte[].class, Types.VARBINARY);
        expected.put(ByteBuffer.class, Types.VARBINARY);
        expected.put(Object.class, Types.OTHER);
        expected.forEach((type, sqlType) -> assertEquals(sqlType, SqlTypes.of(type), type.getName()));
    }

    @Test
    void valuesOfTheDatabasesTypesAreBindableAndOthersAreNot() {
        for (Object value : new Object[] {"text", new StringBuilder("text"), 1, 2L, 1.5,
            BigDecimal.ONE, true, 'c', new byte[] {1}, ByteBuffer.allocate(1), UUID.randomUUID(),
            LocalDate.EPOCH, Instant.EPOCH, Colour.RED, new int[] {1, 2}, new String[] {"a"},
            Blob.from(Flux.empty()), Clob.from(Flux.empty())}) {
            assertTrue(SqlTypes.bindable(value), value.getClass().getName());
        }
        for (Object value : new Object[] {new Object(), String.class, Thread.currentThread(),
            Map.of(), java.util.List.of(1)}) {
            assertFalse(SqlTypes.bindable(value), value.getClass().getName());
        }
    }

    @Test
    void aStreamedBlobOrClobIsReadWhole() {
        Blob blob = Blob.from(Flux.just(ByteBuffer.wrap(new byte[] {1, 2}),
                ByteBuffer.wrap(new byte[] {3})));
        assertArrayEquals(new byte[] {1, 2, 3}, (byte[]) SqlTypes.jdbcValue(blob));
        Clob clob = Clob.from(Flux.just("one ", new StringBuilder("two")));
        assertEquals("one two", SqlTypes.jdbcValue(clob));
    }

    @Test
    void aByteBufferIsItsRemainingBytesAndIsLeftAsItWas() {
        ByteBuffer buffer = ByteBuffer.wrap("xabcx".getBytes(StandardCharsets.US_ASCII), 1, 3);
        assertArrayEquals("abc".getBytes(StandardCharsets.US_ASCII), (byte[]) SqlTypes.jdbcValue(buffer));
        assertEquals(1, buffer.position(), "binding consumed the application's buffer");
        assertEquals(3, buffer.remaining());
    }

    @Test
    void valuesJdbcHasNoTypeForAreConverted() {
        assertEquals("RED", SqlTypes.jdbcValue(Colour.RED));
        Instant instant = Instant.parse("2026-11-28T10:15:30Z");
        assertEquals(OffsetDateTime.of(2026, 11, 28, 10, 15, 30, 0, ZoneOffset.UTC),
                SqlTypes.jdbcValue(instant));
        ZonedDateTime zoned = ZonedDateTime.of(2026, 7, 1, 12, 0, 0, 0, ZoneId.of("Europe/Berlin"));
        assertEquals(zoned.toOffsetDateTime(), SqlTypes.jdbcValue(zoned));
        assertEquals(new BigDecimal("123456789012345678901234567890"),
                SqlTypes.jdbcValue(new java.math.BigInteger("123456789012345678901234567890"))); // seclume-allow: a bound value
    }

    @Test
    void whatJdbcTakesAsItIsGoesThroughUnchanged() {
        for (Object value : new Object[] {"text", 42, LocalDate.EPOCH, BigDecimal.TEN,
            new byte[] {1}, UUID.randomUUID()}) {
            assertSame(value, SqlTypes.jdbcValue(value));
        }
    }
}
