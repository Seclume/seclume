package space.seclume.internal.jdbc;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.Iterator;

/**
 * Rows as the text a bulk load reads, encoded as they are read - see
 * {@link space.seclume.Bulk}. Two dialects:
 *
 * <ul>
 *   <li>{@link Dialect#POSTGRESQL_CSV}: {@code COPY ... (FORMAT csv)} - NULL
 *       unquoted and empty, every string quoted with {@code "} doubled, so an
 *       empty string is {@code ""}; booleans {@code t}/{@code f};
 *       {@code byte[]} as {@code \x} and hex.</li>
 *   <li>{@link Dialect#MYSQL_LOAD_DATA}: {@code FIELDS TERMINATED BY ','
 *       OPTIONALLY ENCLOSED BY '"' ESCAPED BY ''} - NULL as the bare word,
 *       every string quoted with {@code "} doubled; booleans 1/0. No escape
 *       character at all, so no backslash reaches the statement or the data
 *       with a meaning; a {@code byte[]} or a non-finite float is refused.</li>
 * </ul>
 *
 * <p>A value of any other type fails the read with an {@link IOException}
 * whose cause is the {@link SQLException} ({@code 22005}) - which aborts the
 * COPY or the LOAD DATA, so nothing half-converted is kept.
 */
public final class BulkText extends InputStream {

    public enum Dialect { POSTGRESQL_CSV, MYSQL_LOAD_DATA }

    private final Iterator<Object[]> rows;
    private final int width;
    private final Dialect dialect;
    private byte[] line = new byte[0];
    private int at;
    private long count;
    /** The value refused, once one was: it ended the stream. */
    private SQLException refused;
    /** What the caller's own rows threw, if they broke off: it ended the stream too. */
    private RuntimeException broke;

    public BulkText(Iterator<Object[]> rows, int width, Dialect dialect) {
        this.rows = rows;
        this.width = width;
        this.dialect = dialect;
    }

    /** The rows read so far. */
    public long rows() {
        return count;
    }

    /**
     * {@code failure} as the caller should see it: the refused value's own
     * exception, when one ended the stream, with the load's as its cause.
     *
     * @throws RuntimeException what the caller's rows threw, when they broke off
     */
    public SQLException explain(SQLException failure) {
        if (broke != null) {
            broke.addSuppressed(failure);
            throw broke;
        }
        if (refused == null) {
            return failure;
        }
        SQLException told = new SQLException(refused.getMessage() + " - nothing of the load "
                + "was kept", refused.getSQLState(), failure);
        return told;
    }

    @Override
    public int read() throws IOException {
        if (pending != null) {
            IOException failure = pending;
            pending = null;
            throw failure;
        }
        if (!fill()) {
            return -1;
        }
        return line[at++] & 0xff;
    }

    /**
     * As many rows as fit, not one: a driver flushes what each read gives it, and a row a
     * read made a write of a few dozen bytes each (review, 23.12.2026: 100,000 rows,
     * 100,000 flushes, where 45 full blocks carry the same bytes). A row that fails after
     * some bytes went out in this call ends the next one: the bytes given are the rows
     * before it, whole.
     */
    @Override
    public int read(byte[] into, int offset, int length) throws IOException {
        java.util.Objects.checkFromIndexSize(offset, length, into.length);
        if (pending != null) {
            IOException failure = pending;
            pending = null;
            throw failure;
        }
        if (length == 0) {
            return 0;
        }
        if (!fill()) {
            return -1;
        }
        int n = 0;
        while (n < length) { // mutation-equivalent: full, it leaves by the break below
            int piece = Math.min(length - n, line.length - at);
            System.arraycopy(line, at, into, offset + n, piece);
            at += piece;
            n += piece;
            if (n == length) {
                break;
            }
            try {
                if (!fill()) {
                    break;
                }
            } catch (IOException failed) {
                pending = failed;
                break;
            }
        }
        return n;
    }

    /** A row's failure met after bytes went out: thrown by the next read. */
    private IOException pending;

    private boolean fill() throws IOException {
        while (at >= line.length) {
            try {
                if (!rows.hasNext()) {
                    return false;
                }
                line = encode(space.seclume.Bulk.row(rows.next(), width));
            } catch (SQLException bad) {
                refused = bad;
                throw new IOException(bad.getMessage(), bad);
            } catch (RuntimeException failed) {
                // Past the driver it would leave the load open on the wire, and
                // the next statement would go into it as data.
                broke = failed;
                throw new IOException("the rows to load broke off", failed);
            }
            at = 0;
            count++;
        }
        return true;
    }

    private byte[] encode(Object[] row) throws SQLException {
        StringBuilder text = new StringBuilder(32 * row.length); // mutation-equivalent: a first capacity, it grows
        for (int i = 0; i < row.length; i++) {
            if (i > 0) {
                text.append(',');
            }
            field(text, row[i], i + 1);
        }
        text.append('\n');
        return text.toString().getBytes(StandardCharsets.UTF_8); // seclume-allow: the caller's bulk rows, encoded for the load, not a secret
    }

    private void field(StringBuilder text, Object value, int column) throws SQLException {
        boolean mysql = dialect == Dialect.MYSQL_LOAD_DATA;
        switch (value) {
            case null -> text.append(mysql ? "NULL" : "");
            case String s -> quoted(text, wellFormed(s, column));
            case Character c -> quoted(text, wellFormed(c.toString(), column));
            case Boolean b -> text.append(mysql ? (b ? "1" : "0") : (b ? "t" : "f"));
            case java.math.BigDecimal d -> text.append(TextNumber.writable(d).toPlainString());
            case Double d when mysql && !Double.isFinite(d) -> throw refused(value, column);
            case Float f when mysql && !Float.isFinite(f) -> throw refused(value, column);
            case Byte _, Short _, Integer _, Long _, Float _, Double _,
                 java.math.BigInteger _ -> text.append(value); // seclume-allow: a value an application loads, never a secret
            case byte[] bytes when !mysql -> {
                text.append("\\x");
                for (byte b : bytes) {
                    text.append(Character.forDigit((b >> 4) & 0xf, 16))
                            .append(Character.forDigit(b & 0xf, 16));
                }
            }
            case java.sql.Timestamp t -> quoted(text, mysql ? dateTime(t.toLocalDateTime())
                    : PostgresTime.of(t));
            case java.sql.Date d -> quoted(text, mysql ? d.toLocalDate().toString()
                    : PostgresTime.of(d.toLocalDate()));
            case java.sql.Time t -> quoted(text, time(t.toLocalTime()));
            case java.time.LocalDate d -> quoted(text, mysql ? d.toString()
                    : PostgresTime.of(d));
            case java.time.LocalTime t -> quoted(text, time(t));
            case java.time.LocalDateTime t -> quoted(text, mysql ? dateTime(t)
                    : PostgresTime.of(t));
            // MySQL's DATETIME has no zone: a moment is refused there rather
            // than placed in one.
            case java.time.OffsetDateTime t when !mysql -> quoted(text, PostgresTime.of(t));
            case java.time.ZonedDateTime t when !mysql -> quoted(text,
                    PostgresTime.of(t.toOffsetDateTime()));
            case java.time.OffsetTime t when !mysql -> quoted(text, t.format(
                    java.time.format.DateTimeFormatter.ISO_OFFSET_TIME));
            case java.time.Instant t when !mysql -> quoted(text, t.toString());
            case java.util.UUID u -> quoted(text, u.toString());
            default -> throw refused(value, column);
        }
    }

    /** Seconds always written: {@code LocalTime.toString} leaves them out at :00. */
    private static String time(java.time.LocalTime time) {
        return time.format(java.time.format.DateTimeFormatter.ISO_LOCAL_TIME);
    }

    private static String dateTime(java.time.LocalDateTime at) {
        return at.toLocalDate() + " " + time(at.toLocalTime());
    }

    private static void quoted(StringBuilder text, String value) {
        text.append('"').append(value.replace("\"", "\"\"")).append('"');
    }

    /**
     * The text as it is, if UTF-8 can carry it.
     *
     * <p>A lone surrogate has no UTF-8 form, and {@code getBytes} would put a
     * question mark in its place - a different value, loaded without a word.
     * Refused instead, naming the column and never the text.
     */
    private static String wellFormed(String value, int column) throws SQLException {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isHighSurrogate(c) && i + 1 < value.length()
                    && Character.isLowSurrogate(value.charAt(i + 1))) {
                i++;
            } else if (Character.isSurrogate(c)) {
                throw new SQLException("column " + column + ": the text has a lone UTF-16 "
                        + "surrogate at position " + i + ", which UTF-8 cannot carry", "22021");
            }
        }
        return value;
    }

    private SQLException refused(Object value, int column) {
        return new SQLException("column " + column + ": a " + value.getClass().getName()
                + " is not loaded by " + (dialect == Dialect.MYSQL_LOAD_DATA
                ? "LOAD DATA - a string, a finite number, a boolean, a local date or time or a "
                        + "UUID is"
                : "COPY - a string, a number, a boolean, a date or time, a UUID or a byte[] is"),
                "22005");
    }
}
