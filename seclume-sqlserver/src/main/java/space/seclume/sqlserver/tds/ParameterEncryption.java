package space.seclume.sqlserver.tds;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.ByteOrder;
import java.sql.SQLException;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import space.seclume.internal.WireBuffer;
import space.seclume.internal.jdbc.JdbcDates;
import space.seclume.internal.jdbc.NativeValue;

/**
 * Parameters for Always Encrypted columns, the writing half of
 * {@link ColumnEncryption}.
 *
 * <p>A value for an encrypted column is put into the form its type has once
 * normalized (rule 1: integers, {@code bit} and {@code smallmoney} as eight
 * bytes, the time types at scale 7, {@code decimal} with all sixteen bytes of
 * magnitude, everything else as a row has it), in native memory, encrypted
 * there under the column's key, and sent as {@code varbinary} - together with
 * the type it was encrypted as and which key it was encrypted with, which the
 * server checks against the column before it stores a byte.
 *
 * <p><b>The declared type has to be the column's, or narrower.</b> The server
 * cannot convert a value it cannot read, so it refuses a parameter whose
 * declaration does not fit the column: {@code decimal} has to match exactly,
 * text and binary may be shorter, the time types less precise, the integers
 * narrower. A value is therefore first declared as narrowly as it allows
 * ({@link #derive}); where that is not the column's type - a {@code decimal},
 * a {@code char} column, a {@code datetime} - the server says which type it
 * wants, and that is used from then on (see {@link #clash}).
 */
public final class ParameterEncryption {

    private ParameterEncryption() {
    }

    /** SQL Server's types, as far as Always Encrypted takes them. */
    public enum Kind {
        BIT, TINYINT, SMALLINT, INT, BIGINT, REAL, FLOAT, DECIMAL, NUMERIC, MONEY, SMALLMONEY,
        DATE, TIME, DATETIME2, DATETIMEOFFSET, DATETIME, SMALLDATETIME,
        CHAR, VARCHAR, NCHAR, NVARCHAR, BINARY, VARBINARY, UNIQUEIDENTIFIER
    }

    /** {@code max} as a length. */
    public static final int MAX = -1;

    /**
     * A declared type.
     *
     * @param length characters or bytes for the text and binary types,
     *               {@link #MAX} for {@code max}; 0 for the others
     * @param precision the precision of {@code decimal} and {@code numeric}
     * @param scale the scale of {@code decimal}, {@code numeric} and the time types
     */
    public record Spec(Kind kind, int length, int precision, int scale) {

        /** As {@code sp_executesql}'s declaration writes it. */
        public String declaration() {
            String name = kind.name().toLowerCase(java.util.Locale.ROOT);
            return switch (kind) {
                case DECIMAL, NUMERIC -> name + "(" + precision + "," + scale + ")";
                case TIME, DATETIME2, DATETIMEOFFSET -> name + "(" + scale + ")";
                case CHAR, VARCHAR, NCHAR, NVARCHAR, BINARY, VARBINARY ->
                        name + "(" + (length == MAX ? "max" : String.valueOf(length)) + ")";
                default -> name;
            };
        }
    }

    /**
     * What the server said of one encrypted parameter.
     *
     * @param spec the type the server took it as - null when its value had
     *             none it could be declared as
     * @param fixed whether that is the only type it takes: the column's type
     *              the server named, or a {@code decimal}, which is never
     *              taken narrower. Otherwise each value is declared as its own
     *              narrowest type, and only a null as {@code spec}
     */
    public record Target(ColumnEncryption.Cek cek, int kind, int normalization, Spec spec,
                         boolean fixed) {
    }

    /** Whether the server takes {@code spec} only as the column's exact type. */
    public static boolean exact(Spec spec) {
        return spec != null && (spec.kind() == Kind.DECIMAL || spec.kind() == Kind.NUMERIC
                || spec.kind() == Kind.MONEY || spec.kind() == Kind.SMALLMONEY);
    }

    /**
     * The encrypted parameters of one statement - null where a parameter is
     * in the clear - and the session's keys to encrypt them with.
     */
    public record Plan(Target[] targets, ColumnEncryption.Session keys, byte[] collation) {

        Target target(int index) {
            return index < targets.length ? targets[index] : null;
        }
    }

    // ---- types --------------------------------------------------------------

    private static final Pattern PLAIN = Pattern.compile(
            "(bit|tinyint|smallint|int|bigint|real|float|money|smallmoney|date|datetime"
                    + "|smalldatetime|uniqueidentifier)");
    private static final Pattern EXACT = Pattern.compile("(decimal|numeric)\\((\\d{1,2}),(\\d{1,2})\\)");
    private static final Pattern SCALED = Pattern.compile("(time|datetime2|datetimeoffset)\\(([0-7])\\)");
    private static final Pattern SIZED = Pattern.compile(
            "(char|varchar|nchar|nvarchar|binary|varbinary)\\((\\d{1,4}|max)\\)");

    /** The number a few digits 0 to 9 stand for; the caller has checked that they are. */
    public static int number(String digits) {
        int number = 0;
        for (int i = 0; i < digits.length(); i++) {
            number = number * 10 + digits.charAt(i) - '0';
        }
        return number;
    }

    /**
     * The type {@code text} names, or null for anything this does not
     * encrypt - and for anything that is not a type at all: it comes from a
     * server message and is only ever one of these.
     */
    public static Spec parse(String text) {
        Matcher m = PLAIN.matcher(text);
        if (m.matches()) {
            return new Spec(Kind.valueOf(m.group(1).toUpperCase(java.util.Locale.ROOT)), 0, 0, 0);
        }
        m = EXACT.matcher(text);
        if (m.matches()) {
            int precision = number(m.group(2));
            int scale = number(m.group(3));
            if (precision < 1 || precision > 38 || scale > precision) {
                return null;
            }
            return new Spec(Kind.valueOf(m.group(1).toUpperCase(java.util.Locale.ROOT)), 0,
                    precision, scale);
        }
        m = SCALED.matcher(text);
        if (m.matches()) {
            return new Spec(Kind.valueOf(m.group(1).toUpperCase(java.util.Locale.ROOT)), 0, 0,
                    m.group(2).charAt(0) - '0');
        }
        m = SIZED.matcher(text);
        if (m.matches()) {
            Kind kind = Kind.valueOf(m.group(1).toUpperCase(java.util.Locale.ROOT));
            boolean wide = kind == Kind.NCHAR || kind == Kind.NVARCHAR;
            boolean fixed = kind == Kind.CHAR || kind == Kind.NCHAR || kind == Kind.BINARY;
            if (m.group(2).equals("max")) {
                return fixed ? null : new Spec(kind, MAX, 0, 0);
            }
            int length = number(m.group(2));
            if (length < 1 || length > (wide ? 4000 : 8000)) {
                return null;
            }
            return new Spec(kind, length, 0, 0);
        }
        return null;
    }

    /** A type, what it is encrypted with - and for text its collation - then the other type. */
    private static final Pattern CLASH = Pattern.compile(
            "Operand type clash: (\\S+) encrypted with \\(.* is incompatible with (\\S+) "
                    + "encrypted with \\(.*", Pattern.DOTALL);
    private static final Pattern COMPARED = Pattern.compile(
            "The data types (\\S+) encrypted with \\(.* and (\\S+) encrypted with \\(.* "
                    + "are incompatible in the .*", Pattern.DOTALL);

    /**
     * The two types of a clash the server reported - a parameter's and its
     * column's - or null when {@code message} is not one. Error 206 names the
     * parameter's first, 402 (a comparison) either way round.
     */
    public static String[] clash(int number, String message) {
        Pattern pattern = number == 206 ? CLASH : number == 402 ? COMPARED : null;
        if (pattern == null || message == null) {
            return null;
        }
        Matcher m = pattern.matcher(message);
        return m.matches() ? new String[] {m.group(1), m.group(2)} : null;
    }

    /**
     * The narrowest declaration {@code value} allows - which the server takes
     * for any column wide enough to hold it - or null for a value no
     * encrypted column takes.
     */
    public static Spec derive(Object value) {
        return switch (value) {
            case null -> new Spec(Kind.NVARCHAR, 1, 0, 0);
            case TdsParameters.TypedNull typed -> ofNull(typed.sqlType());
            case Boolean _ -> new Spec(Kind.BIT, 0, 0, 0);
            case Byte number -> integer(number);
            case Short number -> integer(number);
            case Integer number -> integer(number);
            case Long number -> integer(number);
            case Float _ -> new Spec(Kind.REAL, 0, 0, 0);
            case Double _ -> new Spec(Kind.FLOAT, 0, 0, 0);
            case BigDecimal number -> {
                int scale = Math.max(0, Math.min(number.scale(), 38));
                int digits = Math.max(number.precision() - number.scale() + scale, scale);
                yield new Spec(Kind.DECIMAL, 0, Math.max(1, Math.min(digits, 38)), scale);
            }
            case NativeValue text -> sized(Kind.VARCHAR, text.length(), 8000);
            case String text -> sized(Kind.NVARCHAR, text.length(), 4000);
            case byte[] bytes -> sized(Kind.VARBINARY, bytes.length, 8000);
            case java.sql.Date _ -> new Spec(Kind.DATE, 0, 0, 0);
            case LocalDate _ -> new Spec(Kind.DATE, 0, 0, 0);
            case java.sql.Time time -> new Spec(Kind.TIME, 0, 0,
                    scaleOf(time.toLocalTime().toNanoOfDay()));
            case LocalTime time -> new Spec(Kind.TIME, 0, 0, scaleOf(time.toNanoOfDay()));
            case java.sql.Timestamp stamp -> new Spec(Kind.DATETIME2, 0, 0,
                    scaleOf(stamp.getNanos()));
            case LocalDateTime stamp -> new Spec(Kind.DATETIME2, 0, 0, scaleOf(stamp.getNano()));
            case OffsetDateTime stamp -> new Spec(Kind.DATETIMEOFFSET, 0, 0,
                    scaleOf(stamp.getNano()));
            case java.util.UUID _ -> new Spec(Kind.UNIQUEIDENTIFIER, 0, 0, 0);
            default -> null;
        };
    }

    private static Spec ofNull(int sqlType) {
        return switch (sqlType) {
            case java.sql.Types.BINARY, java.sql.Types.VARBINARY, java.sql.Types.LONGVARBINARY,
                 java.sql.Types.BLOB -> new Spec(Kind.VARBINARY, 1, 0, 0);
            case java.sql.Types.CHAR, java.sql.Types.VARCHAR, java.sql.Types.LONGVARCHAR,
                 java.sql.Types.CLOB -> new Spec(Kind.VARCHAR, 1, 0, 0);
            case java.sql.Types.DATE -> new Spec(Kind.DATE, 0, 0, 0);
            case java.sql.Types.TIME -> new Spec(Kind.TIME, 0, 0, 0);
            case java.sql.Types.TIMESTAMP -> new Spec(Kind.DATETIME2, 0, 0, 0);
            case java.sql.Types.TIMESTAMP_WITH_TIMEZONE -> new Spec(Kind.DATETIMEOFFSET, 0, 0, 0);
            case java.sql.Types.TINYINT, java.sql.Types.SMALLINT, java.sql.Types.INTEGER,
                 java.sql.Types.BIGINT -> new Spec(Kind.TINYINT, 0, 0, 0);
            case java.sql.Types.BOOLEAN, java.sql.Types.BIT -> new Spec(Kind.BIT, 0, 0, 0);
            case java.sql.Types.REAL -> new Spec(Kind.REAL, 0, 0, 0);
            case java.sql.Types.FLOAT, java.sql.Types.DOUBLE -> new Spec(Kind.FLOAT, 0, 0, 0);
            case java.sql.Types.DECIMAL, java.sql.Types.NUMERIC -> new Spec(Kind.DECIMAL, 0, 1, 0);
            default -> new Spec(Kind.NVARCHAR, 1, 0, 0);
        };
    }

    private static Spec integer(Number number) {
        long value = number.longValue();
        Kind kind = value >= 0 && value <= 255 ? Kind.TINYINT
                : value >= Short.MIN_VALUE && value <= Short.MAX_VALUE ? Kind.SMALLINT
                : value >= Integer.MIN_VALUE && value <= Integer.MAX_VALUE ? Kind.INT
                : Kind.BIGINT;
        return new Spec(kind, 0, 0, 0);
    }

    private static Spec sized(Kind kind, int length, int most) {
        return new Spec(kind, length > most ? MAX : Math.max(length, 1), 0, 0);
    }

    /** The fewest digits after the second that hold {@code nanos} to 100 nanoseconds. */
    private static int scaleOf(long nanos) {
        long ticks = (nanos % 1_000_000_000L) / 100;
        int scale = 7;
        while (scale > 0 && ticks % 10 == 0) {
            ticks /= 10;
            scale--;
        }
        return scale;
    }

    // ---- the wire -------------------------------------------------------------

    /** {@code fEncrypted} in a parameter's status byte. */
    private static final int ENCRYPTED = 0x08;
    /** Beyond this the ciphertext goes as {@code varbinary(max)}. */
    private static final int MOST_BYTES = 8000;
    private static final ValueLayout.OfShort SHORT_LE =
            ValueLayout.JAVA_SHORT_UNALIGNED.withOrder(ByteOrder.LITTLE_ENDIAN);
    private static final ValueLayout.OfInt INT_LE =
            ValueLayout.JAVA_INT_UNALIGNED.withOrder(ByteOrder.LITTLE_ENDIAN);
    private static final ValueLayout.OfLong LONG_LE =
            ValueLayout.JAVA_LONG_UNALIGNED.withOrder(ByteOrder.LITTLE_ENDIAN);

    /**
     * Writes one encrypted parameter: no name, the status byte with
     * {@code fEncrypted}, the ciphertext as {@code varbinary}, then what it
     * was encrypted as and with which key.
     */
    static void write(WireBuffer out, Object value, Spec spec, Target target, Plan plan)
            throws SQLException {
        ColumnEncryption.Session keys = plan.keys();
        TdsParameters.putBVarchar(out, "");
        out.putByte((byte) ENCRYPTED);
        out.putByte((byte) TdsTypes.BIGVARBINARY);
        if (value == null || value instanceof TdsParameters.TypedNull) {
            out.putShortLe((short) MOST_BYTES);
            out.putShortLe((short) 0xffff);
        } else {
            ColumnEncryption.CellKey key = keys.key(target.cek());
            int room = room(value);
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment plain = arena.allocate(Math.max(room, 1));
                MemorySegment sealed = arena.allocate(ColumnEncryption.encryptedLength(room));
                try {
                    int length = normalize(value, spec, plain);
                    int sent = ColumnEncryption.encrypt(key, target.kind(), plain, length, sealed);
                    if (sent <= MOST_BYTES) {
                        out.putShortLe((short) MOST_BYTES);
                        out.putShortLe((short) sent);
                        out.putBytes(sealed, 0, sent);
                    } else {
                        out.putShortLe((short) 0xffff);
                        out.putLongLe(sent);
                        out.putIntLe(sent);
                        out.putBytes(sealed, 0, sent);
                        out.putIntLe(0);
                    }
                } finally {
                    plain.fill((byte) 0);
                    sealed.fill((byte) 0);
                }
            }
        }
        typeInfo(out, spec, plan.collation());
        out.putByte((byte) ColumnEncryption.AEAD_AES_256_CBC_HMAC_SHA256);
        out.putByte((byte) target.kind());
        ColumnEncryption.Cek cek = target.cek();
        out.putIntLe(cek.databaseId());
        out.putIntLe(cek.cekId());
        out.putIntLe(cek.cekVersion());
        out.putLongLe(cek.metadataVersion());
        out.putByte((byte) target.normalization());
    }

    /** The most bytes {@code value} can take once normalized. */
    private static int room(Object value) {
        return switch (value) {
            case String text -> text.length() * 2;
            case NativeValue text -> text.length() * 2;
            case byte[] bytes -> bytes.length;
            default -> 17;
        };
    }

    /** The TYPE_INFO of the type the value was encrypted as. */
    private static void typeInfo(WireBuffer out, Spec spec, byte[] collation) {
        switch (spec.kind()) {
            case BIT -> fixed(out, TdsTypes.BITN, 1);
            case TINYINT -> fixed(out, TdsTypes.INTN, 1);
            case SMALLINT -> fixed(out, TdsTypes.INTN, 2);
            case INT -> fixed(out, TdsTypes.INTN, 4);
            case BIGINT -> fixed(out, TdsTypes.INTN, 8);
            case REAL -> fixed(out, TdsTypes.FLTN, 4);
            case FLOAT -> fixed(out, TdsTypes.FLTN, 8);
            case MONEY -> fixed(out, TdsTypes.MONEYN, 8);
            case SMALLMONEY -> fixed(out, TdsTypes.MONEYN, 4);
            case DATETIME -> fixed(out, TdsTypes.DATETIMN, 8);
            case SMALLDATETIME -> fixed(out, TdsTypes.DATETIMN, 4);
            case UNIQUEIDENTIFIER -> fixed(out, TdsTypes.GUID, 16);
            case DECIMAL, NUMERIC -> {
                out.putByte((byte) (spec.kind() == Kind.DECIMAL ? TdsTypes.DECIMALN
                        : TdsTypes.NUMERICN));
                out.putByte((byte) decimalSize(spec.precision()));
                out.putByte((byte) spec.precision());
                out.putByte((byte) spec.scale());
            }
            case DATE -> out.putByte((byte) TdsTypes.DATEN);
            case TIME, DATETIME2, DATETIMEOFFSET -> {
                out.putByte((byte) (spec.kind() == Kind.TIME ? TdsTypes.TIMEN
                        : spec.kind() == Kind.DATETIME2 ? TdsTypes.DATETIME2N
                        : TdsTypes.DATETIMEOFFSETN));
                out.putByte((byte) spec.scale());
            }
            case CHAR -> text(out, TdsTypes.BIGCHAR, spec.length(), collation);
            case VARCHAR -> text(out, TdsTypes.BIGVARCHAR, spec.length(), collation);
            case NCHAR -> text(out, TdsTypes.NCHAR, spec.length() * 2, collation);
            case NVARCHAR -> text(out, TdsTypes.NVARCHAR,
                    spec.length() == MAX ? MAX : spec.length() * 2, collation);
            case BINARY -> text(out, TdsTypes.BIGBINARY, spec.length(), null);
            case VARBINARY -> text(out, TdsTypes.BIGVARBINARY, spec.length(), null);
            default -> throw new IllegalStateException("no TYPE_INFO for " + spec.kind());
        }
    }

    private static void fixed(WireBuffer out, int type, int size) {
        out.putByte((byte) type);
        out.putByte((byte) size);
    }

    /** A text or binary type; text with the collation - five bytes, the database's. */
    private static void text(WireBuffer out, int type, int size, byte[] collation) {
        out.putByte((byte) type);
        out.putShortLe((short) (size == MAX ? 0xffff : size));
        if (type == TdsTypes.BIGBINARY || type == TdsTypes.BIGVARBINARY) {
            return;
        }
        if (collation != null && collation.length == 5) {
            for (byte b : collation) {
                out.putByte(b);
            }
        } else {
            out.putZeroes(5);
        }
    }

    private static int decimalSize(int precision) {
        return precision <= 9 ? 5 : precision <= 19 ? 9 : precision <= 28 ? 13 : 17;
    }

    // ---- normalization --------------------------------------------------------

    /** Days from 0001-01-01 to 1970-01-01. */
    private static final long DAYS_1970 = 719162;
    /** Days from 1900-01-01 to 1970-01-01. */
    private static final long DAYS_1900_TO_1970 = 25567;

    /**
     * Puts {@code value} into {@code plain} as {@code spec} has it once
     * normalized, and says how many bytes that is. A value the type cannot
     * hold exactly is refused, not rounded - except where SQL Server's own
     * type rounds every value ({@code datetime}, {@code smalldatetime}).
     */
    static int normalize(Object value, Spec spec, MemorySegment plain) throws SQLException {
        String type = spec.declaration();
        switch (spec.kind()) {
            case BIT, TINYINT, SMALLINT, INT, BIGINT -> {
                long number = integral(value, type);
                long low = switch (spec.kind()) {
                    case BIT, TINYINT -> 0;
                    case SMALLINT -> Short.MIN_VALUE;
                    case INT -> Integer.MIN_VALUE;
                    default -> Long.MIN_VALUE;
                };
                long high = switch (spec.kind()) {
                    case BIT -> 1;
                    case TINYINT -> 255;
                    case SMALLINT -> Short.MAX_VALUE;
                    case INT -> Integer.MAX_VALUE;
                    default -> Long.MAX_VALUE;
                };
                if (number < low || number > high) {
                    throw new SQLException("the value is out of range for the encrypted column's "
                            + type, "22003");
                }
                plain.set(LONG_LE, 0, number);
                return 8;
            }
            case REAL -> {
                float number;
                if (value instanceof Float f) {
                    number = f;
                } else if (value instanceof Double d && (double) (float) (double) d == d) {
                    number = (float) (double) d;
                } else {
                    throw refused(value, type);
                }
                finite(number, type);
                plain.set(INT_LE, 0, Float.floatToIntBits(number));
                return 4;
            }
            case FLOAT -> {
                if (!(value instanceof Double) && !(value instanceof Float)) {
                    throw refused(value, type);
                }
                finite(((Number) value).doubleValue(), type);
                plain.set(LONG_LE, 0, Double.doubleToLongBits(((Number) value).doubleValue()));
                return 8;
            }
            case DECIMAL, NUMERIC -> {
                return decimal(exact(value, type, spec.scale()), spec.precision(), type, plain);
            }
            case MONEY, SMALLMONEY -> {
                long units;
                try {
                    units = exact(value, type, 4).movePointRight(4).longValueExact();
                } catch (ArithmeticException e) {
                    throw new SQLException("the value is out of range for the encrypted column's "
                            + type, "22003");
                }
                if (spec.kind() == Kind.SMALLMONEY
                        && (units < Integer.MIN_VALUE || units > Integer.MAX_VALUE)) {
                    throw new SQLException("the value is out of range for the encrypted "
                            + "column's " + type, "22003");
                }
                // Both as money: the high half, then the low - smallmoney is
                // normalized to eight bytes as well.
                plain.set(INT_LE, 0, (int) (units >> 32));
                plain.set(INT_LE, 4, (int) units);
                return 8;
            }
            case DATE -> {
                LocalDate date = switch (value) {
                    case java.sql.Date d -> JdbcDates.day(d);
                    case LocalDate d -> d;
                    default -> throw refused(value, type);
                };
                putDays(plain, 0, date);
                return 3;
            }
            case TIME -> {
                // A date and time - what sendTimeAsDatetime makes of a java.sql.Time -
                // gives its time of day, as the server converts one into a time column.
                LocalTime time = switch (value) {
                    case java.sql.Time t -> t.toLocalTime();
                    case LocalTime t -> t;
                    case java.sql.Timestamp t -> JdbcDates.fields(t).toLocalTime();
                    case LocalDateTime t -> t.toLocalTime();
                    default -> throw refused(value, type);
                };
                putTicks(plain, time.toNanoOfDay(), spec.scale(), type);
                return 5;
            }
            case DATETIME2 -> {
                LocalDateTime stamp = stamp(value, type);
                putTicks(plain, stamp.toLocalTime().toNanoOfDay(), spec.scale(), type);
                putDays(plain, 5, stamp.toLocalDate());
                return 8;
            }
            case DATETIMEOFFSET -> {
                if (!(value instanceof OffsetDateTime stamp)) {
                    throw refused(value, type);
                }
                int offset = stamp.getOffset().getTotalSeconds();
                if (offset % 60 != 0 || Math.abs(offset) > 14 * 3600) {
                    throw new SQLException("the offset is not whole minutes of at most fourteen "
                            + "hours, which is all the encrypted column's " + type + " holds",
                            "22008");
                }
                LocalDateTime utc = stamp.withOffsetSameInstant(ZoneOffset.UTC).toLocalDateTime();
                putTicks(plain, utc.toLocalTime().toNanoOfDay(), spec.scale(), type);
                putDays(plain, 5, utc.toLocalDate());
                plain.set(SHORT_LE, 8, (short) (stamp.getOffset().getTotalSeconds() / 60));
                return 10;
            }
            case DATETIME -> {
                LocalDateTime stamp = stamp(value, type);
                // 1/300 of a second, rounded to the nearest as SQL Server rounds
                long ticks = (stamp.toLocalTime().toNanoOfDay() * 3 + 5_000_000) / 10_000_000;
                LocalDate day = stamp.toLocalDate();
                if (ticks == 300L * 86_400) {
                    ticks = 0;
                    day = day.plusDays(1);
                }
                if (day.getYear() < 1753 || day.getYear() > 9999) {
                    throw new SQLException("datetime holds 1753 to 9999, not "
                            + day.getYear(), "22008");
                }
                plain.set(INT_LE, 0, (int) (day.toEpochDay() + DAYS_1900_TO_1970));
                plain.set(INT_LE, 4, (int) ticks);
                return 8;
            }
            case SMALLDATETIME -> {
                LocalDateTime stamp = stamp(value, type);
                // to the minute: 29.999 seconds and more round up, as SQL Server rounds
                long minutes = (stamp.toLocalTime().toNanoOfDay() + 30_001_000_000L)
                        / 60_000_000_000L;
                LocalDate day = stamp.toLocalDate();
                if (minutes == 1440) {
                    minutes = 0;
                    day = day.plusDays(1);
                }
                long days = day.toEpochDay() + DAYS_1900_TO_1970;
                if (days < 0 || days > 0xffff) {
                    throw new SQLException("smalldatetime holds 1900-01-01 to 2079-06-06, not "
                            + day, "22008");
                }
                plain.set(SHORT_LE, 0, (short) days);
                plain.set(SHORT_LE, 2, (short) minutes);
                return 4;
            }
            case CHAR, VARCHAR -> {
                int length;
                if (value instanceof String text) {
                    length = text.length();
                    fits(length, spec, type);
                    for (int i = 0; i < length; i++) {
                        char c = text.charAt(i);
                        if (c >= 0x80) {
                            throw notAscii(type);
                        }
                        plain.set(ValueLayout.JAVA_BYTE, i, (byte) c);
                    }
                } else if (value instanceof NativeValue text) {
                    length = text.length();
                    fits(length, spec, type);
                    MemorySegment.copy(text.memory(), 0, plain, 0, length);
                } else {
                    throw refused(value, type);
                }
                return length;
            }
            case NCHAR, NVARCHAR -> {
                if (value instanceof String text) {
                    fits(text.length(), spec, type);
                    for (int i = 0; i < text.length(); i++) {
                        plain.set(SHORT_LE, 2L * i, (short) text.charAt(i));
                    }
                    return text.length() * 2;
                }
                if (value instanceof NativeValue text) {
                    // The caller's bytes, made UTF-16 here in native memory -
                    // only when they are ASCII, the one text that is the same
                    // in every encoding.
                    int length = text.length();
                    fits(length, spec, type);
                    MemorySegment source = text.memory();
                    for (int i = 0; i < length; i++) {
                        byte b = source.get(ValueLayout.JAVA_BYTE, i);
                        if (b < 0) {
                            throw notAscii(type);
                        }
                        plain.set(SHORT_LE, 2L * i, (short) b);
                    }
                    return length * 2;
                }
                throw refused(value, type);
            }
            case BINARY, VARBINARY -> {
                if (!(value instanceof byte[] bytes)) {
                    throw refused(value, type);
                }
                fits(bytes.length, spec, type);
                MemorySegment.copy(bytes, 0, plain, ValueLayout.JAVA_BYTE, 0, bytes.length);
                return bytes.length;
            }
            case UNIQUEIDENTIFIER -> {
                java.util.UUID id;
                if (value instanceof java.util.UUID uuid) {
                    id = uuid;
                } else if (value instanceof String text) {
                    try {
                        id = java.util.UUID.fromString(text);
                    } catch (IllegalArgumentException e) {
                        throw new SQLException("not a uniqueidentifier: the text is not a GUID",
                                "22018");
                    }
                } else {
                    throw refused(value, type);
                }
                long high = id.getMostSignificantBits();
                long low = id.getLeastSignificantBits();
                plain.set(INT_LE, 0, (int) (high >>> 32));      // the first group, swapped
                plain.set(SHORT_LE, 4, (short) (high >>> 16));  // the second
                plain.set(SHORT_LE, 6, (short) high);           // the third
                for (int i = 0; i < 8; i++) {                   // the last two, as written
                    plain.set(ValueLayout.JAVA_BYTE, 8 + i, (byte) (low >>> (56 - 8 * i)));
                }
                return 16;
            }
            default -> throw refused(value, type);
        }
    }

    private static long integral(Object value, String type) throws SQLException {
        return switch (value) {
            case Boolean flag -> flag ? 1 : 0;
            case Byte n -> n;
            case Short n -> n;
            case Integer n -> n;
            case Long n -> n;
            case BigDecimal n -> {
                try {
                    yield n.longValueExact();
                } catch (ArithmeticException e) {
                    throw new SQLException("the value is not a whole number in range for the "
                            + "encrypted column's " + type, "22003");
                }
            }
            default -> throw refused(value, type);
        };
    }

    /** {@code value} at {@code scale}, or refused when that would change it. */
    private static BigDecimal exact(Object value, String type, int scale) throws SQLException {
        BigDecimal number = switch (value) {
            case BigDecimal n -> n;
            case Byte n -> BigDecimal.valueOf(n);
            case Short n -> BigDecimal.valueOf(n);
            case Integer n -> BigDecimal.valueOf(n);
            case Long n -> BigDecimal.valueOf(n);
            default -> throw refused(value, type);
        };
        // Asked first: a number of a billion zeroes would be written out below.
        if (number.signum() != 0 && (long) number.precision() - number.scale() > 38) {
            throw new SQLException("the value has more digits than the encrypted column's "
                    + type, "22003");
        }
        try {
            return number.setScale(scale, RoundingMode.UNNECESSARY);
        } catch (ArithmeticException e) {
            throw new SQLException("the value has more digits after the point than the "
                    + "encrypted column's " + type + " - it would be rounded", "22003");
        }
    }

    /**
     * A sign byte and sixteen bytes of magnitude, least significant first,
     * built from the digits without {@code BigInteger}.
     */
    private static int decimal(BigDecimal scaled, int precision, String type, MemorySegment plain)
            throws SQLException {
        String digits = scaled.abs().toPlainString().replace(".", "");
        int start = 0;
        while (start < digits.length() - 1 && digits.charAt(start) == '0') { // mutation-equivalent: a zero's last digit skipped as well leaves the same nought
            start++;
        }
        if (digits.length() - start > precision) {
            throw new SQLException("the value has more digits than the encrypted column's "
                    + type, "22003");
        }
        int[] limbs = new int[4]; // seclume-allow: a numeric parameter, user payload and never a secret
        for (int i = start; i < digits.length(); i++) {
            long carry = digits.charAt(i) - '0';
            for (int l = 0; l < limbs.length; l++) {
                long product = (limbs[l] & 0xffffffffL) * 10 + carry;
                limbs[l] = (int) product;
                carry = product >>> 32;
            }
        }
        plain.set(ValueLayout.JAVA_BYTE, 0, (byte) (scaled.signum() < 0 ? 0 : 1));
        for (int l = 0; l < limbs.length; l++) {
            plain.set(INT_LE, 1 + 4L * l, limbs[l]);
        }
        return 17;
    }

    private static LocalDateTime stamp(Object value, String type) throws SQLException {
        return switch (value) {
            case java.sql.Timestamp t -> JdbcDates.fields(t);
            case LocalDateTime t -> t;
            default -> throw refused(value, type);
        };
    }

    /** The time of day in 100 nanoseconds, five bytes - refused when {@code scale} would cut it. */
    private static void putTicks(MemorySegment plain, long nanoOfDay, int scale, String type)
            throws SQLException {
        long ticks = nanoOfDay / 100;
        long unit = 1;
        for (int i = scale; i < 7; i++) {
            unit *= 10;
        }
        if (ticks % unit != 0) {
            throw new SQLException("the value has more digits after the second than the "
                    + "encrypted column's " + type + " - it would be cut", "22008");
        }
        for (int i = 0; i < 5; i++) {
            plain.set(ValueLayout.JAVA_BYTE, i, (byte) (ticks >>> (8 * i)));
        }
    }

    /** SQL Server's own check for a value it can read: no NaN, no infinity. */
    private static void finite(double number, String type) throws SQLException {
        if (!Double.isFinite(number)) {
            throw new SQLException("NaN and infinity do not go to an encrypted " + type
                    + " column", "22003");
        }
    }

    /**
     * Three bytes of days - for the years 1 to 9999 the types have. Another date would wrap
     * round, and the server, which cannot read the value, would store it.
     */
    private static void putDays(MemorySegment plain, int at, LocalDate date)
            throws SQLException {
        if (date.getYear() < 1 || date.getYear() > 9999) {
            throw new SQLException("the year " + date.getYear() + " is outside the 1 to 9999 "
                    + "of SQL Server's date types", "22008");
        }
        long days = date.toEpochDay() + DAYS_1970;
        for (int i = 0; i < 3; i++) {
            plain.set(ValueLayout.JAVA_BYTE, at + i, (byte) (days >>> (8 * i)));
        }
    }

    private static void fits(int length, Spec spec, String type) throws SQLException {
        if (spec.length() != MAX && length > spec.length()) {
            throw new SQLException("the value is longer than the encrypted column's " + type
                    + " - it would be cut", "22001");
        }
    }

    private static SQLException notAscii(String type) {
        return new SQLException("only ASCII text goes to an encrypted " + type + " column: "
                + "its code page is the column's and is not known here - an nchar or nvarchar "
                + "column takes any text", "22018");
    }

    private static SQLException refused(Object value, String type) {
        return new SQLException("a " + (value == null ? "null" : value.getClass().getSimpleName())
                + " does not go to an encrypted " + type + " column", "22005");
    }
}
