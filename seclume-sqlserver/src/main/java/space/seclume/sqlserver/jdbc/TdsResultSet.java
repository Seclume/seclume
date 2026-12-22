package space.seclume.sqlserver.jdbc;

import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;

import space.seclume.internal.jdbc.ReadOnlyResultSet;
import space.seclume.sqlserver.tds.TdsColumn;
import space.seclume.sqlserver.tds.TdsTypes;
import space.seclume.sqlserver.tds.TdsValues;

/**
 * A {@code ResultSet} on top of a {@link TdsResultBlock}.
 *
 * <p>Everything formal - the cursor, {@code wasNull}, the many methods that do
 * not apply to a forward-only result - lives in {@link ReadOnlyResultSet}. Only
 * the values are here.
 *
 * <p>SQL Server sends everything in binary, which makes this simpler than
 * MySQL: there is no second format for the same column. What it costs instead
 * is a type table, because four bytes are an {@code int}, a {@code real}, a
 * {@code smallmoney} or a date - and only the column description says which.
 *
 * <p>No value is turned into a Java object here until somebody asks for it.
 * {@code getLong} reads the bytes and returns a {@code long}; nothing is
 * allocated on the way.
 */
public final class TdsResultSet extends ReadOnlyResultSet implements space.seclume.Sensitive {

    private final TdsResultBlock block;

    /** The statement that can bring the next block, or {@code null}. */
    private final TdsStatement owner;

    /**
     * Asks the statement for the next block.
     *
     * <p>Only does anything when a fetch size is set and the cursor still has
     * rows; otherwise the whole result is here already and this says so.
     */
    @Override
    protected boolean fetchMore() throws SQLException {
        return owner != null && owner.fetchNextBlock();
    }

    @Override
    protected boolean mayFetchMore() throws SQLException {
        return owner != null && owner.mayFetchNextBlock();
    }

    TdsResultSet(TdsResultBlock block, Statement statement) {
        super(statement);
        this.block = block;
        this.owner = statement instanceof TdsStatement tds ? tds : null;
    }

    @Override
    protected int rowCount() {
        return block.rowCount();
    }

    @Override
    protected int columnCount() {
        return block.columnCount();
    }

    @Override
    protected void moveTo(int row) {
        block.select(row);
    }

    @Override
    protected boolean isNullAt(int column) {
        return block.isNull(column);
    }

    /** A decoder's value, or what it threw for a value cut short. */
    interface Decoding<T> {
        T value();
    }

    /**
     * A value whose bytes end before its length says - a server that sent
     * less, or lied: WireBuffer.Truncated is an IllegalStateException, and
     * left the getter past {@code catch (SQLException e)}.
     */
    static <T> T decoded(int column, Decoding<T> decoding) throws SQLException {
        try {
            return decoding.value();
        } catch (space.seclume.internal.WireBuffer.Truncated cut) {
            throw new SQLException("the value of column " + (column + 1) + " ends before its "
                    + "length says - the server sent less than it announced", "08S01", cut);
        } catch (ArithmeticException outOfRange) {
            // A number that is one, and too large for what was asked:
            // 2^64 + 5 read with getLong. Out of range, as the other drivers
            // say it - not "not a number".
            throw new java.sql.SQLDataException("the value of column " + (column + 1)
                    + " is out of range for the type asked", "22003", outOfRange);
        } catch (IllegalArgumentException | java.time.DateTimeException unreadable) {
            // A value the converter does not take - a type byte that is not
            // the column's, text where a number was asked for. Only the
            // getters' own paths caught this; getBoolean's did not.
            throw new java.sql.SQLDataException("column " + (column + 1)
                    + " cannot be read as asked", "22018", unreadable);
        }
    }

    @Override
    protected String stringAt(int column) throws SQLException {
        TdsColumn description = block.column(column);
        return decoded(column, () -> TdsValues.asText(block.data(), description.type(),
                block.offset(column), block.length(column), description.scale(),
                description.textCharset(), scratch));
    }

    /** Where text passes on its way to a String - see {@link TdsValues.Scratch}. */
    private final TdsValues.Scratch scratch = new TdsValues.Scratch();

    /**
     * A {@code datetime2}, {@code datetime} or {@code smalldatetime} from its
     * bytes, for getTimestamp, getDate and getTime: rendering it as text to
     * parse it back is what they cost before.
     */
    @Override
    protected java.time.LocalDateTime localDateTimeAt(int column) throws SQLException {
        TdsColumn description = block.column(column);
        return decoded(column, () -> TdsValues.asLocalDateTime(block.data(), description.type(),
                block.offset(column), block.length(column), description.scale()));
    }

    /** A Timestamp from the fields where they are the text's value, else from the text. */
    private java.sql.Timestamp timestampAt(int column) throws SQLException {
        java.time.LocalDateTime fields = localDateTimeAt(column);
        return fields != null ? java.sql.Timestamp.valueOf(fields) : java.sql.Timestamp.valueOf(stringAt(column));
    }

    /** A decimal from its bytes, without the text in between where it fits a long. */
    @Override
    protected java.math.BigDecimal decimalAt(int column) throws SQLException {
        TdsColumn description = block.column(column);
        return decoded(column, () -> TdsValues.asBigDecimal(block.data(), description.type(),
                block.offset(column), block.length(column), description.scale()));
    }

    @Override
    protected long longAt(int column) throws SQLException {
        int type = block.column(column).type();
        int scale = block.column(column).scale();
        return decoded(column, () -> TdsValues.asLong(block.data(), type, block.offset(column),
                block.length(column), scale));
    }

    @Override
    protected double doubleAt(int column) throws SQLException {
        int type = block.column(column).type();
        int scale = block.column(column).scale();
        return decoded(column, () -> TdsValues.asDouble(block.data(), type, block.offset(column),
                block.length(column), scale));
    }

    @Override
    protected byte[] bytesAt(int column) throws SQLException {
        return decoded(column, () -> TdsValues.asBytes(block.data(), block.offset(column),
                block.length(column)));
    }

    @Override
    protected boolean booleanAt(int column) throws SQLException {
        int type = block.column(column).type();
        int scale = block.column(column).scale();
        return decoded(column, () -> TdsValues.asBoolean(block.data(), type,
                block.offset(column), block.length(column), scale));
    }

    /**
     * An {@code xml} column as {@link java.sql.SQLXML}. Only that type: a
     * {@code nvarchar} holding XML is still an {@code nvarchar}, as on
     * PostgreSQL.
     */
    @Override
    protected java.sql.SQLXML sqlXmlAt(int column) throws SQLException {
        if (block.column(column).type() != space.seclume.sqlserver.tds.TdsTypes.XML) {
            throw new SQLException("column " + (column + 1) + " is not xml - read it with "
                    + "getString", "42804");
        }
        return new space.seclume.internal.jdbc.XmlValue(stringAt(column));
    }

    /**
     * The Java object JDBC promises for this column.
     *
     * <p>The dates go the way round through the text: the decoder already
     * produces the ISO form, and {@code Date.valueOf} and its relatives read
     * exactly that. A second decoding path into {@code java.time} would be a
     * second place to get the tick arithmetic wrong.
     */
    @Override
    protected Object objectAt(int column) throws SQLException {
        TdsColumn description = block.column(column);
        int size = description.size();
        return switch (description.type()) {
            case TdsTypes.BIT, TdsTypes.BITN -> booleanAt(column);
            case TdsTypes.INT1, TdsTypes.INT2 -> (short) longAt(column);
            case TdsTypes.INT4 -> (int) longAt(column);
            case TdsTypes.INT8 -> longAt(column);
            case TdsTypes.INTN -> block.length(column) <= 2 ? (Object) (short) longAt(column)
                    : block.length(column) == 4
                    ? (Object) (int) longAt(column)
                    : (Object) longAt(column);
            case TdsTypes.FLT4 -> (float) doubleAt(column);
            case TdsTypes.FLT8 -> doubleAt(column);
            case TdsTypes.FLTN -> block.length(column) == 4
                    ? (Object) (float) doubleAt(column)
                    : (Object) doubleAt(column);
            case TdsTypes.DECIMAL, TdsTypes.DECIMALN, TdsTypes.NUMERIC, TdsTypes.NUMERICN,
                 TdsTypes.MONEY, TdsTypes.MONEY4, TdsTypes.MONEYN -> decimalAt(column);
            case TdsTypes.DATEN -> java.sql.Date.valueOf(stringAt(column));
            case TdsTypes.TIMEN -> java.sql.Time.valueOf(withoutFraction(stringAt(column)));
            case TdsTypes.DATETIME, TdsTypes.DATETIM4, TdsTypes.DATETIMN,
                 TdsTypes.DATETIME2N -> timestampAt(column);
            case TdsTypes.DATETIMEOFFSETN ->
                    java.time.OffsetDateTime.parse(isoOffset(stringAt(column)));
            case TdsTypes.BINARY, TdsTypes.BIGBINARY, TdsTypes.VARBINARY,
                 TdsTypes.BIGVARBINARY, TdsTypes.IMAGE, TdsTypes.UDT -> bytesAt(column);
            // SQL Server 2025's vector(n): its elements, as float32 travels.
            case TdsTypes.VECTOR -> space.seclume.sqlserver.tds.TdsVector.read(block.data(),
                    block.offset(column), block.length(column));
            // What the value holds, not the text of it: SERVERPROPERTY('EngineEdition')
            // is an Integer through mssql-jdbc. The readers below unwrap the
            // variant themselves, so only the choice of class is made here.
            case TdsTypes.SQLVARIANT -> switch (TdsValues.variantBase(block.data(),
                    block.offset(column))) {
                case TdsTypes.BIT, TdsTypes.BITN -> booleanAt(column);
                case TdsTypes.INT1, TdsTypes.INT2 -> (short) longAt(column);
                case TdsTypes.INT4 -> (int) longAt(column);
                case TdsTypes.INT8 -> longAt(column);
                case TdsTypes.FLT4 -> (float) doubleAt(column);
                case TdsTypes.FLT8 -> doubleAt(column);
                case TdsTypes.DECIMAL, TdsTypes.DECIMALN, TdsTypes.NUMERIC, TdsTypes.NUMERICN,
                     TdsTypes.MONEY, TdsTypes.MONEY4 -> new java.math.BigDecimal(stringAt(column));
                case TdsTypes.DATEN -> java.sql.Date.valueOf(stringAt(column));
                case TdsTypes.DATETIME, TdsTypes.DATETIM4, TdsTypes.DATETIME2N ->
                        java.sql.Timestamp.valueOf(stringAt(column));
                default -> stringAt(column);
            };
            default -> {
                if (size == 0 && description.type() == TdsTypes.NULLTYPE) {
                    yield null;
                }
                yield stringAt(column);
            }
        };
    }

    /** {@code Time.valueOf} cannot do fractional seconds - it cuts them off. */
    private static String withoutFraction(String text) {
        int dot = text.indexOf('.');
        return dot < 0 ? text : text.substring(0, dot);
    }

    /**
     * {@code 2026-09-07 12:30:15 +02:00} into the ISO form
     * {@code 2026-09-07T12:30:15+02:00} that {@code OffsetDateTime} reads.
     */
    private static String isoOffset(String text) {
        int space = text.indexOf(' ');
        int beforeOffset = text.lastIndexOf(' ');
        if (space < 0 || beforeOffset == space) {
            return text;
        }
        return text.substring(0, space) + "T" + text.substring(space + 1, beforeOffset)
                + text.substring(beforeOffset + 1);
    }

    @Override
    protected int columnIndexOf(String label) {
        for (int i = 0; i < block.columnCount(); i++) {
            if (block.column(i).name().equalsIgnoreCase(label)) {
                return i;
            }
        }
        return -1;
    }

    @Override
    protected ResultSetMetaData metaData() {
        return new TdsResultSetMetaData(block.columns());
    }

    /**
     * The block belongs to the statement and the next execution reuses it -
     * closing it would pull the memory out from under the statement. What
     * goes is the server's cursor, when the rows came through one: the server
     * keeps it, and its rows, until it is told, for as long as the session
     * lives.
     */
    @Override
    protected void release() {
        if (owner != null) {
            owner.cursorDone();
        }
    }

    // ---- the native window, for space.seclume.Sensitive ------------------

    @Override
    protected java.lang.foreign.MemorySegment rawSegmentAt(int column) {
        return block.data().segment();
    }

    @Override
    protected long rawOffsetAt(int column) {
        return block.offset(column);
    }

    @Override
    protected int rawLengthAt(int column) {
        return block.length(column);
    }

    @Override
    public int readInto(int columnIndex, java.lang.foreign.MemorySegment target)
            throws java.sql.SQLException {
        return copyRaw(columnIndex, target);
    }

    @Override
    public int length(int columnIndex) throws java.sql.SQLException {
        return rawLength(columnIndex);
    }

}
