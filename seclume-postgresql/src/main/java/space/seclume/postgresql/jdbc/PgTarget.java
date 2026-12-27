package space.seclume.postgresql.jdbc;

import java.math.BigDecimal;
import java.math.BigInteger; // seclume-allow: a statement parameter, user payload
import java.sql.SQLException;
import java.sql.Types;

/**
 * {@code setObject} with the type the caller wants the value to be. It was left aside: 5.7 as
 * an {@code INTEGER} went as 5.7. What pgjdbc makes of a number, a boolean and a text is made
 * here; a date, an array and every other type go as they are.
 */
final class PgTarget {

    private PgTarget() {
    }

    static Object of(Object value, int type) throws SQLException {
        if (!(value instanceof Number || value instanceof Boolean || value instanceof String
                || value instanceof Character)) {
            return value;
        }
        try {
            return switch (type) {
                case Types.TINYINT, Types.SMALLINT -> whole(value).shortValueExact();
                case Types.INTEGER -> whole(value).intValueExact();
                case Types.BIGINT -> whole(value).longValueExact();
                case Types.REAL -> value instanceof Number number     // NaN and the infinities too
                        ? number.floatValue() : Float.valueOf(text(value));
                case Types.FLOAT, Types.DOUBLE -> value instanceof Number number
                        ? number.doubleValue() : Double.valueOf(text(value));
                case Types.NUMERIC, Types.DECIMAL -> number(value);
                case Types.BIT, Types.BOOLEAN -> truth(value);
                case Types.CHAR, Types.VARCHAR, Types.LONGVARCHAR, Types.NCHAR, Types.NVARCHAR,
                     Types.LONGNVARCHAR, Types.CLOB, Types.NCLOB -> value.toString();
                default -> value;
            };
        } catch (ArithmeticException | NumberFormatException e) {
            // Without the value: it may be anything, and messages are logged.
            throw new SQLException("a " + value.getClass().getSimpleName() + " that is no "
                    + java.sql.JDBCType.valueOf(type), "22003", e);
        }
    }

    private static String text(Object value) {
        return value instanceof Boolean flag ? flag ? "1" : "0" : value.toString().strip();
    }

    private static BigDecimal number(Object value) throws SQLException {
        return space.seclume.internal.jdbc.TextNumber.writable(
                value instanceof BigDecimal decimal ? decimal
                : value instanceof BigInteger integer ? new BigDecimal(integer) // seclume-allow: a statement parameter, user payload
                : new BigDecimal(text(value)));
    }

    /** What stands behind the point is cut off, as Java's own conversion does. */
    private static BigInteger whole(Object value) throws SQLException { // seclume-allow: a statement parameter, user payload
        return number(value).toBigInteger(); // seclume-allow: a statement parameter, user payload
    }

    private static Object truth(Object value) throws SQLException {
        if (value instanceof Boolean) {
            return value;
        }
        return switch (value.toString().strip().toLowerCase(java.util.Locale.ROOT)) {
            case "1", "1.0", "t", "true", "y", "yes", "on" -> true;
            case "0", "0.0", "f", "false", "n", "no", "off" -> false;
            default -> throw new SQLException("a " + value.getClass().getSimpleName()
                    + " that is no BOOLEAN", "22023");
        };
    }
}
