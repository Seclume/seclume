package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.sql.SQLException;
import java.util.List;

import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.InLists.Bound;
import space.seclume.internal.jdbc.InLists.Dialect;
import space.seclume.internal.jdbc.InLists.Kind;

/**
 * The edges of {@link InLists}: where the list of noted parameters grows,
 * how many digits each server's decimal takes, which characters JSON
 * escapes, and where in the statement an {@code in (?)} can begin and end.
 */
class InListsBoundaryTest {

    private static Bound list(Object value, Dialect dialect) throws SQLException {
        return InLists.of(value, dialect);
    }

    // ---- noting a list ---------------------------------------------------

    @Test
    void notingGrowsTheArrayToTheIndexAndKeepsWhatWasNoted() throws SQLException {
        Bound one = list(List.of(1), Dialect.MYSQL);
        Bound[] lists = InLists.note(null, 1, one);
        assertTrue(lists.length >= 8, "room for the usual few: " + lists.length);
        assertSame(one, lists[1]);
        // Far past the end: exactly as far as needed.
        Bound[] grown = InLists.note(lists, 10, one);
        assertEquals(11, grown.length);
        assertSame(one, grown[1]);
        assertSame(one, grown[10]);
        // No list past the end changes nothing - and loses nothing.
        assertSame(grown, InLists.note(grown, 20, null));
        assertEquals(null, InLists.note(null, 3, null));
        // A null inside the array clears that one.
        assertSame(grown, InLists.note(grown, 10, null));
        assertEquals(null, grown[10]);
        assertTrue(InLists.any(grown));
    }

    // ---- the elements ----------------------------------------------------

    @Test
    void wholeNumbersAndDecimalsTogetherAreDecimals() throws SQLException {
        assertEquals(Kind.DECIMAL, list(List.of(1, new BigDecimal("2.5")), Dialect.MYSQL).kind());
        assertEquals(Kind.DECIMAL, list(List.of(new BigDecimal("2.5"), 1L), Dialect.MYSQL).kind());
        assertEquals(Kind.DECIMAL, list(List.of(1, 2.5, 3), Dialect.SQLSERVER).kind());
        assertEquals(Kind.INTEGER, list(List.of(1, 2L, (short) 3), Dialect.SQLSERVER).kind());
    }

    @Test
    void nonFiniteNumbersHaveTheSqlStateOfAnOutOfRangeValue() {
        for (Number value : List.of(Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY,
                Float.NaN, Float.POSITIVE_INFINITY, Float.NEGATIVE_INFINITY)) {
            SQLException failure = assertThrows(SQLException.class,
                    () -> list(List.of(1, value), Dialect.POSTGRESQL));
            assertEquals("22003", failure.getSQLState());
        }
    }

    @Test
    void precisionCountsDigitsAsWrittenWithoutTheSign() throws SQLException {
        Bound mixed = list(new Number[] {Long.MIN_VALUE, -0.5f, new BigDecimal("-0.00100")},
                Dialect.SQLSERVER);
        assertEquals(new Bound(Kind.DECIMAL, "[-9223372036854775808,-0.5,-0.00100]", 24, 5), mixed);
        assertEquals(new Bound(Kind.DECIMAL, "{-12000,0}", 5, 0),
                list(List.of(new BigDecimal("-1.2E+4"), new BigDecimal("0E+70")), Dialect.POSTGRESQL));
        assertEquals(new Bound(Kind.DECIMAL, "[0.001]", 4, 3),
                list(List.of(new BigDecimal("0.001")), Dialect.MYSQL));
        assertEquals(new Bound(Kind.DECIMAL, "[-10000000000000000000]", 20, 0),
                list(List.of(new java.math.BigInteger("-10000000000000000000")), Dialect.SQLSERVER));
        assertEquals(new Bound(Kind.INTEGER, "{-123,0,45}", 3, 0),
                list(List.of((short) -123, (byte) 0, 45L), Dialect.POSTGRESQL));
    }

    @Test
    void eachDialectKeepsItsQuotingAndEmptyList() throws SQLException {
        java.util.UUID id = java.util.UUID.fromString("12345678-9abc-def0-1234-56789abcdef0");
        assertEquals("{" + id + "}", list(List.of(id), Dialect.POSTGRESQL).payload());
        assertEquals("[\"" + id + "\"]", list(List.of(id), Dialect.SQLSERVER).payload());
        assertEquals("{}", list(List.of(), Dialect.POSTGRESQL).payload());
        assertEquals("[]", list(List.of(), Dialect.ORACLE).payload());
        assertEquals("{\"a\",\"b\"}", list(new Character[] {'a', 'b'}, Dialect.POSTGRESQL).payload());
        assertEquals("22004", assertThrows(SQLException.class,
                () -> list(new Integer[] {1, null}, Dialect.MYSQL)).getSQLState());
    }

    private static BigDecimal digits(int count) {
        return new BigDecimal("9".repeat(count));
    }

    @Test
    void eachServersDecimalTakesItsOwnNumberOfDigits() throws SQLException {
        // SQL Server: 38 digits and not one more.
        assertEquals(38, list(List.of(digits(38)), Dialect.SQLSERVER).precision());
        SQLException sqlServer = assertThrows(SQLException.class,
                () -> list(List.of(digits(39)), Dialect.SQLSERVER));
        assertEquals("22003", sqlServer.getSQLState());
        assertTrue(sqlServer.getMessage().contains("38"), sqlServer.getMessage());
        // MySQL: 65.
        assertEquals(65, list(List.of(digits(65)), Dialect.MYSQL).precision());
        assertEquals(50, list(List.of(digits(50)), Dialect.MYSQL).precision());
        SQLException mySql = assertThrows(SQLException.class,
                () -> list(List.of(digits(66)), Dialect.MYSQL));
        assertTrue(mySql.getMessage().contains("65"), mySql.getMessage());
        // PostgreSQL's numeric and Oracle's number are not held to either.
        assertEquals(70, list(List.of(digits(70)), Dialect.POSTGRESQL).precision());
        assertEquals(70, list(List.of(digits(70)), Dialect.ORACLE).precision());
        // Whole numbers never ask: a long has at most 19 digits.
        assertEquals(Kind.INTEGER, list(List.of(Long.MAX_VALUE), Dialect.SQLSERVER).kind());
    }

    @Test
    void jsonEscapesControlCharactersAndNothingElse() throws SQLException {
        assertEquals("[\"a b\",\"!~\"]", list(List.of("a b", "!~"), Dialect.MYSQL).payload());
        assertEquals("[\"\\u0001\\u001f\"]",
                list(List.of("\u0001\u001f"), Dialect.MYSQL).payload());
        assertEquals("[\"\\\"\\\\\\n\\r\\t\"]",
                list(List.of("\"\\\n\r\t"), Dialect.SQLSERVER).payload());
    }

    // ---- where in (?) is -------------------------------------------------

    private static final Bound[] ONE_LIST = new Bound[2];

    static {
        try {
            ONE_LIST[1] = InLists.of(List.of(1, 2), Dialect.POSTGRESQL);
        } catch (SQLException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    @Test
    void anInRightAtTheStartIsStillTheOperator() throws SQLException {
        assertEquals("= any(cast(? as bigint[]))",
                InLists.apply("in (?)", ONE_LIST, Dialect.POSTGRESQL));
        assertEquals("<> all(cast(? as bigint[]))",
                InLists.apply("not in (?)", ONE_LIST, Dialect.POSTGRESQL));
        assertEquals("x <> all(cast(? as bigint[]))",
                InLists.apply("x not in (?)", ONE_LIST, Dialect.POSTGRESQL));
        // "knot" is no "not".
        assertEquals("knot = any(cast(? as bigint[]))",
                InLists.apply("knot in (?)", ONE_LIST, Dialect.POSTGRESQL));
    }

    @Test
    void anIdentifierSuffixIsNeitherInNorNot() throws SQLException {
        for (String prefix : List.of("flag_", "flag$", "a1")) {
            assertEquals(prefix + "not = any(cast(? as bigint[]))",
                    InLists.apply(prefix + "not in (?)", ONE_LIST, Dialect.POSTGRESQL));
            assertEquals("22023", assertThrows(SQLException.class,
                    () -> InLists.apply(prefix + "in(?)", ONE_LIST, Dialect.POSTGRESQL)).getSQLState());
        }
    }

    @Test
    void aListWithoutItsClosingBracketIsRefusedAsOne() {
        for (String sql : new String[] {"x in (?", "x in (? ", "x in (?  -- )"}) {
            SQLException refused = assertThrows(SQLException.class,
                    () -> InLists.apply(sql, ONE_LIST, Dialect.POSTGRESQL), sql);
            assertEquals("22023", refused.getSQLState(), sql);
        }
    }

    @Test
    void aListAfterTheEighthPlaceholderIsFoundAsWell() throws SQLException {
        Bound list = InLists.of(List.of(1, 2), Dialect.POSTGRESQL);
        Bound[] lists = InLists.note(null, 9, list);
        String sql = "select ?, ?, ?, ?, ?, ?, ?, ? where x in (?)";
        assertEquals("select ?, ?, ?, ?, ?, ?, ?, ? where x = any(cast(? as bigint[]))",
                InLists.apply(sql, lists, Dialect.POSTGRESQL));
        // More placeholders than the array has room for: those past it hold no list.
        Bound[] first = InLists.note(null, 1, list);
        assertEquals(8, first.length);
        assertEquals("x = any(cast(? as bigint[])) and y in (?, ?, ?, ?, ?, ?, ?, ?)",
                InLists.apply("x in (?) and y in (?, ?, ?, ?, ?, ?, ?, ?)", first,
                        Dialect.POSTGRESQL));
        // Lists noted for placeholders the text does not have are not looked for.
        Bound[] many = InLists.note(null, 12, list);
        many[1] = list;
        assertEquals("x = any(cast(? as bigint[]))",
                InLists.apply("x in (?)", many, Dialect.POSTGRESQL));
    }
}
