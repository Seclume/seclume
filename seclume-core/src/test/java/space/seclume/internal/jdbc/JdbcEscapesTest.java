package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.JdbcEscapes.Dialect;

/**
 * The escapes, per server - and above all what must be left alone.
 *
 * <p>A translator that rewrites a brace inside a string literal breaks a
 * query that worked before it existed, which is the worse failure of the two.
 * So half of these are about text that has to come out exactly as it went in.
 */
class JdbcEscapesTest {

    private static String pg(String sql) {
        return JdbcEscapes.translate(sql, Dialect.POSTGRESQL);
    }

    private static String ora(String sql) {
        return JdbcEscapes.translate(sql, Dialect.ORACLE);
    }

    @Test
    void withoutABraceNothingHappensAtAll() {
        String sql = "select 1";
        assertSame(sql, pg(sql));
    }

    @Test
    void sqlServerGetsTheTextUnchangedItSpeaksOdbcEscapes() {
        String sql = "select {fn ucase('a')}, {ts '2026-09-23 10:15:30'}";
        assertSame(sql, JdbcEscapes.translate(sql, Dialect.SQLSERVER));
    }

    @Test
    void mySqlGetsOnlyTheEscapeClauseItCannotParse() {
        assertEquals("select {fn ucase(note)} from t where note like 'a!_b' ESCAPE '!'",
                JdbcEscapes.translate(
                        "select {fn ucase(note)} from t where note like 'a!_b' {escape '!'}",
                        Dialect.MYSQL));
    }

    @Test
    void dateTimeAndTimestampLiterals() {
        assertEquals("values (DATE '2026-09-23', TIME '10:15:30', TIMESTAMP '2026-09-23 10:15:30')",
                pg("values ({d '2026-09-23'}, {t '10:15:30'}, {ts '2026-09-23 10:15:30'})"));
        assertEquals("select TO_DATE('10:15:30', 'HH24:MI:SS') from dual",
                ora("select {t '10:15:30'} from dual"));
    }

    @Test
    void functionsAreMappedPerServer() {
        assertEquals("select UPPER(note), (note || '!'), STRPOS(note, 'b') from t",
                pg("select {fn ucase(note)}, {fn concat(note, '!')}, {fn locate('b', note)} from t"));
        assertEquals("select UPPER(note), CONCAT(note, '!'), INSTR(note, 'b') from t",
                ora("select {fn ucase(note)}, {fn concat(note, '!')}, {fn locate('b', note)} from t"));
        assertEquals("select COALESCE(a, 0), EXTRACT(YEAR FROM d), CURRENT_TIMESTAMP",
                pg("select {fn ifnull(a, 0)}, {fn year(d)}, {fn now()}"));
    }

    @Test
    void escapesNestAndArgumentsKeepTheirCommas() {
        assertEquals("select (UPPER(a) || LOWER(f(b, c)))",
                pg("select {fn concat({fn ucase(a)}, {fn lcase(f(b, c))})}"));
    }

    @Test
    void anUnknownFunctionKeepsItsName() {
        assertEquals("select soundex(name) from t", pg("select {fn soundex(name)} from t"));
    }

    @Test
    void anOuterJoinEscapeIsTheJoinAsWritten() {
        assertEquals("select * from a left outer join b on a.id = b.id",
                pg("select * from {oj a left outer join b on a.id = b.id}"));
    }

    /** The half that matters most: braces that are not escapes. */
    @Test
    void bracesThatAreNotEscapesAreLeftAlone() {
        String[] untouched = {
            "select '{1,2,3}'::int[]",                              // an array literal
            "select '{fn ucase(x)}'",                               // an escape inside a string
            "select \"{d\" from t",                                 // a quoted identifier
            "select 1 -- {fn ucase(x)}\n",                          // a line comment
            "select /* {ts '2026-01-01'} */ 1",                     // a block comment
            "select $$ {fn ucase(x)} $$",                           // a dollar quote
            "select $body$ {d '2026-01-01'} $body$",                // a tagged one
            "select 'it''s {fn x()}'",                              // a doubled quote
            "select jsonb_build_object('a', 1) @> '{\"a\": 1}'",    // JSON in a literal
            "select {unknown thing}",                               // not an escape keyword
        };
        for (String sql : untouched) {
            assertEquals(sql, pg(sql), "changed: " + sql);
        }
    }

    @Test
    void theBackslashEscapeOfMySqlDoesNotEndAString() {
        String sql = "select 'a\\'{escape x}' from t";
        assertEquals(sql, JdbcEscapes.translate(sql, Dialect.MYSQL));
    }

    /**
     * Under MySQL's NO_BACKSLASH_ESCAPES a backslash is itself, and 'a\' ends
     * at its quote: what follows is SQL, and its escape is translated - it was
     * taken for the rest of the literal and went to the server as it stood.
     */
    @Test
    void underNoBackslashEscapesTheLiteralEndsAtItsQuote() {
        String sql = "select 'a\\' from t where note like 'a!_b' {escape '!'}";
        assertEquals("select 'a\\' from t where note like 'a!_b' ESCAPE '!'",
                JdbcEscapes.translate(sql, Dialect.MYSQL, false));
        assertEquals(sql, JdbcEscapes.translate(sql, Dialect.MYSQL, true),
                "with backslash escapes the clause is read as inside a literal");
    }

    @Test
    void likeWithAnEscapeCharacter() {
        assertEquals("select id from t where note like 'a!_b' ESCAPE '!'",
                ora("select id from t where note like 'a!_b' {escape '!'}"));
    }

    /** The functions JDBC names that PostgreSQL has under another name, or as an expression. */
    @Test
    void postgresHasItsOwnNamesForMany() {
        String[][] cases = {
            {"char(65)", "CHR(65)"}, {"space(3)", "REPEAT(' ', 3)"},
            {"length(note)", "LENGTH(RTRIM(note))"},
            {"insert(note, 2, 3, 'x')", "OVERLAY(note PLACING 'x' FROM 2 FOR 3)"},
            {"truncate(1.29, 1)", "TRUNC(1.29, 1)"}, {"rand()", "RANDOM()"},
            {"dayname(d)", "TO_CHAR(d, 'Day')"}, {"monthname(d)", "TO_CHAR(d, 'Month')"},
            {"dayofweek(d)", "EXTRACT(DOW FROM d) + 1"},
            {"dayofyear(d)", "EXTRACT(DOY FROM d)"}, {"week(d)", "EXTRACT(WEEK FROM d)"},
            {"quarter(d)", "EXTRACT(QUARTER FROM d)"},
            {"timestampadd(SQL_TSI_SECOND, 1, d)", "(d + (1) * INTERVAL '1 second')"},
            {"timestampadd(SQL_TSI_MINUTE, n, d)", "(d + (n) * INTERVAL '1 minute')"},
            {"timestampadd(SQL_TSI_HOUR, 1, d)", "(d + (1) * INTERVAL '1 hour')"},
            {"timestampadd(sql_tsi_day, 1, d)", "(d + (1) * INTERVAL '1 day')"},
            {"timestampadd(SQL_TSI_WEEK, 1, d)", "(d + (1) * INTERVAL '7 days')"},
            {"timestampadd(SQL_TSI_MONTH, 1, d)", "(d + (1) * INTERVAL '1 month')"},
            {"timestampadd(SQL_TSI_QUARTER, 1, d)", "(d + (1) * INTERVAL '3 months')"},
            {"timestampadd(SQL_TSI_YEAR, 1, d)", "(d + (1) * INTERVAL '1 year')"},
        };
        for (String[] c : cases) {
            assertEquals("select " + c[1], pg("select {fn " + c[0] + "}"));
        }
    }

    @Test
    void aDifferenceIsCountedInWholeUnits() {
        String of = "CAST(a AS TIMESTAMP)";
        String to = "CAST(b AS TIMESTAMP)";
        String seconds = "EXTRACT(EPOCH FROM " + to + " - " + of + ")";
        String months = "(EXTRACT(YEAR FROM AGE(" + to + ", " + of + ")) * 12 + "
                + "EXTRACT(MONTH FROM AGE(" + to + ", " + of + ")))";
        String[][] units = {{"SECOND", seconds}, {"MINUTE", seconds + " / 60"},
            {"HOUR", seconds + " / 3600"}, {"DAY", seconds + " / 86400"},
            {"WEEK", seconds + " / 604800"}, {"MONTH", months}, {"QUARTER", months + " / 3"},
            {"YEAR", months + " / 12"}};
        for (String[] unit : units) {
            assertEquals("select CAST(TRUNC(" + unit[1] + ") AS BIGINT)",
                    pg("select {fn timestampdiff(SQL_TSI_" + unit[0] + ", a, b)}"));
        }
        assertEquals(pg("select {fn timestampdiff(SQL_TSI_FRAC_SECOND, a, b)}"),
                "select timestampdiff(SQL_TSI_FRAC_SECOND, a, b)", "left for the server to name");
        assertEquals("select timestampadd(SQL_TSI_FRAC_SECOND, 1, b)",
                pg("select {fn timestampadd(SQL_TSI_FRAC_SECOND, 1, b)}"));
        assertEquals("select CHR(1, 2)".replace("CHR", "char"), pg("select {fn char(1, 2)}"));
    }

    /** What PostgreSQL reads as text or as a comment holds no escape. */
    @Test
    void postgresLiteralsAndCommentsAreItsOwn() {
        for (String same : new String[] {
            "select E'it\\'s {fn now()}'", "select e'\\'{d \\'", "select 'a', E'\\'{fn now()}'",
            "/* a /* b */ {fn now()} */ select 1", "/* open /* {fn now()} */ select",
            "select $\u00fcber$ {fn now()} $\u00fcber$", "select $a1_$ {fn now()} $a1_$",
            "select $$ {fn now()} $$"}) {
            assertEquals(same, pg(same));
        }
        assertEquals("select '\\', CURRENT_TIMESTAMP", pg("select '\\', {fn now()}"));
        assertEquals("select name'\\', CURRENT_TIMESTAMP", pg("select name'\\', {fn now()}"));
        assertEquals("/* a /* b */ c */ select CURRENT_TIMESTAMP", pg("/* a /* b */ c */ select {fn now()}"));
        assertEquals("/* a */ select CURRENT_TIMESTAMP /* b */", pg("/* a */ select {fn now()} /* b */"));
        assertEquals("select a$b$ , CURRENT_TIMESTAMP, $b$c", pg("select a$b$ , {fn now()}, $b$c"));
        assertEquals("/* a /* b */ select CURRENT_TIMESTAMP", ora("/* a /* b */ select {fn now()}"));
    }
}
