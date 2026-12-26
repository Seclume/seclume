package space.seclume.postgresql.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.SQLException;

import org.junit.jupiter.api.Test;

/**
 * The rewrite from {@code ?} to {@code $n} - position by position.
 *
 * <p>These tests are the real safeguard against the obvious mistake: replacing
 * a question mark that is not one.
 */
class PgSqlRewriterTest {

    private static String rewrite(String sql) throws SQLException {
        return PgSqlRewriter.rewrite(sql).sql();
    }

    @Test
    void numbersThePlaceholders() throws Exception {
        assertEquals("select $1, $2 where id = $3",
                rewrite("select ?, ? where id = ?"));
        assertEquals(3, PgSqlRewriter.rewrite("select ?, ? where id = ?").parameters());
    }

    @Test
    void leavesQuestionMarksInsideLiteralsAlone() throws Exception {
        assertEquals("select 'wirklich?' , $1", rewrite("select 'wirklich?' , ?"));
        assertEquals("select \"spalte?\" from t where a = $1",
                rewrite("select \"spalte?\" from t where a = ?"));
        // A doubled quote does not end the literal.
        assertEquals("select 'a''b?c', $1", rewrite("select 'a''b?c', ?"));
    }

    @Test
    void leavesQuestionMarksInCommentsAlone() throws Exception {
        assertEquals("select 1 -- was? \nwhere a = $1",
                rewrite("select 1 -- was? \nwhere a = ?"));
        assertEquals("select /* ? und /* geschachtelt ? */ noch */ $1",
                rewrite("select /* ? und /* geschachtelt ? */ noch */ ?"));
    }

    @Test
    void leavesDollarQuotedBodiesAlone() throws Exception {
        assertEquals("do $$ begin raise notice 'was?'; end $$; select $1",
                rewrite("do $$ begin raise notice 'was?'; end $$; select ?"));
        assertEquals("select $tag$ ? $tag$, $1", rewrite("select $tag$ ? $tag$, ?"));
    }

    @Test
    void keepsTheJsonbOperators() throws Exception {
        assertEquals("select data ?| array['a'] and data ?& array['b'] from t",
                rewrite("select data ?| array['a'] and data ?& array['b'] from t"));
        // ?? is the escaped single question mark.
        assertEquals("select data ? array['a']", rewrite("select data ?? array['a']"));
    }

    /** {@code ?|} is an operator, and in {@code ?||} the bars are the joining of texts. */
    @Test
    void aPlaceholderMayBeJoinedToWhatFollows() throws Exception {
        assertEquals("select '%'||$1||'%'", rewrite("select '%'||?||'%'"));
        assertEquals("select a ?| array[$1]", rewrite("select a ?| array[?]"));
        assertEquals("select a ?& $1", rewrite("select a ?& ?"));
        assertEquals("select $1||$2", rewrite("select ?||?"));
    }

    private static String alone(String sql) throws Exception {
        return PgSqlRewriter.rewrite(sql).alone().toString();
    }

    @Test
    void aPlaceholderWithNothingBesideItIsNamed() throws Exception {
        assertEquals("{0, 2}", alone("select 1 where ? is null or a = ? or ?  IS NOT  NULL"));
        assertEquals("{}", alone("select ? isnull, ? is distinct from 1, ? is nullable"));
        assertEquals("{0, 1}", alone("select concat('%', ?, ?), upper(?), (?)"));
        assertEquals("{0}", alone("select pg_catalog.CONCAT_WS ( ? , x || ?, lower(?))"));
        assertEquals("{1}", alone("select format(lower(?), ?, ? + 1)"));
        assertEquals("{}", alone("select ')', concatenate(?), \"concat\", (?), ?"));
        assertEquals("{0}", alone("? is null"));
        assertEquals("{}", alone("), (?), ?) is"));
    }

    @Test
    void castsAreNotPlaceholders() throws Exception {
        assertEquals("select $1::text, x::int", rewrite("select ?::text, x::int"));
    }

    @Test
    void unterminatedLiteralsAreRejected() {
        assertThrows(SQLException.class, () -> rewrite("select 'offen"));
        assertThrows(SQLException.class, () -> rewrite("select /* offen"));
    }

    /** {@code ??} is one question mark, wherever it is an operator and nowhere else. */
    @Test
    void twoMarksAreOne() throws Exception {
        assertEquals("select '{}'::jsonb ? 'a'", PgSqlRewriter.singleMarks("select '{}'::jsonb ?? 'a'"));
        assertEquals("a ?| b '??' \"??\" /* ?? */ $$ ?? $$ E'\\'??' -- ??",
                PgSqlRewriter.singleMarks("a ??| b '??' \"??\" /* ?? */ $$ ?? $$ E'\\'??' -- ??"));
        assertEquals("select 'x' ? 1", PgSqlRewriter.singleMarks("select 'x' ? 1"));
    }

    @Test
    void aDollarWithinANameBeginsNoLiteral() throws Exception {
        assertEquals("select a$b$ , $1, $b$c", rewrite("select a$b$ , ?, $b$c"));
        assertEquals("select $b$ ? $b$", rewrite("select $b$ ? $b$"));
    }

    @Test
    void everyCharacterIsCodeOrNot() throws Exception {
        String[] sql = {"a", "'b'", " ", "\"c\"", ";", "--d\n", "e", "/*f/*g*/*/", "h-i/j ",
            "E'k\\''", " ", "$x$l$x$", " m"};
        StringBuilder expected = new StringBuilder();
        for (String part : sql) {
            boolean text = part.length() > 1 && "'\"-/E$".indexOf(part.charAt(0)) >= 0;
            expected.append((text ? "_" : "c").repeat(part.length()));
        }
        StringBuilder found = new StringBuilder();
        for (boolean code : PgSqlRewriter.code(String.join("", sql))) {
            found.append(code ? 'c' : '_');
        }
        assertEquals(expected.toString(), found.toString());
    }

    @Test
    void argumentsEndAtTheCommasBetweenThem() throws Exception {
        assertEquals(java.util.List.of("?", "f(1, 2)", "'a,b'", "array[1, 2]", "/* , */ ?"),
                PgSqlRewriter.arguments(" ?, f(1, 2), 'a,b', array[1, 2],/* , */ ? "));
        assertEquals(java.util.List.of(), PgSqlRewriter.arguments("  "));
        assertEquals(java.util.List.of("?", ""), PgSqlRewriter.arguments("?,"));
    }
}
