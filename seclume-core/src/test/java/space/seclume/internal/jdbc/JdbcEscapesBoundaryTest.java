package space.seclume.internal.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

import space.seclume.internal.jdbc.JdbcEscapes.Dialect;

/**
 * Where {@link JdbcEscapes} stops reading something as SQL and starts
 * reading it as a comment, a string or an escape - and where it stops
 * again. Each case puts an escape on the far side of the line: translated
 * where the scanner is back in SQL, left alone inside a comment or a string.
 * A scanner that ends a comment one character early, or begins one where
 * there is none, is seen in the output; without an escape behind it, text
 * copied character by character looks the same as text copied in one go.
 */
class JdbcEscapesBoundaryTest {

    private static String pg(String sql) {
        return JdbcEscapes.translate(sql, Dialect.POSTGRESQL);
    }

    @Test
    void anEscapeAtTheVeryStartIsTranslated() {
        assertEquals("UPPER(a)", pg("{fn ucase(a)}"));
    }

    @Test
    void aLineCommentKeepsItsEscapesToTheEndOfTheLine() {
        assertEquals("-- {fn ucase(x)}\nUPPER(y)", pg("-- {fn ucase(x)}\n{fn ucase(y)}"));
        assertEquals("UPPER(y) -- {fn ucase(x)}", pg("{fn ucase(y)} -- {fn ucase(x)}"));
        // One minus is no comment; one at the very end is just itself.
        assertEquals("x -UPPER(y)", pg("x -{fn ucase(y)}"));
        assertEquals("UPPER(a) -", pg("{fn ucase(a)} -"));
    }

    @Test
    void aBlockCommentEndsAtItsOwnCloseAndNowhereElse() {
        assertEquals("/* {fn ucase(x)} */ UPPER(y)", pg("/* {fn ucase(x)} */ {fn ucase(y)}"));
        assertEquals("/* {fn ucase(x)}", pg("/* {fn ucase(x)}"));
        // The opener's slash is no close: "/*/" opens and goes on.
        assertEquals("/*/ {fn ucase(x)} */ UPPER(y)", pg("/*/ {fn ucase(x)} */ {fn ucase(y)}"));
        // After the close, a star is a star - and "*/" outside a comment opens nothing.
        assertEquals("/* a */* UPPER(x) */", pg("/* a */* {fn ucase(x)} */"));
        assertEquals("a */UPPER(b)", pg("a */{fn ucase(b)}"));
        assertEquals("a / UPPER(b)", pg("a / {fn ucase(b)}"));
        assertEquals("UPPER(a) /", pg("{fn ucase(a)} /"));
    }

    @Test
    void aStringEndsAtItsQuoteAndADoubledQuoteIsNoEnd() {
        assertEquals("'it''s {fn ucase(x)}' UPPER(y)", pg("'it''s {fn ucase(x)}' {fn ucase(y)}"));
        assertEquals("UPPER(a) = 'b'", pg("{fn ucase(a)} = 'b'"));
        assertEquals("UPPER(a) = ''", pg("{fn ucase(a)} = ''"));
        assertEquals("\"{fn ucase(x)}\" UPPER(y)", pg("\"{fn ucase(x)}\" {fn ucase(y)}"));
        assertEquals("'{fn ucase(x)}", pg("'{fn ucase(x)}"));
        // An empty string ends where it starts: its two quotes are no doubled quote.
        assertEquals("'' UPPER(x)", pg("'' {fn ucase(x)}"));
    }

    @Test
    void aBacktickQuotesOnlyOnMySql() {
        assertEquals("`UPPER(x)`", pg("`{fn ucase(x)}`"));
        assertEquals("`{escape 'x'}` ESCAPE 'y'",
                JdbcEscapes.translate("`{escape 'x'}` {escape 'y'}", Dialect.MYSQL));
    }

    @Test
    void mySqlsBackslashRightAfterTheQuoteEscapesTheNextCharacter() {
        // '\'' is a string holding one quote; the escape after it is SQL.
        assertEquals("'\\'' ESCAPE '!'",
                JdbcEscapes.translate("'\\'' {escape '!'}", Dialect.MYSQL));
    }

    @Test
    void aDollarQuoteIsOneOnlyWithATagThatIsOne() {
        assertEquals("$$ {fn ucase(x)} $$ UPPER(y)", pg("$$ {fn ucase(x)} $$ {fn ucase(y)}"));
        assertEquals("$a$ {fn ucase(x)} $a$ UPPER(y)",
                pg("$a$ {fn ucase(x)} $a$ {fn ucase(y)}"));
        assertEquals("$$a$$ UPPER(x)", pg("$$a$$ {fn ucase(x)}"));
        assertEquals("$$ {fn ucase(x)}", pg("$$ {fn ucase(x)}"));
        // Positional parameters are no tags: what lies between them is SQL.
        assertEquals("select $1, UPPER($2)", pg("select $1, {fn ucase($2)}"));
        assertEquals("UPPER(a) $", pg("{fn ucase(a)} $"));
        // MySQL has no dollar quotes, and its escapes other than ESCAPE are its own.
        assertEquals("$$ {fn ucase(x)} $$",
                JdbcEscapes.translate("$$ {fn ucase(x)} $$", Dialect.MYSQL));
    }

    @Test
    void aBraceAtTheEndOrBeforeAnUnfinishedWordIsLeftAsItIs() {
        assertEquals("a {", pg("a {"));
        assertEquals("a {fn", pg("a {fn"));
        assertEquals("a { ", pg("a { "));
        assertEquals("a {  fn", pg("a {  fn"));
        assertEquals("a UPPER(b)", pg("a {  fn ucase(b)}"));
    }

    @Test
    void aFunctionWithoutANameOrWithAnEmptyLastArgumentIsKeptAsWritten() {
        assertEquals("(x)", pg("{fn (x)}"));
        assertEquals("UPPER(a, )", pg("{fn ucase(a,)}"));
        assertEquals("UPPER()", pg("{fn ucase()}"));
        assertEquals("CURRENT_TIMESTAMP", pg("{fn now()}"));
        assertEquals("ucase", pg("{fn ucase}"));
    }
}
