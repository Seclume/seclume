package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import org.junit.jupiter.api.Test;

/**
 * {@link JdbcUrl#redact} at the edges of each of its rules, to the character.
 *
 * <p>{@code JdbcUrlPropertyTest} checks over random URLs that no password
 * survives. What it cannot check is that the boundaries of each rule sit
 * where the documentation says: that a URL may start with the {@code //}
 * or the {@code /} a rule looks for, that the authority ends at the first
 * {@code / ? #} and not one character later, that a brace-quoted SQL Server
 * value ends at its own closing brace even at the very end of the URL. A
 * comparison one off at any of these hides a little more or a little less,
 * and only an exact expected string notices the difference (run
 * 43416680859, {@code JdbcUrl}: 30 survivors).
 */
class JdbcUrlRedactEdgeTest {

    private static void redacts(String url, String expected) {
        assertEquals(expected, JdbcUrl.redact(url), url);
    }

    /** A rule's marker at the very first character still starts the rule. */
    @Test
    void aLoginAtTheVeryStartOfTheTextIsHidden() {
        redacts("//app:zlStart1@db", "//app:?@db");
        redacts("/scott/zlStart2@db", "/?@db");
        assertFalse(JdbcUrl.redact("//app:zlStart1@db").contains("zlStart1"));
        assertFalse(JdbcUrl.redact("/scott/zlStart2@db").contains("zlStart2"));
    }

    /**
     * Oracle's EZConnect form, {@code thin:@//host}, with a {@code user:password@}
     * typed into its authority. The {@code @} before the {@code //} took the
     * URL for Oracle's {@code user/password@}, found no {@code /} before it
     * and hid nothing: the password stood in the message that named the URL.
     * Found with this test; it fails on the code before the fix.
     */
    @Test
    void aLoginAfterOraclesAtSlashSlashIsHidden() {
        redacts("jdbc:oracle:thin:@//app:zlEz1@db:1521/svc", "jdbc:oracle:thin:@//app:?@db:1521/svc");
        redacts("jdbc:mysql:@//app:zlEz2@db/x", "jdbc:mysql:@//app:?@db/x");
        redacts("@x//app:zlEz3@h", "@x//app:?@h");
        redacts("jdbc:oracle:thin:@//db:1521/svc", "jdbc:oracle:thin:@//db:1521/svc");
        redacts("jdbc:oracle:thin:scott/zlEz4@//db:1521/svc", "jdbc:oracle:thin:scott/?@//db:1521/svc");
    }

    /** An @ behind an option's = is that option's. */
    @Test
    void anAtSignAmongTheOptionsEndsNoLogin() {
        redacts("jdbc:x://db:5432/x?a=b@c", "jdbc:x://db:5432/x?a=?");
        redacts("jdbc:x://db:5432/x", "jdbc:x://db:5432/x");
    }

    /** What stands ahead of the {@code //} is no part of the login. */
    @Test
    void theLoginBeginsBehindTheSlashes() {
        org.junit.jupiter.api.Assertions.assertArrayEquals(new int[] {8, 10},
                JdbcUrl.loginPassword("x?//app:zl@h", 2));
        org.junit.jupiter.api.Assertions.assertNull(JdbcUrl.loginPassword("//app:zl", 0));
        assertEquals("1", JdbcUrl.written("?a=1&b", "a"));
        assertEquals("", JdbcUrl.written("?a=1&b", "b"));
    }

    /**
     * A password with a / ? or # that nobody %-encoded: by RFC 3986 the authority ends in the
     * middle of it, and {@code //app:zl/Slash@db} was shown whole.
     */
    @Test
    void aPasswordThatEndsTheAuthorityIsHiddenWhole() {
        redacts("jdbc:x://app:zl/Slash@db/x", "jdbc:x://app:?@db/x");
        redacts("jdbc:x://app:zl/Sl@sh/2@db/x?user=y", "jdbc:x://app:?@db/x?user=?");
        redacts("jdbc:x://app:zl#Hash@db/x", "jdbc:x://app:?@db/x");
        redacts("jdbc:x://app:zl?Question@db/x?user=y", "jdbc:x://app:?@db/x?user=?");
        // Where the password ends is a guess then: at the last @ there is.
        redacts("jdbc:x://app:zl?a?b/c@db?user=y@z", "jdbc:x://app:?");
        redacts("jdbc:x://app:zl?hun=2@db:5432/x?user=a", "jdbc:x://app:?");
        redacts("jdbc:x://app:zl?a=b?c=d@db/x", "jdbc:x://app:?");
        redacts("jdbc:x://u:5432/@x", "jdbc:x://u:?@x");
        // A server with its port is none, and neither is an address.
        redacts("jdbc:x://db:5432/x?user=a@b", "jdbc:x://db:5432/x?user=?");
        redacts("jdbc:x://db:5432?user=a@b", "jdbc:x://db:5432?user=?");
        redacts("jdbc:x://a:1,b:2/x?user=a@b", "jdbc:x://a:1,b:2/x?user=?");
        redacts("jdbc:x://db:1433;x=y?user=a@b", "jdbc:x://db:1433;x=?");
        redacts("jdbc:x://[::1]?user=a@b", "jdbc:x://[::1]?user=?");
        redacts("jdbc:x://db?user=a@b", "jdbc:x://db?user=?");
        redacts("jdbc:x://db?a=b:c@d", "jdbc:x://db?a=?");
        redacts("jdbc:x://app:zl@db?user=a@b", "jdbc:x://app:?@db?user=?");
        redacts("jdbc:x://app:zl@9?zl@db/x", "jdbc:x://app:?@db/x");
        redacts("jdbc:x://app:zl9?h=1@db", "jdbc:x://app:?");
        redacts("jdbc:x://app:9zl?h=1@db", "jdbc:x://app:?");
        redacts("jdbc:x://app:?zlh=1@db", "jdbc:x://app:?");
        redacts("jdbc:x://db:9090?user=a@b", "jdbc:x://db:9090?user=?");
        redacts("jdbc:x://db/path:a@b", "jdbc:x://db/path:?@b");
        redacts("jdbc:mysql://u:p@db#frag:z@w", "jdbc:mysql://u:?@w");
    }

    @Test
    void theLastAtSignOfTheAuthorityEndsTheLogin() {
        redacts("jdbc:mysql://app:zlAt@Twice@db/x?useSSL=true", "jdbc:mysql://app:?@db/x?useSSL=?");
    }

    /** Oracle's user/password@: a quoted password may hold an @. */
    @Test
    void anOraclePasswordInQuotesIsHiddenWholeWithItsAtSign() {
        redacts("jdbc:oracle:thin:scott/\"zl@Quoted\"@db:1521/svc", "jdbc:oracle:thin:scott/?@db:1521/svc");
        redacts("jdbc:oracle:thin:@db:1521/svc?password=zlQ", "jdbc:oracle:thin:@db:1521/svc?password=?");
    }

    /** In quotes is how Oracle wants it. Who has left them out reads the refusal, and so does the log. */
    @Test
    void anOraclePasswordWithAnAtSignAndNoQuotesIsHiddenWhole() {
        redacts("jdbc:oracle:thin:scott/zl@Rest@//db:1521/svc", "jdbc:oracle:thin:scott/?@//db:1521/svc");
        redacts("jdbc:oracle:thin:scott/zl@Rest@db:1521:sid?a=b@c", "jdbc:oracle:thin:scott/?@db:1521:sid?a=?");
        redacts("jdbc:oracle:thin:scott/zl@Re//st@db:1521:sid", "jdbc:oracle:thin:scott/?@db:1521:sid");
        redacts("jdbc:oracle:thin:scott/zl@db:1521/svc?a=b@c", "jdbc:oracle:thin:scott/?@db:1521/svc?a=?");
    }

    /** SQL Server's {...}: }} is a brace inside, and the value runs to its own closing brace. */
    @Test
    void aBraceQuotedValueEndsAtItsOwnClosingBrace() {
        redacts("jdbc:sqlserver://db;password={zl}}B;c};user=sa", "jdbc:sqlserver://db;password=?;user=?");
        redacts("jdbc:sqlserver://db;password={zlEnd}", "jdbc:sqlserver://db;password=?");
        redacts("jdbc:sqlserver://db;password={zlOpen", "jdbc:sqlserver://db;password=?");
        redacts("jdbc:sqlserver://db;password={zl}};user=sa", "jdbc:sqlserver://db;password=?");
        redacts("jdbc:sqlserver://db;password={zl};user=sa", "jdbc:sqlserver://db;password=?;user=?");
    }

    /** Before the query a ? belongs to the value - SQL Server's values may have one. */
    @Test
    void aQuestionMarkInsideAValueBeforeTheQueryIsTheValues() {
        redacts("jdbc:sqlserver://db;password=zl?Q;user=sa", "jdbc:sqlserver://db;password=?;user=?");
    }

    @Test
    void everyQueryValueIsHiddenAndABareFlagAfterAPasswordIsAmbiguous() {
        redacts("jdbc:postgresql://db/app?user=a&password=zlQ&ssl", "jdbc:postgresql://db/app?user=?&password=?");
        redacts("jdbc:postgresql://db/app?user=a&&password=zl=Q&x=", "jdbc:postgresql://db/app?user=?&&password=?&x=");
        redacts("jdbc:x://db?a=\"q?w\"&b=c", "jdbc:x://db?a=?&b=?");
    }

    /** A password with an unescaped separator in it: what stands behind may be its rest. */
    @Test
    void whatMayBeTheRestOfAPasswordIsNotShown() {
        for (String name : new String[] {"password", "passwd", "pass", "pwd"}) {
            redacts("jdbc:x://h/d;" + name + "=zlQ;tail", "jdbc:x://h/d;" + name + "=?");
        }
        redacts("jdbc:x://h/d;password=zlQ;=tail", "jdbc:x://h/d;password=?");
        redacts("jdbc:x:(password=zlQ)tail", "jdbc:x:(password=?");
        redacts("jdbc:x:(password=zlQ)", "jdbc:x:(password=?)");
        redacts("jdbc:x://(password=zlQ)(host=h1)", "jdbc:x://(password=?)(host=?)");
    }

    /** A ? inside quotes does not start the query; the one after them does. */
    @Test
    void aQuotedDescriptorIsNotTheQuery() {
        redacts("jdbc:oracle:thin:@\"(DESCRIPTION=(HOST=db)(PORT=1)\"?password=zlQ",
                "jdbc:oracle:thin:@\"(DESCRIPTION=(HOST=db)(PORT=1)\"?password=?");
        redacts("jdbc:mysql://address=(host=db)(password=zlKv)/x", "jdbc:mysql://address=(host=?)(password=?)/x");
        redacts("jdbc:x:\"//u:zlQ@h\"", "jdbc:x:\"//u:?@h\"");
    }

    @Test
    void nothingToHideIsReturnedAsItIs() {
        redacts("jdbc:seclume:postgresql://db:5432/app", "jdbc:seclume:postgresql://db:5432/app");
        redacts("", "");
        redacts("null", "null");
        assertEquals("null", JdbcUrl.redact(null));
    }
}
