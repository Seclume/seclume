package space.seclume.mysql;

import java.util.List;

/**
 * What a statement's text says about the database the session is in afterwards.
 * Its first words are read and nothing more: this is no parser, and where the
 * words do not say it, the answer is the careful one.
 */
final class MyStatementText {

    /** With one of these a statement does what it says and runs no other. */
    private static final List<String> BY_THEMSELVES = List.of("select", "insert", "update",
            "delete", "replace", "with", "values", "show", "desc", "describe", "explain",
            "commit", "rollback", "savepoint", "release", "start", "create", "alter", "truncate",
            "lock", "unlock", "grant", "revoke", "load");

    private MyStatementText() {
    }

    /**
     * Whether this text may put the session into another database: {@code use}, or a
     * {@code drop database} of the one it is in. No other statement does; a procedure must
     * not, and several statements in one text are not sent.
     */
    static boolean changesDatabase(String sql) {
        int at = firstWord(sql);
        if (at < 0) {
            return true;                             // code for some versions, and not read here
        }
        if (!word(sql, at, "drop")) {
            return word(sql, at, "use");
        }
        at += 4;
        while (at < sql.length() && Character.isWhitespace(sql.charAt(at))) {
            at++;
        }
        return word(sql, at, "database") || word(sql, at, "schema");
    }

    /** Where the first word is, behind comments and brackets; -1 where a comment is code. */
    private static int firstWord(String sql) {
        int at = 0;
        while (at < sql.length()) {
            char c = sql.charAt(at);
            if (Character.isWhitespace(c) || c == '(') {
                at++;
            } else if (c == '#' || sql.startsWith("--", at)) {
                int end = sql.indexOf('\n', at);
                at = end < 0 ? sql.length() : end + 1;
            } else if (sql.startsWith("/*!", at) || sql.startsWith("/*M!", at)) {
                return -1;
            } else if (sql.startsWith("/*", at)) {
                int end = sql.indexOf("*/", at + 2);
                at = end < 0 ? sql.length() : end + 2;
            } else {
                break;
            }
        }
        return at;
    }

    /**
     * Whether other statements may run in this one: {@code call}, {@code execute}, and what
     * MariaDB takes outside of a procedure - {@code begin not atomic}, {@code if}, a loop,
     * {@code set statement ... for}. Of those one can choose another database, which
     * {@link #changesDatabase} does not see.
     */
    static boolean runsOthers(String sql) {
        int at = firstWord(sql);
        if (at < 0) {
            return true;
        }
        for (String word : BY_THEMSELVES) {
            if (word(sql, at, word)) {
                return false;
            }
        }
        return true;
    }

    private static boolean word(String sql, int at, String word) {
        int end = at + word.length();
        return sql.regionMatches(true, at, word, 0, word.length())
                && (end >= sql.length() || !Character.isJavaIdentifierPart(sql.charAt(end)));
    }
}
