package space.seclume.r2dbc;

import java.util.Locale;

/**
 * Whether the rows a statement answers are the ones it wrote: a {@code returning} hands them back.
 *
 * <p>JDBC says rows or a count, not both, so the text has to tell - the statement's own verb, behind
 * whatever stands before it: a tracing comment, parentheses, and the queries of a {@code with},
 * which may write themselves and are not the statement.
 */
final class Writes {

    private final String sql;
    private int at;

    private Writes(String sql) {
        this.sql = sql;
    }

    static boolean rowsAreWritten(String sql) {
        return new Writes(sql).verbWrites();
    }

    private boolean verbWrites() {
        boolean with = false;
        boolean name = false;                   // the next word names a query of the with
        int depth = 0;
        while (skipped()) {
            char c = sql.charAt(at);
            if (c == '(') {
                depth++;
                at++;
            } else if (c == ')') {
                depth--;
                at++;
            } else if (c == ',') {
                name |= with && depth == 0;
                at++;
            } else if (Character.isLetter(c) || c == '_') {
                String word = word();
                if (with && depth > 0) {
                    continue;                   // inside one of its queries
                }
                if (name) {
                    name = word.equals("recursive");
                    continue;
                }
                switch (word) {
                    case "with" -> {
                        with = true;
                        name = true;
                    }
                    case "insert", "update", "delete", "merge" -> {
                        return true;
                    }
                    case "select", "values", "table" -> {
                        return false;
                    }
                    default -> {
                        if (!with) {
                            return false;       // no verb this knows: call, show, explain, ...
                        }
                    }
                }
            } else {
                at++;
            }
        }
        return false;
    }

    private String word() {
        int from = at;
        while (at < sql.length() && (Character.isLetterOrDigit(sql.charAt(at))
                || sql.charAt(at) == '_' || sql.charAt(at) == '$')) {
            at++;
        }
        return sql.substring(from, at).toLowerCase(Locale.ROOT);
    }

    /** Past white space, comments and quoted text; false at the end. */
    private boolean skipped() {
        while (at < sql.length()) {
            char c = sql.charAt(at);
            if (Character.isWhitespace(c)) {
                at++;
            } else if (sql.startsWith("--", at) || c == '#') {
                int end = sql.indexOf('\n', at);
                at = end < 0 ? sql.length() : end + 1;
            } else if (sql.startsWith("/*", at)) {
                comment();
            } else if (c == '\'' || c == '"' || c == '`') {
                quoted(c);
            } else if (c == '[') {
                quoted(']');
            } else if (c == '$' && dollarQuoted()) {
                // past it
            } else {
                return true;
            }
        }
        return false;
    }

    /** One comment, with those inside it: PostgreSQL and SQL Server nest them. */
    private void comment() {
        int depth = 0;
        do {
            if (sql.startsWith("/*", at)) {
                depth++;
                at += 2;
            } else if (sql.startsWith("*/", at)) {
                depth--;
                at += 2;
            } else {
                at++;
            }
        } while (depth > 0 && at < sql.length());
    }

    /** A doubled quote is one inside: it ends this and begins the next, which comes to the same. */
    private void quoted(char end) {
        int close = sql.indexOf(end, at + 1);
        at = close < 0 ? sql.length() : close + 1;
    }

    private boolean dollarQuoted() {
        int tag = sql.indexOf('$', at + 1);
        if (tag < 0) {
            return false;
        }
        for (int i = at + 1; i < tag; i++) {
            if (!Character.isLetterOrDigit(sql.charAt(i)) && sql.charAt(i) != '_') {
                return false;
            }
        }
        String mark = sql.substring(at, tag + 1);
        int close = sql.indexOf(mark, tag + 1);
        at = close < 0 ? sql.length() : close + mark.length();
        return true;
    }
}
