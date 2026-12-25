package space.seclume.postgresql.jdbc;

import java.sql.SQLException;
import java.util.Locale;
import java.util.Set;

/**
 * Turns a statement into one that hands its rows back.
 *
 * <p>PostgreSQL has no separate channel for generated keys, and it does not need one:
 * {@code returning} makes the insert answer with the rows it wrote, keys and all. So
 * "generated keys" here is a rewrite, not a second protocol - and that is also why it is
 * honest: what comes back is what the server really stored, not what the client hoped for.
 */
final class PgKeys {

    /** Not {@code merge}: it has a {@code returning} from PostgreSQL 17 on only. */
    private static final Set<String> WRITES = Set.of("insert", "update", "delete");

    private static final Set<String> VERBS = Set.of("insert", "update", "delete", "merge",
            "select", "values", "table");
    private static final Set<String> NAMES_BEHIND = Set.of("with", "recursive", ",");

    private PgKeys() {
    }

    /**
     * The statement with a {@code returning}, or null for one that writes no rows: asked for
     * keys, a {@code select} or a {@code create table} got one all the same, and was refused.
     *
     * @param columns the columns wanted, or {@code null} for all of them
     */
    static String returning(String sql, String[] columns) throws SQLException {
        boolean writes = false;
        String verb = null;
        // What stood before: behind it, a "with" names its queries - and may name one "insert".
        String before = "";
        int depth = 0;
        int end = 0;                                    // behind the statement's last character
        int at = 0;
        while (at < sql.length()) {
            char c = sql.charAt(at);
            int behind = PgSqlRewriter.pastNonCode(sql, at);
            if (behind != at) {
                end = c == '-' || c == '/' ? end : behind;           // a comment is none of it
                at = behind;
                continue;
            }
            if (!Character.isJavaIdentifierStart(c)) {
                before = depth == 0 && c == ',' ? "," : before;
                depth += c == '(' ? 1 : c == ')' ? -1 : 0;
                at++;
                end = Character.isWhitespace(c) || c == ';' ? end : at;
                continue;
            }
            int from = at;
            while (at < sql.length() && Character.isJavaIdentifierPart(sql.charAt(at))) {
                at++;
            }
            end = at;
            if (depth != 0) {
                continue;
            }
            String word = sql.substring(from, at).toLowerCase(Locale.ROOT);
            boolean named = NAMES_BEHIND.contains(before);
            boolean with = before.isEmpty() && word.equals("with");
            boolean first = before.isEmpty();
            before = word;
            if (writes && word.equals("returning")) {
                return sql;                             // it says so itself
            }
            // The first of them behind the queries is what the statement does: the "update" of
            // "select ... for update" is none.
            if (verb == null && !with && (first || !named && VERBS.contains(word))) {
                verb = word;
                writes = WRITES.contains(word);
                if (!writes) {
                    return null;
                }
            }
        }
        if (!writes) {
            return null;
        }
        // Ahead of what follows the statement: behind "-- the trace id" it was a comment too.
        StringBuilder text = new StringBuilder(sql.length() + 16); // seclume-allow: statement text, never a secret
        text.append(sql, 0, end).append(" returning ");
        if (columns == null || columns.length == 0) {
            text.append('*');
        } else {
            for (int i = 0; i < columns.length; i++) {
                text.append(i > 0 ? ", " : "").append(quoted(columns[i]));
            }
        }
        at = end;
        while (at < sql.length()) {
            int behind = PgSqlRewriter.pastNonCode(sql, at);
            if (behind == at && sql.charAt(at) == ';') {
                at++;
            } else {
                behind = Math.max(behind, at + 1);
                text.append(sql, at, behind);
                at = behind;
            }
        }
        return text.toString();
    }

    /** A column name as the server has to read it - quoted, quotes doubled. */
    private static String quoted(String name) {
        return "\"" + name.replace("\"", "\"\"") + "\"";
    }

    /** Whether the text holds more than one statement. */
    static boolean several(String sql) throws SQLException {
        if (sql.indexOf(';') < 0) {
            return false;
        }
        boolean[] code = PgSqlRewriter.code(sql);
        boolean ended = false;
        for (int i = 0; i < code.length; i++) {
            if (code[i] && sql.charAt(i) == ';') {
                ended = true;
            } else if (ended && !Character.isWhitespace(sql.charAt(i))
                    && (code[i] || "'\"$".indexOf(sql.charAt(i)) >= 0)) {
                return true;
            }
        }
        return false;
    }
}
