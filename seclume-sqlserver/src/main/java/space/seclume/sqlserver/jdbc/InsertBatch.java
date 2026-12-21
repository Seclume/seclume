package space.seclume.sqlserver.jdbc;

/**
 * An {@code INSERT ... VALUES (?, ...)} taken apart, so that a batch of it can
 * be sent as {@code VALUES (...), (...), ...} - what
 * {@code rewriteBatchedInserts=true} does.
 *
 * <p>Only statements whose shape is beyond doubt are taken apart: an
 * {@code INSERT}, one {@code VALUES} tuple holding every placeholder, and after
 * it nothing. Anything else - {@code INSERT ... SELECT} or {@code EXEC}, a
 * {@code WITH} in front, an {@code OUTPUT} clause (whose rows would have to be
 * matched to the batch's), a second tuple, a {@code ;}, a nested comment -
 * returns null and the batch runs row by row as before. Declining is always
 * safe; guessing is not.
 *
 * <p>The scanner is T-SQL's own: {@code [bracketed]} identifiers with
 * {@code ]]} inside, {@code "quoted"} ones, {@code '...'} strings with
 * {@code ''}, {@code --} and {@code /* *}{@code /} comments.
 */
final class InsertBatch {

    private final String head;
    private final String tuple;
    private final int parameters;

    private InsertBatch(String head, String tuple, int parameters) {
        this.head = head;
        this.tuple = tuple;
        this.parameters = parameters;
    }

    /** The placeholders in one row's tuple. */
    int parameters() {
        return parameters;
    }

    /** The statement for {@code rows} rows, with {@code ?} placeholders. */
    String sql(int rows) {
        StringBuilder text = new StringBuilder(head.length() + rows * (tuple.length() + 2));
        text.append(head);
        for (int row = 0; row < rows; row++) {
            if (row > 0) {
                text.append(", ");
            }
            text.append(tuple);
        }
        return text.toString();
    }

    /** The statement taken apart, or null when it is not a plain multi-row-able insert. */
    static InsertBatch parse(String sql) {
        if (sql == null) {
            return null;
        }
        boolean[] code = codeMask(sql);
        if (code == null) {
            return null;
        }
        int at = skipSpace(sql, code, 0);
        if (!word(sql, code, at, "insert")) {
            return null;
        }
        int values = -1;
        for (int i = at; i < sql.length(); i++) {
            if (word(sql, code, i, "select") || word(sql, code, i, "output")
                    || word(sql, code, i, "exec") || word(sql, code, i, "execute")
                    || word(sql, code, i, "default")) {
                return null;
            }
            if (word(sql, code, i, "values")) {
                values = i;
                break;
            }
        }
        if (values < 0) {
            return null;
        }
        int open = skipSpace(sql, code, values + 6);
        if (open >= sql.length() || !code[open] || sql.charAt(open) != '(') {
            return null;
        }
        int depth = 0;
        int close = -1;
        int placeholders = 0;
        for (int i = open; i < sql.length(); i++) {
            if (!code[i]) {
                continue;
            }
            char c = sql.charAt(i);
            if (c == '(') {
                depth++;
            } else if (c == ')' && --depth == 0) {
                close = i;
                break;
            } else if (c == '?') {
                placeholders++;
            }
        }
        if (close < 0 || placeholders == 0) {
            return null;
        }
        for (int i = close + 1; i < sql.length(); i++) {
            if (code[i] && !Character.isWhitespace(sql.charAt(i))) {
                return null;                          // a second tuple, a ';', anything else
            }
        }
        for (int i = 0; i < open; i++) {
            if (code[i] && sql.charAt(i) == '?') {
                return null;                          // a placeholder outside the tuple
            }
        }
        return new InsertBatch(sql.substring(0, open), sql.substring(open, close + 1),
                placeholders);
    }

    /**
     * Which characters are code, not inside a string, an identifier or a
     * comment - or null when the text is anything this scanner is not sure of:
     * an unterminated quote or comment, a comment inside a comment.
     */
    static boolean[] codeMask(String sql) {
        boolean[] code = new boolean[sql.length()];
        int at = 0;
        int length = sql.length();
        while (at < length) {
            char c = sql.charAt(at);
            int end;
            if (c == '\'' || c == '"') {
                end = closing(sql, at, c);
            } else if (c == '[') {
                end = closing(sql, at, ']');
            } else if (c == '-' && at + 1 < length && sql.charAt(at + 1) == '-') {
                int newline = sql.indexOf('\n', at);
                end = newline < 0 ? length : newline + 1;
            } else if (c == '/' && at + 1 < length && sql.charAt(at + 1) == '*') {
                int stop = sql.indexOf("*/", at + 2);
                if (stop < 0 || sql.substring(at + 2, stop).contains("/*")) {
                    return null;                      // T-SQL nests them; not worth guessing
                }
                end = stop + 2;
            } else {
                code[at] = true;
                at++;
                continue;
            }
            if (end < 0) {
                return null;
            }
            at = end;
        }
        return code;
    }

    /** Past the quote that closes the one at {@code start}, a doubled one staying inside; -1 if none. */
    private static int closing(String sql, int start, char quote) {
        int at = start + 1;
        while (at < sql.length()) {
            if (sql.charAt(at) == quote) {
                if (at + 1 < sql.length() && sql.charAt(at + 1) == quote) {
                    at += 2;
                    continue;
                }
                return at + 1;
            }
            at++;
        }
        return -1;
    }

    private static int skipSpace(String sql, boolean[] code, int at) {
        while (at < sql.length() && (!code[at] || Character.isWhitespace(sql.charAt(at)))) {
            at++;
        }
        return at;
    }

    /** Whether the keyword stands at {@code at} as a whole word, in code. */
    private static boolean word(String sql, boolean[] code, int at, String keyword) {
        int end = at + keyword.length();
        if (end > sql.length() || !code[at] || !sql.regionMatches(true, at, keyword, 0,
                keyword.length())) {
            return false;
        }
        return (at == 0 || !wordChar(sql.charAt(at - 1)))
                && (end == sql.length() || !wordChar(sql.charAt(end)));
    }

    private static boolean wordChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '@' || c == '#' || c == '$';
    }
}
