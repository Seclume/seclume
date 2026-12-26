package space.seclume.postgresql.jdbc;

import java.sql.SQLException;

/**
 * Translates JDBC's question marks into PostgreSQL's placeholders.
 *
 * <p>JDBC writes {@code where id = ?}, the server wants {@code where id = $1}.
 * This rewrite is the only intervention seclume makes on the SQL - and it has
 * to be exact, because a question mark does not mean the same thing
 * everywhere:
 *
 * <ul>
 *   <li>inside {@code 'text?'} it is text,</li>
 *   <li>inside {@code "column?"} it is part of an identifier,</li>
 *   <li>inside {@code $$...?...$$} it is text in a dollar quote,</li>
 *   <li>inside {@code -- ?} and {@code /* ? *&#47;} it is a comment,</li>
 *   <li>and {@code ?|}, {@code ?&} and {@code ??} are operators on
 *       {@code jsonb} and on geometries.</li>
 * </ul>
 *
 * <p>That is why this really reads rather than replaces. A
 * {@code String.replace} would be one line - and would destroy every question
 * mark in every text literal as soon as somebody writes one.
 */
final class PgSqlRewriter {

    /**
     * The result: rewritten SQL and the number of placeholders.
     *
     * @param alone the placeholders, from 0, beside which nothing says what they are:
     *              {@code ? is null}, or an argument of a function that takes anything. The
     *              server refuses such a one unless it is told the type.
     */
    record Rewritten(String sql, int parameters, java.util.BitSet alone) {
    }

    /** Functions whose arguments may be of any type, so that they say nothing about one. */
    private static final java.util.Set<String> TAKE_ANYTHING = java.util.Set.of("concat",
            "concat_ws", "format", "json_build_array", "json_build_object", "jsonb_build_array",
            "jsonb_build_object", "num_nonnulls", "num_nulls", "to_json", "to_jsonb");

    private PgSqlRewriter() {
    }

    static Rewritten rewrite(String sql) throws SQLException {
        StringBuilder out = new StringBuilder(sql.length() + 16);
        java.util.BitSet alone = new java.util.BitSet();
        // For each open parenthesis, whether it is the list of a function that takes anything.
        java.util.BitSet anything = new java.util.BitSet();
        int depth = 0;
        int parameters = 0;
        int i = 0;
        int length = sql.length();
        while (i < length) {
            int behind = copyNonCode(sql, i, out);
            if (behind != i) {
                i = behind;
                continue;
            }
            char c = sql.charAt(i);
            switch (c) {
                case '?' -> {
                    // ?? is the escaped question mark, ?| and ?& are jsonb operators.
                    char next = i + 1 < length ? sql.charAt(i + 1) : '\0';
                    // ?|| is a parameter and what is joined to it, as in '%'||?||'%'.
                    boolean joined = next == '|' && i + 2 < length && sql.charAt(i + 2) == '|';
                    if (next == '?') {
                        out.append('?');
                        i += 2;
                    } else if ((next == '|' || next == '&') && !joined) {
                        out.append(c).append(next);
                        i += 2;
                    } else {
                        i++;
                        if (isNullBehind(sql, i) || anything.get(depth) && wholeArgument(sql, i,
                                out)) {
                            alone.set(parameters);
                        }
                        out.append('$').append(++parameters);
                    }
                }
                case '(' -> {
                    anything.set(++depth, TAKE_ANYTHING.contains(nameAtEnd(out)));
                    out.append(c);
                    i++;
                }
                case ')' -> {
                    depth = Math.max(0, depth - 1);
                    out.append(c);
                    i++;
                }
                default -> {
                    out.append(c);
                    i++;
                }
            }
        }
        return new Rewritten(out.toString(), parameters, alone);
    }

    /**
     * Copies a literal, a quoted identifier or a comment that begins at {@code i}.
     *
     * @return behind it, or {@code i} where code stands
     */
    private static int copyNonCode(String sql, int i, StringBuilder out) throws SQLException {
        char c = sql.charAt(i);
        switch (c) {
            case 'E', 'e' -> {
                if (i + 1 < sql.length() && sql.charAt(i + 1) == '\''
                        && (i == 0 || !identifierPart(sql.charAt(i - 1)))) {
                    // E'...': here a backslash escapes - E'it\'s ?' is one literal,
                    // and its ? is text. Read as a plain literal, it ended at the
                    // escaped quote and the ? after it became a parameter.
                    out.append(c);
                    return copyEscaped(sql, i + 1, out);
                }
            }
            case '\'', '"' -> {
                return copyQuoted(sql, i, c, out);
            }
            case '-' -> {
                if (sql.startsWith("--", i)) {
                    return copyLineComment(sql, i, out);
                }
            }
            case '/' -> {
                if (sql.startsWith("/*", i)) {
                    return copyBlockComment(sql, i, out);
                }
            }
            case '$' -> {
                int end = i > 0 && identifierPart(sql.charAt(i - 1)) ? -1
                        : dollarQuoteEnd(sql, i);
                if (end >= 0) {
                    out.append(sql, i, end);
                    return end;
                }
            }
            default -> {
                // code
            }
        }
        return i;
    }

    /**
     * For every character, whether it is code - as PostgreSQL reads it, with its escape
     * strings, dollar quotes and comments within comments.
     */
    static boolean[] code(String sql) throws SQLException {
        boolean[] code = new boolean[sql.length()];
        int i = 0;
        while (i < code.length) {
            int behind = pastNonCode(sql, i);
            if (behind == i) {
                code[i++] = true;
            } else {
                i = behind;
            }
        }
        return code;
    }

    /**
     * {@code ??} as the one question mark it stands for - in a statement without parameters
     * too, where a single one is an operator already.
     */
    static String singleMarks(String sql) throws SQLException {
        if (!sql.contains("??")) {
            return sql;
        }
        StringBuilder out = new StringBuilder(sql.length());
        int i = 0;
        while (i < sql.length()) {
            int behind = copyNonCode(sql, i, out);
            if (behind != i) {
                i = behind;
                continue;
            }
            out.append(sql.charAt(i));
            i += sql.startsWith("??", i) ? 2 : 1;
        }
        return out.toString();
    }

    /** The arguments of a call, by the commas that are not inside of one. */
    static java.util.List<String> arguments(String text) throws SQLException {
        java.util.List<String> arguments = new java.util.ArrayList<>();
        int depth = 0;
        int start = 0;
        int i = 0;
        while (i < text.length()) {
            int behind = pastNonCode(text, i);
            if (behind != i) {
                i = behind;
                continue;
            }
            char c = text.charAt(i);
            depth += c == '(' || c == '[' ? 1 : c == ')' || c == ']' ? -1 : 0;
            if (c == ',' && depth == 0) {
                arguments.add(text.substring(start, i).strip());
                start = i + 1;
            }
            i++;
        }
        String last = text.substring(start).strip();
        if (!last.isEmpty() || !arguments.isEmpty()) {
            arguments.add(last);
        }
        return arguments;
    }

    /** Behind the literal, quoted identifier or comment that begins here; {@code i} at code. */
    static int pastNonCode(String sql, int i) throws SQLException {
        return copyNonCode(sql, i, new StringBuilder(0));
    }

    /** The function name {@code out} ends with, in lower case and without its schema. */
    private static String nameAtEnd(StringBuilder out) {
        int end = out.length();
        while (end > 0 && Character.isWhitespace(out.charAt(end - 1))) {
            end--;
        }
        int start = end;
        while (start > 0 && identifierPart(out.charAt(start - 1))) {
            start--;
        }
        return out.substring(start, end).toLowerCase(java.util.Locale.ROOT);
    }

    /** Whether nothing but the placeholder stands between two commas of the argument list. */
    private static boolean wholeArgument(String sql, int behind, StringBuilder before) {
        int last = before.length() - 1;
        while (last >= 0 && Character.isWhitespace(before.charAt(last))) {
            last--;
        }
        int next = pastBlanks(sql, behind);
        return last >= 0 && (before.charAt(last) == '(' || before.charAt(last) == ',')
                && next < sql.length() && (sql.charAt(next) == ',' || sql.charAt(next) == ')');
    }

    /** Whether {@code is [not] null} stands behind the placeholder. */
    private static boolean isNullBehind(String sql, int behind) {
        int at = word(sql, pastBlanks(sql, behind), "is");
        if (at < 0) {
            return false;
        }
        int not = word(sql, at, "not");
        return word(sql, not < 0 ? at : not, "null") >= 0;
    }

    /** Past {@code word} and the blanks behind it when it stands at {@code at}, else -1. */
    private static int word(String sql, int at, String word) {
        int end = at + word.length();
        return sql.regionMatches(true, at, word, 0, word.length())
                && (end == sql.length() || !identifierPart(sql.charAt(end)))
                ? pastBlanks(sql, end) : -1;
    }

    private static int pastBlanks(String sql, int at) {
        int next = at;
        while (next < sql.length() && Character.isWhitespace(sql.charAt(next))) {
            next++;
        }
        return next;
    }

    /** Copies a literal or an identifier; doubling the character escapes it. */
    private static int copyQuoted(String sql, int start, char quote, StringBuilder out)
            throws SQLException {
        out.append(quote);
        int i = start + 1;
        while (i < sql.length()) {
            char c = sql.charAt(i);
            if (c == quote) {
                out.append(c);
                if (i + 1 < sql.length() && sql.charAt(i + 1) == quote) {
                    out.append(quote);
                    i += 2;
                    continue;
                }
                return i + 1;
            }
            // A backslash only escapes inside E'...'; outside it is a
            // character like any other. This loop copies both unchanged.
            out.append(c);
            i++;
        }
        throw new SQLException("unterminated " + (quote == '\'' ? "string literal" : "identifier")
                + " in: " + shape(sql));
    }

    /** An escape string's body from its opening quote: a backslash takes the next character with it. */
    private static int copyEscaped(String sql, int start, StringBuilder out) throws SQLException {
        out.append('\'');
        int i = start + 1;
        while (i < sql.length()) {
            char c = sql.charAt(i);
            if (c == '\\' && i + 1 < sql.length()) {
                out.append(c).append(sql.charAt(i + 1));
                i += 2;
                continue;
            }
            out.append(c);
            if (c == '\'') {
                if (i + 1 < sql.length() && sql.charAt(i + 1) == '\'') {
                    out.append('\'');
                    i += 2;
                    continue;
                }
                return i + 1;
            }
            i++;
        }
        throw new SQLException("unterminated escape string in: " + shape(sql));
    }

    private static boolean identifierPart(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '$';
    }

    private static int copyLineComment(String sql, int start, StringBuilder out) {
        int end = sql.indexOf('\n', start);
        if (end < 0) {
            out.append(sql, start, sql.length());
            return sql.length();
        }
        out.append(sql, start, end + 1);
        return end + 1;
    }

    /** Block comments nest in PostgreSQL - unlike in C. */
    private static int copyBlockComment(String sql, int start, StringBuilder out)
            throws SQLException {
        int depth = 0;
        int i = start;
        while (i < sql.length()) {
            if (sql.startsWith("/*", i)) {
                depth++;
                out.append("/*");
                i += 2;
            } else if (sql.startsWith("*/", i)) {
                depth--;
                out.append("*/");
                i += 2;
                if (depth == 0) {
                    return i;
                }
            } else {
                out.append(sql.charAt(i));
                i++;
            }
        }
        throw new SQLException("unterminated block comment in: " + shape(sql));
    }

    /**
     * The end of a dollar quote {@code $tag$ ... $tag$}, or -1 if none starts
     * at this position at all (then {@code $} is part of {@code $1} or of an
     * identifier, say).
     */
    private static int dollarQuoteEnd(String sql, int start) {
        int i = start + 1;
        while (i < sql.length() && (Character.isLetterOrDigit(sql.charAt(i))
                || sql.charAt(i) == '_')) {
            // A digit right after the dollar means $1 - not a quote.
            if (i == start + 1 && Character.isDigit(sql.charAt(i))) {
                return -1;
            }
            i++;
        }
        if (i >= sql.length() || sql.charAt(i) != '$') {
            return -1;
        }
        String tag = sql.substring(start, i + 1);
        int end = sql.indexOf(tag, i + 1);
        return end < 0 ? -1 : end + tag.length();
    }

    /**
     * A statement named in a message, with its values taken out.
     *
     * <p>The text must not travel: a literal in it can be a password, a card
     * number or a person, and an exception message is precisely what ends up
     * in a log. The shape says which statement it was and carries none of
     * that - see {@link space.seclume.QueryFingerprint}.
     */
    private static String shape(String sql) {
        return space.seclume.QueryFingerprint.of(sql,
                space.seclume.QueryFingerprint.Dialect.POSTGRESQL);
    }

}
