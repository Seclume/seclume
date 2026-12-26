package space.seclume.internal.jdbc;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * JDBC's escape syntax, turned into what the server understands.
 *
 * <p>{@code {fn ucase(x)}}, {@code {d '2026-09-23'}}, {@code {ts '...'}},
 * {@code {t '...'}}, {@code like ... {escape '!'}} and {@code {oj ...}} - the
 * portable spellings JDBC defines and requires a driver to process by default.
 * This driver used to refuse them outright and pass SQL through untouched,
 * which held on SQL Server (it speaks ODBC escapes itself) and mostly on MySQL,
 * and on PostgreSQL and Oracle turned every one into a syntax error from the
 * server. pgjdbc, ojdbc and Connector/J all translate them; a drop-in
 * replacement that does not is not one.
 *
 * <p><b>What is translated depends on the server</b>, and the rule is to touch
 * as little as possible: SQL Server gets the text unchanged, MySQL only the
 * {@code escape} clause it does not parse, PostgreSQL and Oracle everything.
 * A statement without a brace costs one {@code indexOf}.
 *
 * <p>Braces inside string literals, quoted identifiers, comments and
 * PostgreSQL's dollar quotes are left alone - {@code '{1,2}'} is an array
 * literal, not an escape. A brace that does not open a known escape is left
 * alone too. {@code {call ...}} is not handled here: it belongs to
 * {@code prepareCall}, which has its own translation.
 */
public final class JdbcEscapes {

    /** Which server the text is going to. */
    public enum Dialect {
        POSTGRESQL, MYSQL, SQLSERVER, ORACLE
    }

    private JdbcEscapes() {
    }

    /** The text, with every escape this server cannot read translated. */
    public static String translate(String sql, Dialect dialect) {
        return translate(sql, dialect, true);
    }

    /**
     * The same, saying whether a backslash escapes the next character in a
     * MySQL literal - it does not where the session's {@code sql_mode} has
     * {@code NO_BACKSLASH_ESCAPES}, and a literal ends at the quote after one.
     */
    public static String translate(String sql, Dialect dialect, boolean backslashEscapes) {
        if (sql == null || sql.indexOf('{') < 0 || dialect == Dialect.SQLSERVER) {
            return sql;
        }
        return new Translation(sql, dialect, backslashEscapes).run();
    }

    private static final class Translation {

        private final String sql;
        private final Dialect dialect;
        private final boolean backslashEscapes;
        private int at;

        Translation(String sql, Dialect dialect, boolean backslashEscapes) {
            this.sql = sql;
            this.dialect = dialect;
            this.backslashEscapes = backslashEscapes;
        }

        String run() {
            StringBuilder out = new StringBuilder(sql.length());
            copyUntil(out, -1);
            return out.toString();
        }

        /**
         * Copies from {@link #at} until the closing brace that ends the
         * current escape ({@code depth >= 0}) or the end of the text,
         * translating escapes on the way.
         */
        private void copyUntil(StringBuilder out, int depth) {
            while (at < sql.length()) {
                char c = sql.charAt(at);
                if (c == '\'' || c == '"' || (c == '`' && dialect == Dialect.MYSQL)) {
                    copyQuoted(out, c);
                } else if (c == '-' && next('-')) {
                    copyTo(out, sql.indexOf('\n', at));
                } else if (c == '/' && next('*')) {
                    copyTo(out, commentEnd());
                } else if (c == '$' && dialect == Dialect.POSTGRESQL && copyDollarQuoted(out)) {
                    // copied
                } else if (c == '{') {
                    if (!escape(out)) {
                        out.append(c);
                        at++;
                    }
                } else if (c == '}' && depth >= 0) {
                    at++;
                    return;
                } else {
                    out.append(c);
                    at++;
                }
            }
        }

        /** Behind the comment that begins here, or -1; PostgreSQL's hold others. */
        private int commentEnd() {
            int depth = 1;
            int from = at + 2;
            while (true) {
                int end = sql.indexOf("*/", from);
                if (end < 0) { // mutation-equivalent: (< to <=) it is searched from at + 2, never found at 0
                    return -1;
                }
                int inner = dialect == Dialect.POSTGRESQL ? sql.indexOf("/*", from) : -1;
                if (inner >= 0 && inner < end) { // mutation-equivalent: neither can be 0, nor both at one place
                    depth++;
                    from = inner + 2;
                } else if (--depth == 0) {
                    return end + 2;
                } else {
                    from = end + 2;
                }
            }
        }

        private boolean next(char c) {
            return at + 1 < sql.length() && sql.charAt(at + 1) == c;
        }

        private void copyTo(StringBuilder out, int end) {
            int stop = end < 0 ? sql.length() : end; // mutation-equivalent: (< to <=) an end is past the comment's or quote's first character, never 0
            out.append(sql, at, stop);
            at = stop;
        }

        /** A literal or quoted identifier, doubled quotes included. */
        private void copyQuoted(StringBuilder out, char quote) {
            int i = at + 1;
            boolean backslash = quote == '\'' && (dialect == Dialect.MYSQL ? backslashEscapes
                    : dialect == Dialect.POSTGRESQL && escapeString());
            while (i < sql.length()) {
                char c = sql.charAt(i);
                if (c == '\\' && backslash // mutation-equivalent: at the text's last character, skipping one or two ends the loop alike
                        && i + 1 < sql.length()) { // mutation-equivalent: at the text's last character, skipping one or two ends the loop alike
                    i += 2;
                    continue;
                }
                if (c == quote) {
                    if (i + 1 < sql.length() && sql.charAt(i + 1) == quote) {
                        i += 2;
                        continue;
                    }
                    i++;
                    break;
                }
                i++;
            }
            out.append(sql, at, i);
            at = i;
        }

        /** Whether the literal that begins here is PostgreSQL's {@code E'...'}. */
        private boolean escapeString() {
            return at > 0 && (sql.charAt(at - 1) == 'E' || sql.charAt(at - 1) == 'e')
                    && (at == 1 || !identifierPart(sql.charAt(at - 2)));
        }

        private static boolean identifierPart(char c) {
            return Character.isLetterOrDigit(c) || c == '_' || c == '$';
        }

        /** {@code $$ ... $$} or {@code $tag$ ... $tag$}. */
        private boolean copyDollarQuoted(StringBuilder out) {
            int close = sql.indexOf('$', at + 1);
            if (close < 0) { // mutation-equivalent: (< to <=) the second $ is searched from at + 1, never found at 0
                return false;
            }
            String tag = sql.substring(at, close + 1);
            if (!tag.matches("\\$([\\p{L}_][\\p{L}\\p{Nd}_]*)?\\$")
                    || at > 0 && identifierPart(sql.charAt(at - 1))) {
                return false;
            }
            int end = sql.indexOf(tag, close + 1);
            copyTo(out, end < 0 ? -1 : end + tag.length()); // mutation-equivalent: (< to <=) the closing tag is searched after the opening one, never found at 0
            return true;
        }

        /** One escape at {@link #at}; false if the brace opens none. */
        private boolean escape(StringBuilder out) {
            int i = at + 1;
            while (i < sql.length() && Character.isWhitespace(sql.charAt(i))) {
                i++;
            }
            int wordEnd = i;
            while (wordEnd < sql.length() && Character.isLetter(sql.charAt(wordEnd))) {
                wordEnd++;
            }
            String word = sql.substring(i, wordEnd).toLowerCase(Locale.ROOT);
            if (wordEnd == sql.length() || !Character.isWhitespace(sql.charAt(wordEnd))) {
                return false;
            }
            switch (word) {
                case "fn", "d", "t", "ts", "escape", "oj" -> {
                }
                default -> {
                    return false;
                }
            }
            if (dialect == Dialect.MYSQL && !word.equals("escape")) {
                return false;       // MySQL parses the others itself
            }
            at = wordEnd;
            StringBuilder body = new StringBuilder();
            copyUntil(body, 0);
            String inner = body.toString().strip();
            out.append(switch (word) {
                case "fn" -> function(inner);
                case "d" -> literal("DATE", inner);
                case "t" -> dialect == Dialect.ORACLE
                        ? "TO_DATE(" + inner + ", 'HH24:MI:SS')" : literal("TIME", inner);
                case "ts" -> literal("TIMESTAMP", inner);
                case "escape" -> "ESCAPE " + inner;
                default -> inner;                          // oj: the join as written
            });
            return true;
        }

        private static String literal(String type, String quoted) {
            return type + " " + quoted;
        }

        /** {@code name(args)} - the name mapped, the arguments already translated. */
        private String function(String call) {
            int open = call.indexOf('(');
            if (open < 0 || !call.endsWith(")")) { // mutation-equivalent: (< to <=) a call without a name goes to the switch's default, which keeps the call as it is
                return call;
            }
            String name = call.substring(0, open).strip().toLowerCase(Locale.ROOT);
            List<String> args = arguments(call.substring(open + 1, call.length() - 1));
            if (dialect == Dialect.POSTGRESQL) {
                String translated = postgres(name, args);
                if (translated != null) {
                    return translated;
                }
            }
            boolean oracle = dialect == Dialect.ORACLE;
            return switch (name) {
                case "ucase" -> "UPPER(" + join(args) + ")";
                case "lcase" -> "LOWER(" + join(args) + ")";
                case "concat" -> oracle && args.size() == 2
                        ? "CONCAT(" + join(args) + ")" : "(" + String.join(" || ", args) + ")";
                case "length" -> "LENGTH(" + join(args) + ")";
                case "substring" -> "SUBSTR(" + join(args) + ")";
                case "locate" -> args.size() == 2
                        ? (oracle ? "INSTR(" + args.get(1) + ", " + args.get(0) + ")"
                                : "STRPOS(" + args.get(1) + ", " + args.get(0) + ")")
                        : call;
                case "ifnull" -> "COALESCE(" + join(args) + ")";
                case "ceiling" -> "CEIL(" + join(args) + ")";
                case "log" -> "LN(" + join(args) + ")";
                case "now" -> "CURRENT_TIMESTAMP";
                case "curdate", "current_date" -> "CURRENT_DATE";
                case "curtime", "current_time" -> oracle ? "CURRENT_TIMESTAMP" : "CURRENT_TIME";
                case "database" -> oracle ? "SYS_CONTEXT('USERENV', 'DB_NAME')"
                        : "CURRENT_DATABASE()";
                case "user" -> oracle ? "USER" : "CURRENT_USER";
                case "year", "month", "hour", "minute", "second" ->
                        "EXTRACT(" + name.toUpperCase(Locale.ROOT) + " FROM " + join(args) + ")";
                case "dayofmonth" -> "EXTRACT(DAY FROM " + join(args) + ")";
                default -> call;          // the same name on the server, as pgjdbc does
            };
        }

        /** The functions PostgreSQL has under another name, or null. */
        private static String postgres(String name, List<String> args) {
            String all = join(args);
            return switch (name + "/" + args.size()) {
                case "char/1" -> "CHR(" + all + ")";
                case "space/1" -> "REPEAT(' ', " + all + ")";
                // JDBC counts without the blanks at the end.
                case "length/1" -> "LENGTH(RTRIM(" + all + "))";
                case "insert/4" -> "OVERLAY(" + args.get(0) + " PLACING " + args.get(3) + " FROM "
                        + args.get(1) + " FOR " + args.get(2) + ")";
                case "truncate/2" -> "TRUNC(" + all + ")";
                case "rand/0" -> "RANDOM()";
                case "dayname/1" -> "TO_CHAR(" + all + ", 'Day')";
                case "monthname/1" -> "TO_CHAR(" + all + ", 'Month')";
                case "dayofweek/1" -> "EXTRACT(DOW FROM " + all + ") + 1";
                case "dayofyear/1" -> "EXTRACT(DOY FROM " + all + ")";
                case "week/1" -> "EXTRACT(WEEK FROM " + all + ")";
                case "quarter/1" -> "EXTRACT(QUARTER FROM " + all + ")";
                case "timestampadd/3" -> interval(args.get(0)) == null ? null
                        : "(" + args.get(2) + " + (" + args.get(1) + ") * INTERVAL '"
                                + interval(args.get(0)) + "')";
                case "timestampdiff/3" -> between(args.get(0), args.get(1), args.get(2));
                default -> null;
            };
        }

        /** One unit of JDBC's {@code SQL_TSI_...}, as an interval; null for one there is not. */
        private static String interval(String unit) {
            return switch (unit.toUpperCase(Locale.ROOT)) {
                case "SQL_TSI_SECOND" -> "1 second";
                case "SQL_TSI_MINUTE" -> "1 minute";
                case "SQL_TSI_HOUR" -> "1 hour";
                case "SQL_TSI_DAY" -> "1 day";
                case "SQL_TSI_WEEK" -> "7 days";
                case "SQL_TSI_MONTH" -> "1 month";
                case "SQL_TSI_QUARTER" -> "3 months";
                case "SQL_TSI_YEAR" -> "1 year";
                default -> null;
            };
        }

        /** How many whole units lie between two points in time. */
        private static String between(String unit, String from, String to) {
            String start = "CAST(" + from + " AS TIMESTAMP)";
            String end = "CAST(" + to + " AS TIMESTAMP)";
            String months = "(EXTRACT(YEAR FROM AGE(" + end + ", " + start + ")) * 12 + "
                    + "EXTRACT(MONTH FROM AGE(" + end + ", " + start + ")))";
            String seconds = "EXTRACT(EPOCH FROM " + end + " - " + start + ")";
            String units = switch (unit.toUpperCase(Locale.ROOT)) {
                case "SQL_TSI_SECOND" -> seconds;
                case "SQL_TSI_MINUTE" -> seconds + " / 60";
                case "SQL_TSI_HOUR" -> seconds + " / 3600";
                case "SQL_TSI_DAY" -> seconds + " / 86400";
                case "SQL_TSI_WEEK" -> seconds + " / 604800";
                case "SQL_TSI_MONTH" -> months;
                case "SQL_TSI_QUARTER" -> months + " / 3";
                case "SQL_TSI_YEAR" -> months + " / 12";
                default -> null;
            };
            return units == null ? null : "CAST(TRUNC(" + units + ") AS BIGINT)";
        }

        private static String join(List<String> args) {
            return String.join(", ", args);
        }

        /** Top-level commas only - {@code f(a, g(b, c))} has two arguments. */
        private static List<String> arguments(String text) {
            List<String> args = new ArrayList<>();
            int depth = 0;
            int start = 0;
            char quote = 0;
            for (int i = 0; i < text.length(); i++) {
                char c = text.charAt(i);
                if (quote != 0) {
                    if (c == quote) {
                        quote = 0;
                    }
                } else if (c == '\'' || c == '"') {
                    quote = c;
                } else if (c == '(') {
                    depth++;
                } else if (c == ')') {
                    depth--;
                } else if (c == ',' && depth == 0) {
                    args.add(text.substring(start, i).strip());
                    start = i + 1;
                }
            }
            String last = text.substring(start).strip();
            if (!last.isEmpty() || !args.isEmpty()) {
                args.add(last);
            }
            return args;
        }
    }
}
