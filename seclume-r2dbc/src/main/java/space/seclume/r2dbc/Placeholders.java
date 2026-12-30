package space.seclume.r2dbc;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * R2DBC's placeholders, which are each database's own, as JDBC's {@code ?}.
 *
 * <p>R2DBC leaves the placeholder syntax to the database: {@code $1} on
 * PostgreSQL, {@code ?} on MySQL, {@code @name} on SQL Server, {@code :name}
 * on Oracle - what each vendor's R2DBC driver takes, so that SQL written for
 * one of them runs here unchanged. The JDBC drivers underneath take {@code ?}
 * in order. This turns the one into the other and remembers which JDBC
 * positions each placeholder became: {@code $1} may appear twice, or after
 * {@code $2}.
 *
 * <p>Only code is rewritten: string literals, quoted identifiers, comments
 * and PostgreSQL's dollar-quoted bodies are copied as they are - a {@code $1}
 * inside a function body is not a parameter of this statement. So are
 * PostgreSQL's {@code E'...'} strings, where a backslash escapes the quote,
 * Oracle's {@code q'[...]'} strings, where a quote needs no escaping at all,
 * and a PostgreSQL identifier with a {@code $} in it ({@code col$1}).
 */
final class Placeholders {

    /** The placeholder syntax of one database. */
    enum Dialect {
        POSTGRESQL("PostgreSQL"), MYSQL("MySQL"), SQLSERVER("Microsoft SQL Server"),
        ORACLE("Oracle Database");

        /** The product's name, as the vendors' R2DBC drivers report it. */
        final String product;

        Dialect(String product) {
            this.product = product;
        }

        static Dialect of(String protocol) {
            return switch (protocol.toLowerCase(Locale.ROOT)) {
                case "postgresql", "postgres" -> POSTGRESQL;
                case "mysql", "mariadb" -> MYSQL;
                case "sqlserver", "mssql" -> SQLSERVER;
                case "oracle" -> ORACLE;
                default -> throw new IllegalArgumentException("no seclume driver for '"
                        + protocol + "' - postgresql, mysql, mariadb, sqlserver or oracle");
            };
        }

        /** From {@code DatabaseMetaData.getDatabaseProductName()}. */
        static Dialect ofProduct(String product) {
            String name = product == null ? "" : product.toLowerCase(Locale.ROOT);
            if (name.contains("postgres") || name.contains("cockroach") || name.contains("yugabyte")) {
                return POSTGRESQL;
            }
            if (name.contains("mysql") || name.contains("mariadb")) {
                return MYSQL;
            }
            if (name.contains("sql server")) {
                return SQLSERVER;
            }
            if (name.contains("oracle")) {
                return ORACLE;
            }
            throw new IllegalArgumentException("no placeholders known for '" + product + "'");
        }
    }

    /**
     * The JDBC text, and for each placeholder - by its name, in the order
     * of first appearance - the JDBC positions (1-based) it was turned into.
     * {@code numbered}: PostgreSQL's, where bind index {@code i} is
     * {@code $(i+1)} whatever else the statement has.
     */
    record Parsed(String sql, Map<String, int[]> positions, List<String> names, boolean compound,
                  boolean numbered) {

        /**
         * {@code names}: the keys of {@code positions}, by index - looked up at every bind, and
         * not needed where the index is the number in the name.
         */
        Parsed(String sql, Map<String, int[]> positions, boolean compound, boolean numbered) {
            this(sql, positions, numbered ? List.of() : List.copyOf(positions.keySet()), compound,
                    numbered);
        }

        int count() {
            int count = 0;
            for (int[] at : positions.values()) {
                count += at.length;
            }
            return count;
        }

        /** The placeholder bound by index {@code i}, R2DBC's 0-based one. */
        String nameOf(int index) {
            if (numbered) {
                // By number, as PostgreSQL and its own R2DBC driver count: in
                // "$1 ... $3" index 1 is $2, not the second one written.
                String name = index < 0 || index == Integer.MAX_VALUE ? "" : "$" + (index + 1);
                if (!positions.containsKey(name)) {
                    throw new IndexOutOfBoundsException("bind index " + index + " is $"
                            + ((long) index + 1) + ", which the statement does not have - it has "
                            + positions.keySet());
                }
                return name;
            }
            if (index < 0 || index >= positions.size()) {
                throw new IndexOutOfBoundsException("bind index " + index + " - the statement has "
                        + positions.size() + " parameter(s)");
            }
            return names.get(index);
        }
    }

    private Placeholders() {
    }

    /** What a text parsed to, per dialect; cleared when it grows past {@link #CACHED}. */
    private static final java.util.concurrent.ConcurrentHashMap<Text, Parsed> PARSED =
            new java.util.concurrent.ConcurrentHashMap<>();
    private static final int CACHED = 512;

    private record Text(String sql, Dialect dialect) {
    }

    /**
     * The text parsed - once per text and dialect: an application runs the
     * same few statements over and over, and parsing each anew on every
     * createStatement was a few per cent of a borrow's CPU
     * (R2dbcPoolBenchmark, JFR). What it returns is never changed by anyone.
     */
    static Parsed parse(String sql, Dialect dialect) {
        Text key = new Text(sql, dialect);
        Parsed known = PARSED.get(key);
        if (known != null) {
            return known;
        }
        Parsed parsed = parseText(sql, dialect);
        if (PARSED.size() >= CACHED) {
            PARSED.clear();
        }
        PARSED.put(key, parsed);
        return parsed;
    }

    private static Parsed parseText(String sql, Dialect dialect) {
        StringBuilder out = new StringBuilder(sql.length());
        Map<String, List<Integer>> found = new LinkedHashMap<>();
        int position = 0;
        boolean compound = false;
        int i = 0;
        int n = sql.length();
        while (i < n) {
            char c = sql.charAt(i);
            int end = skipQuoted(sql, i, dialect);
            if (end > i) {
                out.append(sql, i, end);
                i = end;
                continue;
            }
            if (c == ';' && !compound) {
                int following = i + 1;
                while (following < n && Character.isWhitespace(sql.charAt(following))) {
                    following++;
                }
                compound = following < n;
            }
            String name = null;
            int next = i + 1;
            if (dialect == Dialect.POSTGRESQL && c == '$' && i + 1 < n
                    && Character.isDigit(sql.charAt(i + 1)) && !inIdentifier(sql, i)) {
                next = digitsEnd(sql, i + 1);
                // "$1"; and "$01" is $1 too, as PostgreSQL reads it
                name = "$" + withoutLeadingZeros(sql, i + 1, next);
            } else if (dialect == Dialect.MYSQL && c == '?') {
                name = Integer.toString(found.size());              // positional
            } else if (dialect == Dialect.SQLSERVER && c == '@' && i + 1 < n
                    && isNameStart(sql.charAt(i + 1)) && (i == 0 || sql.charAt(i - 1) != '@')) {
                next = nameEnd(sql, i + 1, "$#@");
                name = sql.substring(i + 1, next).toLowerCase(Locale.ROOT);
            } else if (dialect == Dialect.ORACLE && c == ':' && i + 1 < n
                    && (isNameStart(sql.charAt(i + 1)) || Character.isDigit(sql.charAt(i + 1)))
                    && (i == 0 || sql.charAt(i - 1) != ':')) {
                next = nameEnd(sql, i + 1, "$#");
                name = sql.substring(i + 1, next).toLowerCase(Locale.ROOT);
            }
            if (name == null) {
                if (dialect == Dialect.POSTGRESQL && c == '?') {
                    out.append('?');       // JDBC escapes a literal question mark as ??
                }
                out.append(c);
                i++;
                continue;
            }
            out.append('?');
            found.computeIfAbsent(name, k -> new ArrayList<>()).add(++position);
            i = next;
        }
        Map<String, int[]> positions = new LinkedHashMap<>();
        if (dialect == Dialect.POSTGRESQL) {
            // $1, $2 ... by number, not by first appearance: bind(0) is $1
            // even where $2 is written first.
            found.entrySet().stream()
                    .sorted((a, b) -> byNumber(a.getKey().substring(1), b.getKey().substring(1)))
                    .forEach(e -> positions.put(e.getKey(), toArray(e.getValue())));
        } else {
            found.forEach((k, v) -> positions.put(k, toArray(v)));
        }
        return new Parsed(out.toString(), java.util.Collections.unmodifiableMap(positions), compound,
                dialect == Dialect.POSTGRESQL);
    }

    /** The end of a literal, quoted identifier or comment at {@code i}, or {@code i}. */
    private static int skipQuoted(String sql, int i, Dialect dialect) {
        char c = sql.charAt(i);
        int n = sql.length();
        if (dialect == Dialect.ORACLE && (c == 'q' || c == 'Q')) {
            int end = oracleQuoted(sql, i);
            if (end > i) {
                return end;
            }
        }
        if (c == '\'' || c == '"' || (c == '`' && dialect == Dialect.MYSQL)) {
            boolean backslash = dialect == Dialect.MYSQL ? c != '`'
                    : dialect == Dialect.POSTGRESQL && c == '\'' && escapeString(sql, i);
            int j = i + 1;
            while (j < n) {
                char d = sql.charAt(j);
                if (d == '\\' && backslash) {
                    j += 2;
                    continue;
                }
                if (d == c) {
                    if (j + 1 < n && sql.charAt(j + 1) == c) {
                        j += 2;                                  // doubled quote
                        continue;
                    }
                    return j + 1;
                }
                j++;
            }
            return n;
        }
        if (c == '[' && dialect == Dialect.SQLSERVER) {
            int close = sql.indexOf(']', i + 1);
            while (close >= 0 && close + 1 < n && sql.charAt(close + 1) == ']') {
                close = sql.indexOf(']', close + 2);          // doubled: part of the name
            }
            return close < 0 ? n : close + 1;
        }
        if (c == '-' && i + 1 < n && sql.charAt(i + 1) == '-'
                // To MySQL a comment begins behind "-- ": in 5--1 there are two signs.
                && (dialect != Dialect.MYSQL || i + 2 >= n || sql.charAt(i + 2) <= ' ')) {
            int line = sql.indexOf('\n', i);
            return line < 0 ? n : line + 1;
        }
        if (c == '#' && dialect == Dialect.MYSQL) {
            int line = sql.indexOf('\n', i);
            return line < 0 ? n : line + 1;
        }
        if (c == '/' && i + 1 < n && sql.charAt(i + 1) == '*') {
            return commentEnd(sql, i, dialect == Dialect.POSTGRESQL
                    || dialect == Dialect.SQLSERVER);
        }
        if (c == '$' && dialect == Dialect.POSTGRESQL && i + 1 < n
                && !Character.isDigit(sql.charAt(i + 1)) && !inIdentifier(sql, i)) {
            // $tag$ ... $tag$, or $$ ... $$
            int tagEnd = sql.indexOf('$', i + 1);
            if (tagEnd < 0) {
                return i;
            }
            String tag = sql.substring(i, tagEnd + 1);
            for (int k = 1; k < tag.length() - 1; k++) {
                if (!isNamePart(tag.charAt(k))) {
                    return i;                                     // not a tag
                }
            }
            int close = sql.indexOf(tag, tagEnd + 1);
            return close < 0 ? n : close + tag.length();
        }
        return i;
    }

    /**
     * Whether the {@code $} at {@code i} is inside a PostgreSQL identifier,
     * which may have one after its first character: {@code col$1} is a
     * column, not {@code col} and a parameter.
     */
    private static boolean inIdentifier(String sql, int i) {
        return i > 0 && (isNamePart(sql.charAt(i - 1)) || sql.charAt(i - 1) == '$');
    }

    /** Whether the quote at {@code i} opens a PostgreSQL {@code E'...'} string. */
    private static boolean escapeString(String sql, int i) {
        if (i == 0 || (sql.charAt(i - 1) != 'E' && sql.charAt(i - 1) != 'e')) {
            return false;
        }
        return i == 1 || !(isNamePart(sql.charAt(i - 2)) || sql.charAt(i - 2) == '$');
    }

    /**
     * The end of an Oracle {@code q'X...X'} string at {@code i} (or of
     * {@code nq'...'}, whose {@code n} the loop has copied), or {@code i}. The
     * closing delimiter is the opening one's partner for {@code [ ( { <}, the
     * same character otherwise.
     */
    private static int oracleQuoted(String sql, int i) {
        int n = sql.length();
        if (i + 2 >= n || sql.charAt(i + 1) != '\'') {
            return i;
        }
        int before = i - 1;
        if (before >= 0 && (sql.charAt(before) == 'n' || sql.charAt(before) == 'N')) {
            before--;
        }
        if (before >= 0 && (isNamePart(sql.charAt(before)) || sql.charAt(before) == '$'
                || sql.charAt(before) == '#')) {
            return i;                                   // part of a name: abq'...
        }
        char open = sql.charAt(i + 2);
        if (Character.isWhitespace(open)) {
            return i;                                   // Oracle refuses q' ' too
        }
        char close = switch (open) {
            case '[' -> ']';
            case '(' -> ')';
            case '{' -> '}';
            case '<' -> '>';
            default -> open;
        };
        int end = sql.indexOf(close + "'", i + 3);
        return end < 0 ? n : end + 2;
    }

    /**
     * Two runs of digits by their value, however long: $99999999999 is no int.
     * Their leading zeros are gone already - see parse.
     */
    private static int byNumber(String x, String y) {
        return x.length() != y.length() ? Integer.compare(x.length(), y.length()) : x.compareTo(y);
    }

    /** The digits from {@code from} to {@code to} without leading zeros - "0" for all zeros. */
    private static String withoutLeadingZeros(String sql, int from, int to) {
        int start = from;
        while (start < to - 1 && sql.charAt(start) == '0') {
            start++;
        }
        return sql.substring(start, to);
    }

    private static int digitsEnd(String sql, int from) {
        int j = from;
        while (j < sql.length() && Character.isDigit(sql.charAt(j))) {
            j++;
        }
        return j;
    }

    /** The end of a name, of letters, digits, the underscore and {@code others}. */
    private static int nameEnd(String sql, int from, String others) {
        int j = from;
        while (j < sql.length() && (isNamePart(sql.charAt(j))
                || others.indexOf(sql.charAt(j)) >= 0)) {
            j++;
        }
        return j;
    }

    /** Behind the comment that begins at {@code i}; to some servers it may hold others. */
    private static int commentEnd(String sql, int i, boolean nested) {
        int depth = 1;
        int at = i + 2;
        while (at + 1 < sql.length()) {
            if (sql.startsWith("*/", at)) {
                at += 2;
                if (--depth == 0) {
                    return at;
                }
            } else if (nested && sql.startsWith("/*", at)) {
                depth++;
                at += 2;
            } else {
                at++;
            }
        }
        return sql.length();
    }

    private static boolean isNameStart(char c) {
        return Character.isLetter(c) || c == '_';
    }

    private static boolean isNamePart(char c) {
        return Character.isLetterOrDigit(c) || c == '_';
    }

    private static int[] toArray(List<Integer> list) {
        int[] array = new int[list.size()];
        for (int i = 0; i < array.length; i++) {
            array[i] = list.get(i);
        }
        return array;
    }
}
