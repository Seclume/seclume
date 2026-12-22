package space.seclume.mysql.jdbc;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * Connector/J's {@code sessionVariables}: {@code name=value} pairs, separated
 * by commas or semicolons, set on every connection - at the login, and again
 * after every session reset, which takes them back to the server's defaults.
 *
 * <p>The commonest use is {@code sql_mode='STRICT_TRANS_TABLES,NO_ZERO_DATE'}:
 * a quoted value may hold the separators. A name is a system variable, or a
 * user variable with {@code @}. A value is a quoted string, a number or a
 * word ({@code ON}, {@code DEFAULT}, {@code READ-COMMITTED}); anything else is
 * refused rather than put into the statement as it came - the URL is
 * configuration, and configuration that reads as SQL is not taken.
 */
final class SessionVariables {

    private SessionVariables() {
    }

    /**
     * The {@code SET} statement for {@code pairs}, or null when there are none.
     *
     * @throws SQLException ({@code 08001}) for a pair that is none of the forms above
     */
    static String statement(String pairs) throws SQLException {
        if (pairs == null || pairs.isBlank()) {
            return null;
        }
        List<String> assignments = new ArrayList<>();
        int at = 0;
        int length = pairs.length();
        while (at < length) {
            at = skipSpaces(pairs, at);
            if (at >= length) {
                break;
            }
            int equals = pairs.indexOf('=', at);
            if (equals < 0) {
                throw refused(pairs.substring(at), "no '='");
            }
            String name = pairs.substring(at, equals).strip();
            String target = target(name);
            int valueStart = skipSpaces(pairs, equals + 1);
            int valueEnd;
            String value;
            if (valueStart < length && (pairs.charAt(valueStart) == '\''
                    || pairs.charAt(valueStart) == '"')) {
                valueEnd = quotedEnd(pairs, valueStart);
                value = requote(pairs.substring(valueStart, valueEnd));
            } else {
                valueEnd = valueStart;
                while (valueEnd < length && pairs.charAt(valueEnd) != ','
                        && pairs.charAt(valueEnd) != ';') {
                    valueEnd++;
                }
                value = pairs.substring(valueStart, valueEnd).strip();
                if (!value.matches("[A-Za-z0-9_.+-]+")) {
                    throw refused(name + "=" + value, "a value is a quoted string, a number "
                            + "or a word");
                }
            }
            assignments.add(target + " = " + value);
            at = skipSpaces(pairs, valueEnd);
            if (at < length) {
                char separator = pairs.charAt(at);
                if (separator != ',' && separator != ';') {
                    throw refused(pairs.substring(valueStart), "text after the value");
                }
                at++;
            }
        }
        return assignments.isEmpty() ? null : "SET " + String.join(", ", assignments);
    }

    /** {@code @@SESSION.name} for a system variable, {@code @name} for a user variable. */
    private static String target(String name) throws SQLException {
        if (name.matches("@[A-Za-z_][A-Za-z0-9_$.]*")) {
            return name;
        }
        String bare = name.regionMatches(true, 0, "@@session.", 0, 10) ? name.substring(10)
                : name.startsWith("@@") ? name.substring(2) : name;
        if (!bare.matches("[A-Za-z_][A-Za-z0-9_]*")) {
            throw refused(name, "not a variable name");
        }
        return "@@SESSION." + bare;
    }

    /** Where a quoted value ends: after its closing quote; a doubled quote is part of it. */
    private static int quotedEnd(String text, int start) throws SQLException {
        char quote = text.charAt(start);
        for (int i = start + 1; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\\') {
                throw refused(text.substring(start), "a backslash in a quoted value");
            }
            if (c == quote) {
                if (i + 1 < text.length() && text.charAt(i + 1) == quote) {
                    i++;
                } else {
                    return i + 1;
                }
            }
        }
        throw refused(text.substring(start), "a quote that is not closed");
    }

    /**
     * The value in single quotes, as MySQL reads it under any sql_mode:
     * double quotes become string quotes only without ANSI_QUOTES.
     */
    private static String requote(String quoted) {
        char quote = quoted.charAt(0);
        String inner = quoted.substring(1, quoted.length() - 1)
                .replace(String.valueOf(quote) + quote, String.valueOf(quote));
        return "'" + inner.replace("'", "''") + "'";
    }

    private static int skipSpaces(String text, int at) {
        while (at < text.length() && Character.isWhitespace(text.charAt(at))) {
            at++;
        }
        return at;
    }

    private static SQLException refused(String pair, String why) {
        return new SQLException("sessionVariables: " + space.seclume.internal.ServerText.printable(
                pair) + " is refused (" + why + ")", "08001");
    }
}
