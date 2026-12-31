package space.seclume.internal.jdbc;

import java.lang.ref.WeakReference;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.regex.Pattern;

/**
 * What statements have set in a session beyond its transaction - noted as
 * they pass, for {@link space.seclume.SessionReset}.
 *
 * <p>This is a diagnostic heuristic, not an isolation boundary. Side effects
 * inside functions and procedures cannot be inferred from SQL text. Pools
 * must reset used sessions even when {@link #changed()} returns false.
 */
public final class SessionState {

    /** First words - after comments and parentheses - that set session state. */
    private static final Pattern LEADING = Pattern.compile(
            "^(set|use|prepare|listen|alter\\s+session|exec(ute)?\\s+as\\s|setuser"
                    + "|create\\s+(local\\s+|global\\s+)?temp(orary)?\\s"
                    + "|create\\s+table\\s+#"
                    + "|declare\\s+\\S+\\s+(binary\\s+)?(insensitive\\s+)?(no\\s+)?(scroll\\s+)?"
                    + "cursor\\s+with\\s+hold)",
            Pattern.CASE_INSENSITIVE);

    /** Calls and forms anywhere in a statement that set session state. */
    private static final Pattern ANYWHERE = Pattern.compile(
            "set_config\\s*\\(|dbms_session\\s*\\.|dbms_application_info\\s*\\."
                    + "|sp_setapprole|sp_set_session_context|context_info"
                    + "|pg_advisory_lock\\s*\\(|pg_try_advisory_lock\\s*\\(|get_lock\\s*\\("
                    + "|\\binto\\s+#|@\\w+\\s*:=",
            Pattern.CASE_INSENSITIVE);

    /** What Oracle cannot put back without a new session. */
    private static final Pattern IRREVERSIBLE = Pattern.compile("^alter\\s+session",
            Pattern.CASE_INSENSITIVE);

    /**
     * SQL Server's changes of identity. Its reset (RESETCONNECTION) cannot
     * undo them: the server kills the session instead, and since the reset
     * rides on the next request, the next borrower would get the dead session.
     */
    private static final Pattern IMPERSONATES = Pattern.compile(
            "\\bexec(ute)?\\s+as\\s|\\bsetuser\\b|sp_setapprole",
            Pattern.CASE_INSENSITIVE);

    private volatile boolean changed;
    private volatile boolean irreversible;
    private volatile boolean impersonated;
    /**
     * The last texts judged to set nothing - weakly, so that they live no
     * longer than whoever passed them. A prepared statement passes the same
     * String every time it runs, and judging it again each time was a
     * quarter of the client's time for a one-row lookup: most statements have
     * an underscore in a name, and then the expression runs over all of it.
     *
     * <p>More than one, each at the place its hash names: a transaction of a few
     * statements took turns at a single place, and none was ever found there. The whole
     * text is compared, so another one with the same hash is judged and not let through.
     */
    private final AtomicReferenceArray<WeakReference<String>> harmless =
            new AtomicReferenceArray<>(32);

    private static final int CHANGES = 1;
    private static final int IRREVERSIBLE_TOO = 2;

    /** One per connection, noting from its first statement on. */
    public SessionState() {
    }

    /** Notes one statement's text. */
    public void note(String sql) {
        if (sql == null || (changed && irreversible && impersonated)) { // mutation-equivalent: the early return only saves work: a statement noted again changes nothing
            return;
        }
        int hash = sql.hashCode();
        int place = (hash ^ hash >>> 16) & (harmless.length() - 1); // mutation-equivalent: any place serves, the whole text is compared there
        WeakReference<String> last = harmless.get(place);
        if (last != null && sql.equals(last.get())) {
            return;                              // this text, judged before: nothing
        }
        int verdict = verdict(sql);
        if (verdict == 0) {
            harmless.set(place, new WeakReference<>(sql)); // mutation-equivalent: not remembered, the text is judged again to the same verdict
            return;
        }
        changed = true;
        if ((verdict & IRREVERSIBLE_TOO) != 0) {
            irreversible = true;
        }
        // Only on what already sets something: the forms are among those.
        if (!impersonated && IMPERSONATES.matcher(sql).find()) {
            impersonated = true;
        }
    }

    /** What one text sets: nothing, {@link #CHANGES}, and perhaps {@link #IRREVERSIBLE_TOO}. */
    private static int verdict(String sql) {
        // Every statement of a batch, not only the first: "select 1; set role
        // admin" sets a role as surely as "set role admin" does. A missed one
        // hands the next borrower the rights or the tenant of the previous
        // (found in review, 25.09.2026).
        // One statement unless there is a semicolon somewhere: then the text is
        // judged whole, without working out which characters are code.
        int verdict = 0;
        if (sql.indexOf(';') < 0) {
            verdict = judge(sql);
        } else {
            boolean[] code = CallSyntax.codeMask(sql);
            int from = 0;
            for (int i = 0; i <= sql.length(); i++) {
                if (i < sql.length() && !(code[i] && sql.charAt(i) == ';')) {
                    continue;
                }
                verdict |= judge(sql.substring(from, i));
                from = i + 1;
            }
        }
        if (mayContain(sql) && ANYWHERE.matcher(sql).find()) {
            verdict |= CHANGES;
        }
        return verdict;
    }

    /** One statement's leading words. */
    private static int judge(String statement) {
        String start = leading(statement);
        if (mayLead(start) && LEADING.matcher(start).find()) {
            return IRREVERSIBLE.matcher(start).find() ? CHANGES | IRREVERSIBLE_TOO : CHANGES;
        }
        return 0;
    }

    /**
     * The words {@link #LEADING} can begin with. A statement that begins with
     * none of them cannot match it - most statements, {@code select} first -
     * and is spared the expression, which was a tenth of the allocation of a
     * {@code select 1} (JFR, 30.09.2026). Only a filter: whatever passes it is
     * decided by the expression as before.
     */
    private static final String[] LEADING_WORDS = {"set", "use", "prepare", "listen", "alter",
        "exec", "create", "declare"};

    private static boolean mayLead(String start) {
        if (start.isEmpty()) {
            return false;
        }
        switch (Character.toLowerCase(start.charAt(0))) {
            case 's', 'u', 'p', 'l', 'a', 'e', 'c', 'd' -> { }
            default -> {
                return false;
            }
        }
        for (String word : LEADING_WORDS) {
            if (start.regionMatches(true, 0, word, 0, word.length())) {
                return true;
            }
        }
        return false;
    }

    /**
     * A word that each form {@link #ANYWHERE} looks for has in it - every one
     * of them with an underscore - unless the form is the {@code #} or the
     * {@code @x :=} one. Only a filter, and a strict one: an underscore alone
     * let nearly every statement through, since most names have one, and the
     * expression then took 3 to 10 microseconds over a select of one row.
     */
    private static final String[] ANYWHERE_WORDS = {"set_config", "dbms_", "sp_set",
        "context_info", "advisory_lock", "get_lock"};

    private static boolean mayContain(String sql) {
        if (sql.indexOf('#') >= 0 || (sql.indexOf('@') >= 0 && sql.contains(":="))) {
            return true;
        }
        for (int underscore = sql.indexOf('_'); underscore >= 0;
                underscore = sql.indexOf('_', underscore + 1)) {
            for (String word : ANYWHERE_WORDS) {
                int start = underscore - word.indexOf('_');
                if (start >= 0 && sql.regionMatches(true, start, word, 0, word.length())) {
                    return true;
                }
            }
        }
        return false;
    }

    /** Whether a statement since the last {@link #clear()} set something. */
    public boolean changed() {
        return changed;
    }

    /** Whether one of them was an {@code ALTER SESSION}. */
    public boolean irreversible() {
        return irreversible;
    }

    /**
     * Whether one of them took on another identity - EXECUTE AS, SETUSER,
     * sp_setapprole - which SQL Server's reset cannot put back.
     */
    public boolean impersonated() {
        return impersonated;
    }

    /** After a reset. */
    public void clear() {
        changed = false;
        irreversible = false;
        impersonated = false;
    }

    /** Whether one statement's text would be noted - for the drivers' tests. */
    public static boolean sets(String sql) {
        SessionState probe = new SessionState();
        probe.note(sql);
        return probe.changed();
    }

    /** The text from its first word on: comments, blanks and opening parentheses skipped. */
    private static String leading(String sql) {
        int i = 0;
        int n = sql.length();
        while (i < n) {
            char c = sql.charAt(i);
            if (Character.isWhitespace(c) || c == '(' || c == ';') {
                i++;
            } else if (sql.startsWith("--", i)) {
                int end = sql.indexOf('\n', i);
                i = end < 0 ? n : end + 1;
            } else if (sql.startsWith("/*", i)) {
                int end = sql.indexOf("*/", i + 2);
                i = end < 0 ? n : end + 2;
            } else {
                break;
            }
        }
        return sql.substring(i, Math.min(n, i + 200)).toLowerCase(Locale.ROOT);
    }
}
