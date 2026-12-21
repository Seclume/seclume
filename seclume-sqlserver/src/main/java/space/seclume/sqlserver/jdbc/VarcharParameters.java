package space.seclume.sqlserver.jdbc;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.Map;

import space.seclume.sqlserver.tds.TdsParameters;

/**
 * Which text parameters of a statement the server compares with a
 * {@code varchar} column - asked once per statement text and process.
 *
 * <p>The question goes to {@code sp_describe_undeclared_parameters}, with the
 * parameters whose type is already clear declared, so the server only deduces
 * the text ones. It answers {@code varchar} for {@code where code = @P0} on a
 * {@code varchar} column, and {@code nvarchar} where the column is
 * {@code nvarchar} or there is no column to go by. See
 * {@link TdsParameters#preferVarchar} for what is done with the answer, and why
 * only ASCII text is ever sent as {@code varchar}.
 *
 * <p><b>Inside a transaction only when it cannot cost the transaction.</b> A
 * statement the server cannot describe is an error. With {@code XACT_ABORT OFF},
 * the default, that error ends the question and nothing else - the transaction
 * stays open and committable. With {@code XACT_ABORT ON} the same error would
 * roll the caller's work back for a question the caller never asked, so the
 * question carries its own guard: the server checks the option first and, when
 * it is on, asks nothing. Then the answer is "not known yet", the text goes as
 * {@code nvarchar} as it always did, and the question is asked again later.
 *
 * <p>An answer is kept per server, database and statement text, for every
 * connection of the process; a statement the server could not describe is
 * remembered as such and not asked about again.
 */
final class VarcharParameters {

    /** Statement texts remembered; beyond this the oldest answer is asked again. */
    private static final int REMEMBERED = 2048;

    private static final boolean[] NONE = new boolean[0];

    private static final Map<String, boolean[]> KNOWN =
            new LinkedHashMap<>(256, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, boolean[]> eldest) {
                    return size() > REMEMBERED;
                }
            };

    private VarcharParameters() {
    }

    /**
     * The flags for {@code sql} - the statement text with its {@code @P}
     * names - or null when no parameter goes as varchar.
     */
    static boolean[] of(TdsConnection connection, String sql, TdsParameters parameters)
            throws SQLException {
        if (!connection.varcharParameters() || !parameters.hasText()) {
            return null;
        }
        String key = connection.serverKey() + "\n" + sql;
        boolean[] known;
        synchronized (KNOWN) {
            known = KNOWN.get(key);
        }
        if (known == null) {
            boolean inTransaction = !connection.getAutoCommit()
                    || connection.session().transactionDescriptor() != 0;
            known = ask(connection, sql, parameters, inTransaction);
            if (known == null) {
                return null; // skipped under XACT_ABORT ON: asked again later
            }
            synchronized (KNOWN) {
                KNOWN.put(key, known);
            }
        }
        return known.length == 0 ? null : known;
    }

    /**
     * The server's answer, {@link #NONE} when it has none, or null when the
     * question was not asked because an error would have rolled the
     * transaction back.
     */
    private static boolean[] ask(TdsConnection connection, String sql, TdsParameters parameters,
            boolean inTransaction) throws SQLException {
        String declared = parameters.declarationOfNonText();
        // The application's statement and the declaration go as parameters, never
        // into the question's text: it is one of four constant texts.
        String question = question(inTransaction, !declared.isEmpty());
        boolean[] varchar = new boolean[parameters.count()];
        boolean any = false;
        try (PreparedStatement statement = internal(connection.prepareStatement(question))) {
            statement.setString(1, sql);
            if (!declared.isEmpty()) {
                statement.setString(2, declared);
            }
            if (!statement.execute()) {
                return null; // the guard held: XACT_ABORT is on
            }
            ResultSet rows = statement.getResultSet();
            while (rows.next()) {
                String name = rows.getString("name");
                int type = rows.getInt("suggested_system_type_id");
                // 167 varchar, 175 char - the two a varchar parameter serves.
                if ((type == 167 || type == 175) && name != null && name.startsWith("@P")) {
                    int index = Integer.parseInt(name.substring(2));
                    if (index >= 0 && index < varchar.length) {
                        varchar[index] = true;
                        any = true;
                    }
                }
            }
        } catch (SQLException | NumberFormatException undescribable) {
            // Not every statement can be described - a parameter used twice
            // in different roles, a temporary table made by the batch itself.
            // Such a statement keeps nvarchar, as before.
            return NONE;
        }
        return any ? varchar : NONE;
    }

    private static final String ASK = "exec sp_describe_undeclared_parameters @tsql = ?";
    private static final String ASK_DECLARED = ASK + ", @params = ?";
    /**
     * 16384 is XACT_ABORT in {@code @@OPTIONS}; checked by the server in the same request,
     * so no round trip is added and no setting can change between.
     */
    private static final String UNLESS_XACT_ABORT = "if (@@options & 16384) = 0 ";

    /**
     * The question to the server: with the guard inside a transaction, with the declaration
     * where there is one.
     */
    private static String question(boolean inTransaction, boolean declared) {
        if (inTransaction) {
            return declared ? UNLESS_XACT_ABORT + ASK_DECLARED : UNLESS_XACT_ABORT + ASK;
        }
        return declared ? ASK_DECLARED : ASK;
    }

    /**
     * The driver's own statement: no listener hears of it, and its own text parameters are
     * not asked about in turn.
     */
    private static PreparedStatement internal(PreparedStatement statement) {
        if (statement instanceof TdsStatement own) {
            own.internal = true;
        }
        return statement;
    }

    /** Forgets every answer - for a test that changes a column's type. */
    static void forget() {
        synchronized (KNOWN) {
            KNOWN.clear();
        }
    }
}
