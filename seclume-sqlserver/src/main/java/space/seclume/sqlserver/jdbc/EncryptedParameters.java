package space.seclume.sqlserver.jdbc;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import space.seclume.sqlserver.tds.ColumnEncryption;
import space.seclume.sqlserver.tds.ParameterEncryption;
import space.seclume.sqlserver.tds.TdsParameters;

/**
 * Which parameters of a statement go to Always Encrypted columns, and under
 * which key - asked once per statement text and process, on a connection with
 * {@code columnEncryptionSetting=Enabled}.
 *
 * <p>The question goes to {@code sp_describe_parameter_encryption}, with the
 * parameters declared as narrowly as their values allow. Where a declaration
 * does not fit an encrypted column - a {@code decimal} has to be the column's
 * exactly, a {@code char} column takes no {@code nvarchar} - the server
 * refuses with the column's type in its message, and the question is asked
 * again with that type. Every encrypted parameter is then sent encrypted, as
 * the type the server took; a parameter the server says nothing about is in
 * the clear, as before.
 *
 * <p><b>Inside a transaction.</b> A refused declaration is an error, and with
 * {@code XACT_ABORT ON} an error rolls the caller's transaction back. The
 * question therefore turns {@code XACT_ABORT} off, and the language to
 * English so that the message can be read - both inside the question's own
 * call, which the server puts back when the call ends.
 *
 * <p><b>No answer, no statement.</b> A statement the server cannot describe -
 * a missing permission to see the key definitions, a statement that does not
 * compile on its own - is refused, not sent with its parameters in the clear:
 * one of them may be meant for an encrypted column, and the server would see
 * it. mssql-jdbc does the same.
 *
 * <p>An answer is kept per server, database, default schema and statement text,
 * for every connection of the process, and dropped when a statement it was used for
 * fails - a column encrypted since, a key rotated - so the next execution asks
 * again.
 */
final class EncryptedParameters {

    /** Statement texts remembered; beyond this the oldest answer is asked again. */
    private static final int REMEMBERED = 2048;

    private static final ParameterEncryption.Target[] NONE = new ParameterEncryption.Target[0];

    private static final Map<String, ParameterEncryption.Target[]> KNOWN =
            new LinkedHashMap<>(256, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(
                        Map.Entry<String, ParameterEncryption.Target[]> eldest) {
                    return size() > REMEMBERED;
                }
            };

    /** The question; both settings fall back when the call ends. */
    private static final String ASK = "set xact_abort off; set language us_english; "
            + "exec sp_describe_parameter_encryption ?, ?";

    private EncryptedParameters() {
    }

    /**
     * The encrypted parameters of {@code sql} - the statement text with its
     * {@code @P} names - or null when there are none, or the connection does
     * not encrypt.
     */
    static ParameterEncryption.Plan of(TdsConnection connection, String sql,
                                       TdsParameters parameters) throws SQLException {
        parameters.encrypt(null);
        ColumnEncryption.Session keys = connection.session().columnKeys();
        if (keys == null || parameters.count() == 0) {
            return null;
        }
        String key = key(connection, sql);
        ParameterEncryption.Target[] known;
        synchronized (KNOWN) {
            known = KNOWN.get(key);
        }
        if (known == null) {
            known = ask(connection, sql, parameters);
            synchronized (KNOWN) {
                KNOWN.put(key, known);
            }
        }
        return known.length == 0 ? null
                : new ParameterEncryption.Plan(known, keys, connection.session().collation());
    }

    /**
     * What an answer is kept under. With the default schema: {@code insert into t} of two
     * users can be two tables, one encrypted and one not, and the answer for the other would
     * send the value in the clear.
     */
    private static String key(TdsConnection connection, String sql) throws SQLException {
        return connection.serverKey() + "|" + connection.defaultSchema() + "\n" + sql;
    }

    /** Drops the answer for {@code sql}: a statement it was used for failed. */
    static void forget(TdsConnection connection, String sql) {
        String key;
        try {
            if (connection.session().columnKeys() == null) {
                return;
            }
            key = key(connection, sql);
        } catch (SQLException closed) {
            return;
        }
        synchronized (KNOWN) {
            KNOWN.remove(key);
        }
    }

    private static ParameterEncryption.Target[] ask(TdsConnection connection, String sql,
                                                    TdsParameters parameters) throws SQLException {
        int count = parameters.count();
        String[] declared = parameters.types();
        ParameterEncryption.Spec[] specs = new ParameterEncryption.Spec[count];
        for (int i = 0; i < count; i++) {
            specs[i] = ParameterEncryption.derive(parameters.get(i + 1));
        }
        boolean[] learned = new boolean[count];
        for (int attempt = 0; ; attempt++) {
            try {
                return describe(connection, sql, declaration(specs, declared), specs, learned);
            } catch (SQLException refused) {
                if (attempt >= 2 * count + 1 || !learn(refused, specs, learned)) {
                    // Not sent in the clear instead: a value meant for an encrypted
                    // column would reach the server as it is.
                    throw new SQLException("the server did not say which parameters go to "
                            + "encrypted columns, so the statement was not sent: "
                            + refused.getMessage(), refused.getSQLState(),
                            refused.getErrorCode(), refused);
                }
            }
        }
    }

    /**
     * Takes the column's type from a clash the server reported, for the
     * parameter that was declared as the other type; false when the error is
     * no such clash.
     */
    private static boolean learn(SQLException refused, ParameterEncryption.Spec[] specs,
                                 boolean[] learned) {
        for (SQLException e = refused; e != null; e = e.getNextException()) {
            String[] types = ParameterEncryption.clash(e.getErrorCode(), e.getMessage());
            if (types == null) {
                continue;
            }
            ParameterEncryption.Spec first = ParameterEncryption.parse(types[0]);
            ParameterEncryption.Spec second = ParameterEncryption.parse(types[1]);
            int at = declaredAs(specs, learned, first);
            ParameterEncryption.Spec wanted = second;
            if (at < 0 && e.getErrorCode() == 402) {
                at = declaredAs(specs, learned, second);
                wanted = first;
            }
            if (at < 0 || wanted == null || wanted.equals(specs[at])) {
                return false;
            }
            specs[at] = wanted;
            learned[at] = true;
            return true;
        }
        return false;
    }

    /** The parameter declared as {@code spec} - one not yet corrected first - or -1. */
    private static int declaredAs(ParameterEncryption.Spec[] specs, boolean[] learned,
                                  ParameterEncryption.Spec spec) {
        if (spec == null) {
            return -1;
        }
        for (int pass = 0; pass < 2; pass++) {
            for (int i = 0; i < specs.length; i++) {
                if (spec.equals(specs[i]) && learned[i] == (pass == 1)) {
                    return i;
                }
            }
        }
        return -1;
    }

    private static String declaration(ParameterEncryption.Spec[] specs, String[] declared) {
        StringBuilder text = new StringBuilder(); // seclume-allow: a type declaration, never a secret
        for (int i = 0; i < specs.length; i++) {
            if (i > 0) {
                text.append(',');
            }
            text.append("@P").append(i).append(' ')
                    .append(specs[i] != null ? specs[i].declaration() : declared[i]);
        }
        return text.toString();
    }

    private static ParameterEncryption.Target[] describe(TdsConnection connection, String sql,
            String declaration, ParameterEncryption.Spec[] specs, boolean[] learned)
            throws SQLException {
        ParameterEncryption.Target[] targets = new ParameterEncryption.Target[specs.length];
        boolean any = false;
        try (PreparedStatement question = internal(connection.prepareStatement(ASK))) {
            question.setString(1, sql);
            question.setString(2, declaration);
            Map<Integer, ColumnEncryption.Cek> keys = new HashMap<>();
            int read = 0;
            boolean rows = question.execute();
            while (read < 2) {
                if (rows) {
                    try (ResultSet result = question.getResultSet()) {
                        if (read == 0) {
                            keys = keys(result);
                        } else {
                            any = parameters(result, keys, targets, specs, learned);
                        }
                    }
                    read++;
                } else if (question.getUpdateCount() == -1) {
                    break;
                }
                if (read < 2) {
                    rows = question.getMoreResults();
                }
            }
            if (read < 2) {
                throw new SQLException("sp_describe_parameter_encryption answered without the "
                        + "two results it has", "HY000");
            }
        }
        return any ? targets : NONE;
    }

    /** The first result: the column encryption keys, one row per wrapping. */
    private static Map<Integer, ColumnEncryption.Cek> keys(ResultSet result) throws SQLException {
        Map<Integer, ColumnEncryption.Cek> keys = new HashMap<>();
        while (result.next()) {
            int ordinal = result.getInt("column_encryption_key_ordinal");
            byte[] version = result.getBytes("column_encryption_key_metadata_version"); // seclume-allow: a key's version counter, public
            if (version == null || version.length != 8) {
                throw new SQLException("sp_describe_parameter_encryption named a key whose "
                        + "metadata version is not eight bytes", "HY000");
            }
            long metadata = 0;
            for (int i = 7; i >= 0; i--) {
                metadata = (metadata << 8) | (version[i] & 0xffL);
            }
            ColumnEncryption.KeyValue value = new ColumnEncryption.KeyValue(
                    result.getBytes("column_encryption_key_encrypted_value"), // seclume-allow: a key wrapped under the master key - ciphertext, not a secret
                    result.getString("column_master_key_store_provider_name"),
                    result.getString("column_master_key_path"),
                    result.getString("column_encryption_key_encryption_algorithm_name"));
            ColumnEncryption.Cek known = keys.get(ordinal);
            List<ColumnEncryption.KeyValue> values = new ArrayList<>(
                    known == null ? List.of() : known.values());
            values.add(value);
            keys.put(ordinal, new ColumnEncryption.Cek(result.getInt("database_id"),
                    result.getInt("column_encryption_key_id"),
                    result.getInt("column_encryption_key_version"), metadata,
                    List.copyOf(values)));
        }
        return keys;
    }

    /** The second result: each parameter, and whether and how it is encrypted. */
    private static boolean parameters(ResultSet result, Map<Integer, ColumnEncryption.Cek> keys,
            ParameterEncryption.Target[] targets, ParameterEncryption.Spec[] specs,
            boolean[] learned) throws SQLException {
        boolean any = false;
        while (result.next()) {
            int kind = result.getInt("column_encryption_type");
            if (kind == 0) {
                continue;
            }
            String name = result.getString("parameter_name");
            int index = -1;
            if (name != null && name.startsWith("@P") && name.length() > 2
                    && name.length() <= 6
                    && name.substring(2).chars().allMatch(c -> c >= '0' && c <= '9')) {
                index = ParameterEncryption.number(name.substring(2));
            }
            if (index < 0 || index >= targets.length) {
                throw new SQLException("sp_describe_parameter_encryption named a parameter the "
                        + "statement does not have", "HY000");
            }
            if (kind != 1 && kind != 2) {
                throw new SQLException("parameter " + (index + 1) + " is encrypted in a way "
                        + "Always Encrypted does not have (" + kind + ")", "0A000");
            }
            int algorithm = result.getInt("column_encryption_algorithm");
            if (algorithm != 2) {
                throw new SQLException("parameter " + (index + 1) + " is encrypted with "
                        + "algorithm " + algorithm + ", not AEAD_AES_256_CBC_HMAC_SHA256", "0A000");
            }
            int normalization = result.getInt("column_encryption_normalization_rule_version");
            if (normalization != 1) {
                throw new SQLException("parameter " + (index + 1) + " is normalized by rule "
                        + normalization + ", not 1", "0A000");
            }
            ColumnEncryption.Cek cek = keys.get(result.getInt("column_encryption_key_ordinal"));
            if (cek == null) {
                throw new SQLException("sp_describe_parameter_encryption named a key for "
                        + "parameter " + (index + 1) + " that it did not list", "HY000");
            }
            targets[index] = new ParameterEncryption.Target(cek, kind, normalization,
                    specs[index], learned[index] || ParameterEncryption.exact(specs[index]));
            any = true;
        }
        return any;
    }

    /**
     * The driver's own statement: no listener hears of it, and its own
     * parameters are not asked about in turn.
     */
    private static PreparedStatement internal(PreparedStatement statement) {
        if (statement instanceof TdsStatement own) {
            own.internal = true;
        }
        return statement;
    }

    /** Forgets every answer - for a test that changes a column. */
    static void forgetAll() {
        synchronized (KNOWN) {
            KNOWN.clear();
        }
    }
}
