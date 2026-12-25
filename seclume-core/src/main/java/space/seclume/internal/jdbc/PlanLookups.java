package space.seclume.internal.jdbc;

import java.util.HashMap;
import java.util.Map;

import space.seclume.QueryFingerprint;
import space.seclume.jfr.Observed;

/**
 * Records one connection's lookups of prepared statements, by fingerprint like everything else:
 * a report that listed the statements by their text would carry every value in them.
 *
 * <p>A recording of the JDK's default settings asks for it, and then the fingerprint was worked
 * out for each execution: more than all the rest a short statement costs. It is kept for the
 * statements a connection runs again and again.
 */
public final class PlanLookups {

    /** A connection that runs more texts than this starts anew. */
    private static final int KEPT = 256;

    private final QueryFingerprint.Dialect dialect;
    private final Map<String, String> fingerprints = new HashMap<>();

    public PlanLookups(QueryFingerprint.Dialect dialect) {
        this.dialect = dialect;
    }

    /** {@code sql} was looked up; {@code hit} when its plan was there. */
    public void looked(String sql, boolean hit) {
        if (!Observed.recordsStatementCache()) {
            return;
        }
        String known = fingerprints.get(sql);
        if (known == null) {
            if (fingerprints.size() == KEPT) {
                fingerprints.clear();
            }
            known = QueryFingerprint.of(sql, dialect);
            fingerprints.put(sql, known);
        }
        Observed.statementCache(known, hit);
    }

    int kept() {
        return fingerprints.size();
    }
}
