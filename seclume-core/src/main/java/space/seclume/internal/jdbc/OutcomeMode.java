package space.seclume.internal.jdbc;

import java.sql.SQLException;
import java.util.Locale;

/**
 * The option {@code commitOutcome}: what a driver does about a COMMIT whose answer was lost.
 */
public enum OutcomeMode {

    /** Asks the database, where it keeps a record of outcomes: PostgreSQL, Oracle. */
    ASK,

    /** Leaves a trace of its own in a table - see {@link CommitMarker}. */
    TABLE,

    /** Reports it as unknown. */
    OFF;

    /**
     * @param value as configured; null or blank for the default
     * @param canAsk whether this database can be asked, which is then the default
     */
    public static OutcomeMode of(String value, boolean canAsk) throws SQLException {
        String said = value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
        return switch (said) {
            case "" -> canAsk ? ASK : OFF;
            case "table" -> TABLE;
            case "off" -> OFF;
            case "ask" -> {
                if (!canAsk) {
                    throw new SQLException("commitOutcome=ask - this database keeps no record to "
                            + "ask for; it is table or off", "08001");
                }
                yield ASK;
            }
            default -> throw new SQLException("commitOutcome=" + value + " - it is "
                    + (canAsk ? "ask, " : "") + "table or off", "08001");
        };
    }

    @Override
    public String toString() {
        return name().toLowerCase(Locale.ROOT);
    }
}
