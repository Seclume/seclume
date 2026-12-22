package space.seclume.oracle;

import java.util.List;

import space.seclume.oracle.net.TtcParameters;

/**
 * Which instance of which database a session is on, as the server said at the
 * login - for matching Fast Application Notification events, which name the
 * instance, the service and the host that went away.
 *
 * @param instance the instance name ({@code AUTH_SC_INSTANCE_NAME}), or null
 * @param service  the service the session was opened for, or null
 * @param database the database's unique name, or null
 * @param host     the host the instance runs on, or null
 * @param domain   the database domain, or null
 */
public record OracleInstance(String instance, String service, String database, String host,
        String domain) {

    /** What the login answer's pairs say, or null if they name no instance. */
    public static OracleInstance of(List<TtcParameters.Pair> pairs) {
        String instance = null;
        String service = null;
        String database = null;
        String host = null;
        String domain = null;
        String instanceName = null;
        for (TtcParameters.Pair pair : pairs) {
            String value = pair.value();
            if (value == null || value.isEmpty() || value.length() > 256) {
                continue;
            }
            switch (pair.name()) {
                case "AUTH_SC_INSTANCE_NAME" -> instance = value;
                case "AUTH_INSTANCENAME" -> instanceName = value;
                case "AUTH_SC_SERVICE_NAME" -> service = value;
                case "AUTH_SC_DBUNIQUE_NAME" -> database = value;
                case "AUTH_SC_SERVER_HOST" -> host = value;
                case "AUTH_SC_DB_DOMAIN" -> domain = value;
                default -> {
                }
            }
        }
        if (instance == null) {
            instance = instanceName;
        }
        return instance == null ? null : new OracleInstance(instance, service, database, host,
                domain);
    }
}
