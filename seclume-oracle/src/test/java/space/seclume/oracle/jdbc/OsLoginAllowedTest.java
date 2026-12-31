package space.seclume.oracle.jdbc;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.util.Properties;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.secret.SecretProviders;

/**
 * A URL that asks for a login by the operating system has this process log in to the host it
 * names: only where the JVM allows {@code kerberos} or {@code nts} from there.
 */
// Alone: the system property is the whole JVM's.
@Isolated
class OsLoginAllowedTest {

    @Test
    void aUrlLogsInAsTheProcessOnlyWhereTheJvmAllowsIt() throws Exception {
        String before = System.getProperty(SecretProviders.PROVIDERS_PROPERTY);
        try {
            for (String login : new String[] {"kerberos", "nts"}) {
                String url = "jdbc:seclume:oracle://db.example:1521/S?authentication=" + login;
                System.setProperty(SecretProviders.PROVIDERS_PROPERTY,
                        login.equals("nts") ? "kerberos" : "nts");          // the other one
                SQLException refused = assertThrows(SQLException.class,
                        () -> OraUrl.settings(url, new Properties()), login);
                assertTrue(refused.getMessage().contains("-Dseclume.secret.providers=" + login),
                        refused.getMessage());
                System.setProperty(SecretProviders.PROVIDERS_PROPERTY, "kerberos,nts");
                OraUrl.settings(url, new Properties());
            }
        } finally {
            System.setProperty(SecretProviders.PROVIDERS_PROPERTY, before == null ? "" : before);
        }
    }
}
