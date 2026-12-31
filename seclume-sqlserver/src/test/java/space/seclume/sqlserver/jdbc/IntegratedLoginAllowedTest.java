package space.seclume.sqlserver.jdbc;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.util.Properties;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import space.seclume.secret.SecretProviders;

/**
 * A URL that asks for an integrated login has this process log in to the host it names, for the
 * service principal it names: only where the JVM allows {@code kerberos} from there.
 */
// Alone: the system property is the whole JVM's.
@Isolated
class IntegratedLoginAllowedTest {

    @Test
    void aUrlLogsInAsTheProcessOnlyWhereTheJvmAllowsIt() throws Exception {
        String before = System.getProperty(SecretProviders.PROVIDERS_PROPERTY);
        try {
            for (String ask : new String[] {"authentication=kerberos", "integratedSecurity=true",
                    "integratedSecurity=true&serverSpn=HTTP/intranet.example"}) {
                String url = "jdbc:seclume:sqlserver://sql.example:1433/app?" + ask;
                System.setProperty(SecretProviders.PROVIDERS_PROPERTY, "file");
                SQLException refused = assertThrows(SQLException.class,
                        () -> TdsUrl.settings(url, new Properties()), ask);
                assertTrue(refused.getMessage().contains("-Dseclume.secret.providers=kerberos"),
                        refused.getMessage());
                System.setProperty(SecretProviders.PROVIDERS_PROPERTY, "file,kerberos");
                TdsUrl.settings(url, new Properties());
            }
        } finally {
            System.setProperty(SecretProviders.PROVIDERS_PROPERTY, before == null ? "" : before);
        }
    }
}
