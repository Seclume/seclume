package space.seclume.spring;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import space.seclume.oracle.jdbc.OraDataSource;
import space.seclume.sqlserver.jdbc.TdsDataSource;

/**
 * {@code secret.provider=integrated} and a URL that asks for a login by the operating system say
 * the same thing, and have to: a password beside {@code authentication=kerberos} replaced it.
 */
class IntegratedLoginOfTheUrlTest {

    private static SeclumeProperties.DataSourceProperties properties(String url, String provider) {
        var properties = new SeclumeProperties.DataSourceProperties();
        properties.setUrl(url);
        properties.setUsername("app");
        properties.getSecret().setProvider(provider);
        properties.getSecret().setPath("/nowhere/password");
        return properties;
    }

    private static Object create(String url, String provider) {
        return SeclumeDataSources.create("main", properties(url, provider), null);
    }

    @Test
    void integratedGoesWithAUrlThatSaysSo() throws Exception {
        assertTrue(((TdsDataSource) create("jdbc:seclume:sqlserver://host:1433/db"
                + "?authentication=kerberos", "integrated")).isIntegratedLogin());
        assertTrue(((TdsDataSource) create("jdbc:seclume:mssql://host:1433/db"
                + "?integratedSecurity=true", "integrated")).isIntegratedLogin());
        assertTrue(((OraDataSource) create("jdbc:seclume:oracle://host:1521/FREEPDB1"
                + "?authentication=kerberos", "integrated")).isIntegratedLogin());
        assertTrue(((OraDataSource) create("jdbc:seclume:oracle://host:1521/FREEPDB1"
                + "?authentication=nts", "integrated")).isIntegratedLogin());
    }

    @ParameterizedTest
    @ValueSource(strings = {"jdbc:seclume:sqlserver://host:1433/db?authentication=kerberos",
        "jdbc:seclume:oracle://host:1521/FREEPDB1?authentication=kerberos"})
    void aPasswordBesideItIsRefused(String url) {
        Exception refused = assertThrows(Exception.class, () -> create(url, "file"));
        assertTrue(message(refused).contains("set secret.provider=integrated"), message(refused));
    }

    @ParameterizedTest
    @ValueSource(strings = {"jdbc:seclume:sqlserver://host:1433/db",
        "jdbc:seclume:oracle://host:1521/FREEPDB1"})
    void integratedAloneSaysWhatTheUrlLacks(String url) {
        Exception refused = assertThrows(Exception.class, () -> create(url, "integrated"));
        assertTrue(message(refused).contains("authentication=kerberos"), message(refused));
    }

    /** PostgreSQL and MariaDB ask for it themselves; the URL says nothing. */
    @ParameterizedTest
    @ValueSource(strings = {"postgresql", "mariadb"})
    void theOthersNeedNothingInTheUrl(String database) {
        assertNotNull(create("jdbc:seclume:" + database + "://host/db", "integrated"));
    }

    private static String message(Throwable refused) {
        StringBuilder all = new StringBuilder();
        for (Throwable at = refused; at != null; at = at.getCause()) {
            all.append(at.getMessage()).append(" / ");
        }
        return all.toString();
    }
}
