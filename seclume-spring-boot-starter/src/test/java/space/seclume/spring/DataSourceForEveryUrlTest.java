package space.seclume.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import javax.sql.DataSource;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.api.Test;

/**
 * Every URL prefix finds its driver - without a server.
 *
 * <p>This is the promise of the starter taken literally: the URL decides, and
 * nothing else has to be configured. It runs against no database because
 * building a {@code DataSource} opens nothing; the pool only connects when
 * somebody asks for a connection, or when warmup is switched on.
 *
 * <p>The drivers are optional dependencies and each one is loaded from an
 * inner class of its own, so a missing module has to name itself rather than
 * fall out as a {@code NoClassDefFoundError}. Here they are all present, which
 * is what makes the class names checkable.
 */
class DataSourceForEveryUrlTest {

    private static Path secretFile;

    @BeforeAll
    static void writeASecret() throws IOException {
        secretFile = Files.createTempFile("seclume-test", ".secret");
        Files.write(secretFile, "not-a-real-password".getBytes(StandardCharsets.UTF_8));
        secretFile.toFile().deleteOnExit();
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({
        "jdbc:seclume:postgresql://host:5432/db,"
                + " space.seclume.postgresql.jdbc.SeclumeDataSource",
        "jdbc:seclume:mysql://host:3306/db,     space.seclume.mysql.jdbc.MyDataSource",
        "jdbc:seclume:mariadb://host:3306/db,   space.seclume.mysql.jdbc.MyDataSource",
        "jdbc:seclume:sqlserver://host:1433/db,"
                + " space.seclume.sqlserver.jdbc.TdsDataSource",
        "jdbc:seclume:mssql://host:1433/db,"
                + " space.seclume.sqlserver.jdbc.TdsDataSource",
        "jdbc:seclume:oracle://host:1521/FREEPDB1,"
                + " space.seclume.oracle.jdbc.OraDataSource",
    })
    void everyPrefixFindsItsDriver(String url, String expected) {
        DataSource source = SeclumeDataSources.create("main", properties(url), null);
        assertEquals(expected, source.getClass().getName());
    }

    /**
     * What the URL says about TLS arrives - on all four.
     *
     * <p>It did not: the starter copied host, port, database and a few flags
     * into the {@code DataSource} one by one, and {@code tls} was not among
     * them. {@code tls=verify-full} in {@code application.properties} meant
     * {@code prefer} on PostgreSQL and MySQL - encrypted, server unchecked -
     * and no TLS at all on Oracle, without a word.
     */
    @ParameterizedTest(name = "{0}")
    @CsvSource({
        "jdbc:seclume:postgresql://host:5432/db?tls=verify-full&tlsStack=seclume, verify-full",
        "jdbc:seclume:mysql://host:3306/db?tls=verify-full&tlsStack=seclume,      verify-full",
        "jdbc:seclume:oracle://host:2484/FREEPDB1?tls=verify-full&tlsStack=seclume, verify-full",
        "jdbc:seclume:sqlserver://host:1433/db?tds=8.0&tlsStack=seclume,          8.0",
    })
    void theTlsTheUrlAsksForIsTheTlsTheDataSourceUses(String url, String expected)
            throws Exception {
        DataSource source = SeclumeDataSources.create("main", properties(url), null);
        String tls = (String) source.getClass()
                .getMethod(source.getClass().getSimpleName().equals("TdsDataSource")
                        ? "getTds" : "getTls").invoke(source);
        assertEquals(expected, tls, "the URL asked for it: " + url);
        assertEquals("seclume", source.getClass().getMethod("getTlsStack").invoke(source));
    }

    /** And the rest of the URL with it - one PostgreSQL-only setting as the witness. */
    @Test
    void theRestOfTheUrlArrivesToo() {
        var source = (space.seclume.postgresql.jdbc.SeclumeDataSource) SeclumeDataSources.create(
                "main", properties("jdbc:seclume:postgresql://host/db?statementCacheSize=7"),
                null);
        assertEquals(7, source.getStatementCacheSize());
    }

    @Test
    void anUnknownPrefixNamesAllOfThem() {
        IllegalStateException failure = assertThrows(IllegalStateException.class,
                () -> SeclumeDataSources.create("main",
                        properties("jdbc:oracle:thin:@host:1521/FREEPDB1"), null));
        for (String prefix : new String[] {"postgresql", "mysql", "mariadb", "sqlserver",
                                           "oracle"}) {
            assertTrue(failure.getMessage().contains("jdbc:seclume:" + prefix + ":"),
                    "the message does not name " + prefix + ": " + failure.getMessage());
        }
    }

    /**
     * {@code rds-iam} configured through {@code seclume.datasources.main.secret.*}
     * and through {@code secret-uri}: all nested settings arrive, and {@code host},
     * {@code port} and {@code db-user} come from the data source's own URL and
     * {@code username}.
     */
    @Test
    void rdsIamWorksFromSpringPropertiesAndSecretUri() {
        java.util.Map<String, Object> fromProperties = new java.util.LinkedHashMap<>();
        fromProperties.put("seclume.datasources.main.url",
                "jdbc:seclume:postgresql://rds.example.com:5432/app");
        fromProperties.put("seclume.datasources.main.username", "iam_app");
        fromProperties.put("seclume.datasources.main.secret.provider", "rds-iam");
        fromProperties.put("seclume.datasources.main.secret.region", "eu-central-1");
        fromProperties.put("seclume.datasources.main.secret.access-key-id",
                "AKIAIOSFODNN7EXAMPLE");
        fromProperties.put("seclume.datasources.main.secret.key-provider", "file");
        fromProperties.put("seclume.datasources.main.secret.key-path", secretFile.toString());

        try (var context = new org.springframework.context.annotation
                .AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(
                    new org.springframework.core.env.MapPropertySource("test", fromProperties));
            context.register(SeclumeAutoConfiguration.class);
            context.refresh();
            assertNotNull(context.getBean(DataSource.class));
        }

        java.util.Map<String, Object> fromUri = new java.util.LinkedHashMap<>();
        fromUri.put("seclume.datasources.main.url",
                "jdbc:seclume:mysql://rds.example.com:3306/app");
        fromUri.put("seclume.datasources.main.username", "iam_app");
        fromUri.put("seclume.datasources.main.secret-uri",
                "rds-iam?region=eu-central-1&credentials=instance");

        try (var context = new org.springframework.context.annotation
                .AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(
                    new org.springframework.core.env.MapPropertySource("test", fromUri));
            context.register(SeclumeAutoConfiguration.class);
            context.refresh();
            assertNotNull(context.getBean(DataSource.class));
        }
    }

    private static SeclumeProperties.DataSourceProperties properties(String url) {
        SeclumeProperties.DataSourceProperties properties =
                new SeclumeProperties.DataSourceProperties();
        properties.setUrl(url);
        properties.setUsername("seclume_test");
        properties.getSecret().setProvider("file");
        properties.getSecret().setPath(secretFile.toString());
        return properties;
    }

    /**
     * The CA in the URL holds for the reads outside a login too, the watch for a rotated
     * password's: the provider is configured beside the URL and did not hear of it.
     */
    @Test
    void theProviderTrustsWhomTheUrlNames() {
        for (String url : java.util.List.of("jdbc:seclume:postgresql://db.example/app",
                "jdbc:seclume:sqlserver://db.example/app", "jdbc:seclume:oracle://db.example/app")) {
            var secret = new SeclumeProperties.Secret();
            secret.setProvider("file");
            secret.setPath(secretFile.toString());
            SecretProviderFactory factory = new SecretProviderFactory(null);
            org.junit.jupiter.api.Assertions.assertFalse(factory.create("main", secret, url, "app")
                    instanceof space.seclume.secret.ExpiringCredentials);
            for (String option : java.util.List.of("tlsRootCert=/etc/ca.pem",
                    "secret-tlsRootCert=jvm")) {
                org.junit.jupiter.api.Assertions.assertInstanceOf(
                        space.seclume.secret.ExpiringCredentials.class,
                        factory.create("main", secret, url + "?" + option, "app"), option);
            }
        }
    }

    @Test
    void iamChecksEveryHostEvenWhenTheProviderComesFromSpring() {
        var secret = new SeclumeProperties.Secret();
        secret.setProvider("rds-iam");
        for (String driver : java.util.List.of("postgresql", "mysql", "mariadb")) {
            var failure = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    () -> new SecretProviderFactory(null).create("main", secret,
                            "jdbc:seclume:" + driver + "://db.example,other.example/app", "app"));
            org.junit.jupiter.api.Assertions.assertTrue(failure.getMessage().contains(
                    space.seclume.secret.SecretProviders.RDS_IAM_OTHER_HOST_PROPERTY));
        }
    }
}
