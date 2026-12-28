package space.seclume.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.List;

import javax.sql.DataSource;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.springframework.boot.jdbc.autoconfigure.JdbcConnectionDetails;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import space.seclume.pool.SeclumePool;
import space.seclume.tck.TestHosts;

/**
 * What Testcontainers' {@code @ServiceConnection} and Docker Compose support
 * hand over - a {@link JdbcConnectionDetails} with the container's vendor URL,
 * user and password - becomes a seclume pool.
 */
class ConnectionDetailsTest {

    @Test
    void theUrlsTheContainersUseAreTranslated() {
        assertEquals("jdbc:seclume:postgresql://localhost:32768/test?tls=prefer",
                SeclumeConnectionDetailsAutoConfiguration.translate(
                        "jdbc:postgresql://localhost:32768/test?loggerLevel=OFF"));
        assertEquals("jdbc:seclume:mysql://localhost:32769/test?tls=prefer&allowPublicKeyRetrieval=true"
                + "&allowCleartextOverUnverifiedTls=true&allowLegacyHashOverUnverifiedTls=true",
                SeclumeConnectionDetailsAutoConfiguration.translate(
                        "jdbc:mysql://localhost:32769/test?useSSL=false"));
        assertEquals("jdbc:seclume:mysql://localhost:32770/test?tls=prefer&allowPublicKeyRetrieval=true"
                + "&allowCleartextOverUnverifiedTls=true&allowLegacyHashOverUnverifiedTls=true",
                SeclumeConnectionDetailsAutoConfiguration.translate(
                        "jdbc:mariadb://localhost:32770/test"));
        assertEquals("jdbc:seclume:sqlserver://localhost:32771/master?trustServerCertificate=true"
                + "&allowCleartextOverUnverifiedTls=true",
                SeclumeConnectionDetailsAutoConfiguration.translate(
                        "jdbc:sqlserver://localhost:32771;encrypt=false"));
        assertEquals("jdbc:seclume:oracle://localhost:32772/freepdb1?tls=off",
                SeclumeConnectionDetailsAutoConfiguration.translate(
                        "jdbc:oracle:thin:@localhost:32772/freepdb1"));
    }

    /** The application's own connection details: no container's. */
    private static JdbcConnectionDetails details(String url) {
        return new JdbcConnectionDetails() {
            @Override
            public String getUsername() {
                return "app";
            }

            @Override
            public String getPassword() {
                return "not-a-real-password";
            }

            @Override
            public String getJdbcUrl() {
                return url;
            }
        };
    }

    /** What a Testcontainers service connection hands over. */
    static final class FromContainer
            extends org.springframework.boot.testcontainers.service.connection
                    .ContainerConnectionDetailsFactory.ContainerConnectionDetails
            implements JdbcConnectionDetails {

        private final String url;

        FromContainer(String url) {
            this.url = url;
        }

        @Override
        public String getUsername() {
            return "test";
        }

        @Override
        public String getPassword() {
            return "test";
        }

        @Override
        public String getJdbcUrl() {
            return url;
        }
    }

    /**
     * Starts a context with {@code details} and returns the URL its pool was
     * made for; the context's failure if it refused to start.
     */
    private static String poolUrl(JdbcConnectionDetails details) {
        java.util.logging.Logger log = java.util.logging.Logger.getLogger(
                SeclumeConnectionDetailsAutoConfiguration.class.getName());
        List<String> lines = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                lines.add(record.getMessage());
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        log.addHandler(handler);
        try (AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext()) {
            context.registerBean(JdbcConnectionDetails.class, () -> details);
            context.register(SeclumeConnectionDetailsAutoConfiguration.class);
            context.refresh();
            assertTrue(context.getBean(DataSource.class) instanceof SeclumePool);
            assertTrue(lines.stream().anyMatch(l -> l.contains("a pool for ")), lines.toString());
            return context.getBean(ConnectionDetailsUrl.class)
                    .url();
        } catch (org.springframework.beans.BeansException refused) {
            return "refused: " + refused.getMostSpecificCause().getMessage();
        } finally {
            log.removeHandler(handler);
        }
    }

    private static final List<String> WEAKER = List.of("tls=prefer", "tls=off", "tls=require",
            "trustservercertificate=true", "allowcleartextoverunverifiedtls=true",
            "allowlegacyhashoverunverifiedtls=true", "allowpublickeyretrieval=true");

    /**
     * Connection details the application publishes itself - its production
     * database, given the way Spring Boot documents it - keep the server's
     * certificate checked. The relaxed TLS of a throwaway container is for a
     * container's alone.
     */
    @Test
    void anApplicationsOwnConnectionDetailsKeepTheServerCheck() {
        for (String vendor : List.of(
                "jdbc:postgresql://db.prod.example:5432/app?sslmode=verify-full",
                "jdbc:mysql://db.prod.example:3306/app?sslMode=VERIFY_IDENTITY",
                "jdbc:sqlserver://db.prod.example;databaseName=app;encrypt=strict",
                "jdbc:oracle:thin:@//db.prod.example:2484/svc")) {
            String url = poolUrl(details(vendor));
            assertTrue(url.startsWith("jdbc:seclume:"), vendor + " -> " + url);
            String lower = url.toLowerCase(java.util.Locale.ROOT);
            for (String weaker : WEAKER) {
                assertFalse(lower.contains(weaker), vendor + " -> " + url);
            }
        }
        assertTrue(poolUrl(details("jdbc:sqlserver://db.prod.example;databaseName=app;"
                + "encrypt=strict")).contains("tds=8.0"), "encrypt=strict is TDS 8.0");
        assertTrue(poolUrl(details("jdbc:postgresql://db.prod.example/app?sslmode=verify-full"
                + "&sslrootcert=/etc/db-ca.pem")).contains("tlsRootCert=/etc/db-ca.pem"),
                "the URL's own CA is kept");
    }

    /** What the URL asks for and cannot be had verified is refused, not quietly weakened. */
    @Test
    void aWeakerTlsTheApplicationsUrlAsksForIsRefused() {
        for (String vendor : List.of(
                "jdbc:postgresql://db.prod.example:5432/app?sslmode=require",
                "jdbc:mysql://db.prod.example:3306/app?sslMode=PREFERRED",
                "jdbc:sqlserver://db.prod.example;databaseName=app;trustServerCertificate=true",
                "jdbc:postgresql://db.prod.example/app?sslcert=/etc/client.pem",
                "jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST=db)(PORT=2484))"
                        + "(CONNECT_DATA=(SERVICE_NAME=svc)))")) {
            String url = poolUrl(details(vendor));
            assertTrue(url.startsWith("refused: ") && url.contains("seclume.datasources"),
                    vendor + " -> " + url);
        }
    }

    /** A container's connection details keep the TLS a container can have. */
    @Test
    void aContainersConnectionDetailsKeepTheirTranslation() {
        assertEquals("jdbc:seclume:postgresql://localhost:32768/test?tls=prefer",
                poolUrl(new FromContainer("jdbc:postgresql://localhost:32768/test"))
                        .replaceAll("&maxResultBytes=[0-9]+", ""));
        try (AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext()) {
            context.registerBean(JdbcConnectionDetails.class,
                    () -> new FromContainer("jdbc:postgresql://localhost:32768/test"));
            context.register(SeclumeConnectionDetailsAutoConfiguration.class,
                    SeclumeWeakenedSettingsAutoConfiguration.class);
            context.refresh();
            assertTrue(SeclumeWeakenedSettingsAutoConfiguration.found().contains("datasource main "
                    + "(from a container's connection details): tls not verify-full (prefer)"),
                    String.valueOf(SeclumeWeakenedSettingsAutoConfiguration.found()));
        }
    }

    @Test
    void aContainersConnectionDetailsBecomeTheApplicationsPool() throws Exception {
        // Here and not in the bean: Spring wraps what a bean method throws, and
        // a missing database would fail the test instead of skipping it.
        Container.passwordFile();
        try (AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext()) {
            context.register(Container.class, SeclumeAutoConfiguration.class,
                    SeclumeConnectionDetailsAutoConfiguration.class);
            context.refresh();
            DataSource dataSource = context.getBean(DataSource.class);
            assertTrue(dataSource instanceof SeclumePool, dataSource.getClass().getName());
            try (Connection connection = dataSource.getConnection();
                 Statement statement = connection.createStatement();
                 ResultSet rows = statement.executeQuery("select current_user")) {
                rows.next();
                assertEquals("seclume_test", rows.getString(1));
            }
        }
    }

    /** Stands in for a PostgreSQLContainer with @ServiceConnection. */
    @Configuration
    static class Container {

        /** The password file of a PostgreSQL that answers, or the test is skipped. */
        static Path passwordFile() {
            Path password = null;
            for (Path candidate : List.of(Path.of(TestHosts.postgresPasswordFile()),
                    TestHosts.inParent(TestHosts.postgresPasswordFile()))) {
                if (Files.isReadable(candidate)) {
                    password = candidate;
                }
            }
            Assumptions.assumeTrue(password != null, "no " + TestHosts.postgresPasswordFile());
            try (Socket probe = new Socket()) {
                probe.connect(new InetSocketAddress(TestHosts.postgres(), TestHosts.postgresPort()),
                        2000);
            } catch (IOException e) {
                Assumptions.abort("no PostgreSQL on " + TestHosts.postgres());
            }
            return password;
        }

        @Bean
        JdbcConnectionDetails postgres() throws IOException {
            Path password = passwordFile();
            // As Testcontainers reports it: a String. The test never prints it.
            String secret = Files.readString(password, StandardCharsets.UTF_8).strip(); // seclume-allow: a test database's password, handed over the way a container does
            String url = "jdbc:postgresql://" + TestHosts.postgres() + ":"
                    + TestHosts.postgresPort() + "/seclume_test?loggerLevel=OFF";
            return new LiveContainer(url, secret);
        }
    }

    /** As a PostgreSQLContainer's service connection hands it over: of the container's class. */
    static final class LiveContainer
            extends org.springframework.boot.testcontainers.service.connection
                    .ContainerConnectionDetailsFactory.ContainerConnectionDetails
            implements JdbcConnectionDetails {

        private final String url;
        private final String secret;

        LiveContainer(String url, String secret) {
            this.url = url;
            this.secret = secret;
        }

        @Override
        public String getUsername() {
            return "seclume_test";
        }

        @Override
        public String getPassword() {
            return secret;
        }

        @Override
        public String getJdbcUrl() {
            return url;
        }
    }

    /** A schema, a timeout: what is left out was left out without a word. */
    @Test
    void whatIsNotCarriedOverIsNamed() {
        for (String[] vendor : new String[][] {
            {"jdbc:postgresql://db/app?sslmode=verify-full&currentSchema=orders&socketTimeout=5",
                "[currentschema, sockettimeout]"},
            {"jdbc:mysql://db/app?sslMode=VERIFY_IDENTITY&useUnicode=true", "[useunicode]"},
            {"jdbc:sqlserver://db;databaseName=app;encrypt=true;loginTimeout=5", "[logintimeout]"},
            {"jdbc:oracle:thin:@//db:2484/svc?oracle.jdbc.ReadTimeout=5",
                "[oracle.jdbc.readtimeout]"},
            {"jdbc:postgresql://db/app?sslmode=verify-full", "[]"}}) {
            java.util.Set<String> lost = new java.util.TreeSet<>();
            SeclumeConnectionDetailsAutoConfiguration.translateVerified(vendor[0], lost);
            assertEquals(vendor[1], lost.toString(), vendor[0]);
        }
    }

    /** A PostgreSQL container with trust has no password: the start failed at its null. */
    @Test
    void detailsWithoutAPasswordAreALoginWithoutOne() {
        assertTrue(space.seclume.secret.NoSecretProvider.isNone(
                SeclumeConnectionDetailsAutoConfiguration.given(null)));
        try (space.seclume.secret.SecretScope secret = space.seclume.secret.SecretScope.fromProvider(
                SeclumeConnectionDetailsAutoConfiguration.given("zl\u00e4Qx"))) {
            assertEquals(6, secret.length());
        }
        assertFalse(SeclumeConnectionDetailsAutoConfiguration.given("zl\u00e4Qx").toString()
                .contains("Qx"), "a record shows what it holds");
    }
}
