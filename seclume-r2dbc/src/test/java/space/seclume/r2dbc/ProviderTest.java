package space.seclume.r2dbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import io.r2dbc.spi.ConnectionFactories;
import io.r2dbc.spi.ConnectionFactoryOptions;

/** The URL R2DBC users write, as the seclume JDBC URL underneath - and no password. */
class ProviderTest {

    @Test
    void anR2dbcUrlBecomesTheJdbcOneWithItsSecretProvider() {
        ConnectionFactoryOptions options = ConnectionFactoryOptions.parse(
                "r2dbc:seclume:postgresql://svc@db.example:5433/app?provider=file"
                        + "&path=/run/secrets/db&tlsRootCert=/etc/ca.pem");
        assertEquals("jdbc:seclume:postgresql://db.example:5433/app?user=svc&provider=file"
                        + "&path=%2Frun%2Fsecrets%2Fdb&tlsRootCert=%2Fetc%2Fca.pem",
                SeclumeConnectionFactoryProvider.jdbcUrl(options));
    }

    @Test
    void aPasswordOptionIsRefused() {
        ConnectionFactoryOptions options = ConnectionFactoryOptions.parse(
                "r2dbc:seclume:postgresql://svc:secret@db.example/app");
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> new SeclumeConnectionFactoryProvider().create(options));
        assertTrue(refused.getMessage().contains("secret provider"), refused.getMessage());
        assertFalse(refused.getMessage().contains("secret@"), "the message repeats the URL");
    }

    @Test
    void connectionFactoriesFindsIt() {
        assertInstanceOf(SeclumeConnectionFactory.class, ConnectionFactories.get(
                "r2dbc:seclume:mssql://svc@db.example/app?provider=env&key=DB_PASSWORD"));
        assertFalse(new SeclumeConnectionFactoryProvider().supports(
                ConnectionFactoryOptions.parse("r2dbc:postgresql://db.example/app")));
    }

    /**
     * The options option was appended to the JDBC URL as it came, so a
     * string meant for tuning could set the secret provider, its path or TLS.
     * Those are refused there; they have options of their own.
     */
    @org.junit.jupiter.api.Test
    void optionsCannotSetWhereTheSecretComesFromOrWhatIsTrusted() {
        for (String smuggled : new String[] {"provider=process&command=x", "path=/etc/shadow",
            "tls=off", "tlsRootCert=/tmp/ca.pem", "vault-address=https://evil", "user=postgres"}) {
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    () -> SeclumeConnectionFactoryProvider.checkedOptions(smuggled), smuggled);
        }
        org.junit.jupiter.api.Assertions.assertEquals("fetchSize=500&maxResultRows=10",
                SeclumeConnectionFactoryProvider.checkedOptions("fetchSize=500&maxResultRows=10"));
    }

    /** Nor what a provider asks where: a signed request went to the endpoint a string named. */
    @Test
    void optionsCannotSetWhatASecretProviderReads() {
        for (String smuggled : new String[] {"endpoint=evil.example", "address=https://evil.example",
            "Auth-Method=aws", "secretId=other", "max-length=9", "tokenProvider=process",
            "token-path=/x", "awsCredentials=instance", "clientKeyPath=/x", "columnMasterKey-path=/x",
            "fetchSize=500&socket=/x"}) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> SeclumeConnectionFactoryProvider.checkedOptions(smuggled), smuggled);
            assertTrue(refused.getMessage().startsWith("options may not set "), refused.getMessage());
        }
        for (String tuning : new String[] {"statementCacheSize=9", "targetServerType=primary",
            "maxResultBytes=1000", "keepAlive=true"}) {
            org.junit.jupiter.api.Assertions.assertEquals(tuning,
                    SeclumeConnectionFactoryProvider.checkedOptions(tuning));
        }
    }

    private static ConnectionFactoryOptions with(String more) {
        return ConnectionFactoryOptions.parse("r2dbc:seclume:postgresql://svc@db.example/app?"
                + "provider=file&path=/run/s" + more);
    }

    /** What was not asked for by name was dropped, a limit on the logins and results among it. */
    @Test
    void everyOptionOfTheDriversIsPassedOn() {
        assertTrue(SeclumeConnectionFactoryProvider.jdbcUrl(with("&requireAuth=scram-sha-256"
                + "&maxResultRows=1000&auth-method=approle&token-keyName=k")).endsWith(
                "&maxResultRows=1000&requireAuth=scram-sha-256&auth-method=approle&token-keyName=k"));
        for (String name : space.seclume.internal.jdbc.DriverOptions.names()) {
            if (!java.util.Set.of("user", "options").contains(name)) {
                assertTrue(SeclumeConnectionFactoryProvider.jdbcUrl(with("").mutate().option(
                        io.r2dbc.spi.Option.valueOf(name), "v").build()).contains("&" + name + "=v"),
                        name);
            }
        }
    }

    /** Every setting a secret provider reads, by its name in the source. */
    @Test
    void everySettingOfASecretProviderIsPassedOn() throws java.io.IOException {
        java.nio.file.Path root = java.nio.file.Path.of("").toAbsolutePath();
        while (!java.nio.file.Files.isDirectory(root.resolve("seclume-core"))) {
            root = root.getParent();
        }
        java.util.regex.Pattern read = java.util.regex.Pattern.compile("(?:\\(settings,|settings"
                + "\\.get\\(|settings\\.getOrDefault\\()\\s*\"([a-zA-Z][a-zA-Z-]*[a-zA-Z])\"");
        java.util.Set<String> missing = new java.util.TreeSet<>();
        int seen = 0;
        try (var files = java.nio.file.Files.list(root.resolve(
                "seclume-core/src/main/java/space/seclume/secret"))) {
            for (java.nio.file.Path file : files.toList()) {
                var names = read.matcher(java.nio.file.Files.readString(file));
                while (names.find()) {
                    seen++;
                    if (!SeclumeConnectionFactoryProvider.NAMES.contains(names.group(1))) {
                        missing.add(names.group(1));
                    }
                }
            }
        }
        assertTrue(seen > 40, "the scan found " + seen + " - has the reading changed?");
        // Those are in the URL as R2DBC's own; a password is refused.
        missing.removeAll(java.util.Set.of("user", "host", "port", "database", "password"));
        assertEquals(java.util.Set.of(), missing);
    }

    /** R2DBC's own durations: the driver reads milliseconds, and nobody read the others. */
    @Test
    void theDurationsOfR2dbcAreUnderstood() {
        ConnectionFactoryOptions options = with("").mutate()
                .option(ConnectionFactoryOptions.CONNECT_TIMEOUT, java.time.Duration.ofSeconds(3))
                .option(ConnectionFactoryOptions.LOCK_WAIT_TIMEOUT, java.time.Duration.ofSeconds(4))
                .build();
        assertTrue(SeclumeConnectionFactoryProvider.jdbcUrl(options).endsWith("&connectTimeout=3000"),
                SeclumeConnectionFactoryProvider.jdbcUrl(options));
        assertInstanceOf(SeclumeConnectionFactory.class,
                new SeclumeConnectionFactoryProvider().create(options));
        new SeclumeConnectionFactoryProvider().create(with("&statementTimeout=PT5S"));
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> new SeclumeConnectionFactoryProvider().create(with("&statementTimeout=soon")));
        assertTrue(refused.getMessage().contains("statementTimeout is a duration"),
                refused.getMessage());
    }
}
