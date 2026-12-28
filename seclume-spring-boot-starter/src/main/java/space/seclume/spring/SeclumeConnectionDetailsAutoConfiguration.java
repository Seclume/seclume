package space.seclume.spring;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

import javax.sql.DataSource;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.jdbc.autoconfigure.JdbcConnectionDetails;
import org.springframework.context.annotation.Bean;

import space.seclume.pool.PoolSettings;
import space.seclume.pool.SeclumePool;
import space.seclume.secret.NoSecretProvider;
import space.seclume.secret.SecretProvider;

/**
 * A seclume pool for the database that Testcontainers' {@code @ServiceConnection}
 * or Spring Boot's Docker Compose support started - the standard way to wire a
 * test or a development database today.
 *
 * <p>Both hand over a {@link JdbcConnectionDetails}: the container's JDBC URL,
 * user and password. When there is one and no {@code seclume.datasources} is
 * configured, the URL is turned into seclume's ({@code jdbc:postgresql:} into
 * {@code jdbc:seclume:postgresql:}, and the MySQL, MariaDB, SQL Server and
 * Oracle forms the containers use) and becomes the application's pool.
 *
 * <p>Only connection details that come from a container - Testcontainers'
 * service connection or Docker Compose, known by the class they are made of -
 * get the TLS a throwaway container can have ({@code prefer}, a certificate
 * that is not checked, {@code off} for Oracle without TCPS), named among the
 * weakened settings. Any other {@link JdbcConnectionDetails} - an
 * application's own, a platform library's - is a real database: its URL keeps
 * the server check ({@code verify-full}) and its own CA, and a URL that asks
 * for less, or for TLS settings seclume cannot carry over, stops the start;
 * such a data source is configured as {@code seclume.datasources.main}.
 *
 * <p><b>The password arrives as a {@code String}</b> - that is how the
 * containers report it, and it is on the heap before seclume sees it. It is
 * copied into native memory for each login like any secret, and the log says
 * plainly that this path is for tests and development: a production
 * configuration names a secret provider, and there this class does nothing.
 */
@AutoConfiguration(
        beforeName = {"org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration"},
        afterName = {
            "space.seclume.spring.SeclumeAutoConfiguration",
            "org.springframework.boot.testcontainers.service.connection.ServiceConnectionAutoConfiguration"})
@ConditionalOnClass({JdbcConnectionDetails.class, SeclumePool.class})
public class SeclumeConnectionDetailsAutoConfiguration {

    private static final System.Logger LOG =
            System.getLogger(SeclumeConnectionDetailsAutoConfiguration.class.getName());

    /** The base classes of the connection details a container hands over. */
    private static final java.util.Set<String> CONTAINER_DETAILS = java.util.Set.of(
            "org.springframework.boot.testcontainers.service.connection"
                    + ".ContainerConnectionDetailsFactory$ContainerConnectionDetails",
            "org.springframework.boot.docker.compose.service.connection"
                    + ".DockerComposeConnectionDetailsFactory$DockerComposeConnectionDetails");

    /** Whether {@code details} were made by Testcontainers or Docker Compose. */
    static boolean fromContainer(JdbcConnectionDetails details) {
        for (Class<?> type = details.getClass(); type != null; type = type.getSuperclass()) {
            if (CONTAINER_DETAILS.contains(type.getName())) {
                return true;
            }
        }
        return false;
    }

    @Bean
    @ConditionalOnBean(JdbcConnectionDetails.class)
    @ConditionalOnMissingBean(DataSource.class)
    ConnectionDetailsUrl seclumeConnectionDetailsUrl(JdbcConnectionDetails details) {
        boolean container = fromContainer(details);
        return new ConnectionDetailsUrl(container ? translate(details.getJdbcUrl())
                : translateVerified(details.getJdbcUrl()), container);
    }

    @Bean(destroyMethod = "close")
    @ConditionalOnBean(JdbcConnectionDetails.class)
    @ConditionalOnMissingBean(DataSource.class)
    SeclumePool dataSource(JdbcConnectionDetails details, ConnectionDetailsUrl translated) {
        String url = translated.url();
        LOG.log(System.Logger.Level.INFO, "seclume: a pool for " + space.seclume.internal
                .JdbcUrl.redact(url) + (translated.container()
                        ? " from a container's connection details, with the TLS a container can "
                        + "have - its password came as a String, which is fine for a test or "
                        + "development database and why a production configuration names a "
                        + "secret provider"
                        : " from the application's connection details, the server's certificate "
                        + "checked - its password came as a String; a production configuration "
                        + "names a secret provider in seclume.datasources"));
        DataSource source = SeclumeDataSources.forUrl("main",
                SeclumeDataSources.withResultLimit("main", url, Runtime.getRuntime().maxMemory()),
                details.getUsername(), given(details.getPassword()));
        PoolSettings settings = new PoolSettings();
        settings.setName("seclume-main");
        return new SeclumePool(source, settings);
    }

    /**
     * A container's JDBC URL in seclume's form. Its query options are the
     * vendor driver's and are dropped; what the containers need instead is
     * added - a public key over an unencrypted MySQL connection, the password
     * over its unchecked TLS, and trust in
     * the self-signed certificate a SQL Server container makes. A container
     * has no certificate a CA vouches for, so the URL says the TLS mode it can
     * have - prefer, or off for Oracle without TCPS - instead of the default
     * verify-full; it is a throwaway container's, and named among the weakened
     * settings like any other.
     */
    static String translate(String url) {
        String lower = url.toLowerCase(Locale.ROOT);
        if (lower.startsWith("jdbc:postgresql:")) {
            return "jdbc:seclume:postgresql:" + withoutQuery(url.substring("jdbc:postgresql:".length()))
                    + "?tls=prefer";
        }
        if (lower.startsWith("jdbc:mysql:") || lower.startsWith("jdbc:mariadb:")) {
            String rest = url.substring(url.indexOf(':', 5) + 1);
            // A container's self-signed certificate cannot be checked, and
            // its password came as a String already: the password itself
            // may go over its unchecked TLS, as trustServerCertificate does
            // for SQL Server below. MariaDB's containers log in with
            // mysql_native_password, which goes over it for the same reason.
            return "jdbc:seclume:mysql:" + withoutQuery(rest)
                    + "?tls=prefer&allowPublicKeyRetrieval=true&allowCleartextOverUnverifiedTls=true"
                    + "&allowLegacyHashOverUnverifiedTls=true";
        }
        if (lower.startsWith("jdbc:sqlserver:")) {
            String[] parts = url.substring("jdbc:sqlserver:".length()).split(";");
            String database = "master";
            for (String part : parts) {
                int equals = part.indexOf('=');
                if (equals > 0 && part.substring(0, equals).trim().equalsIgnoreCase("databaseName")) {
                    database = part.substring(equals + 1).trim();
                }
            }
            // The same for SQL Server: the container's certificate is its
            // own, and LOGIN7's password goes into that TLS only when told to.
            return "jdbc:seclume:sqlserver:" + parts[0] + "/" + database
                    + "?trustServerCertificate=true&allowCleartextOverUnverifiedTls=true";
        }
        if (lower.startsWith("jdbc:oracle:thin:@")) {
            String address = url.substring("jdbc:oracle:thin:@".length());
            if (!address.startsWith("//")) {
                address = "//" + address;
            }
            return "jdbc:seclume:oracle:" + withoutQuery(address) + "?tls=off";
        }
        if (lower.startsWith("jdbc:seclume:")) {
            return url;
        }
        throw new IllegalStateException("seclume cannot use the container's URL "
                + space.seclume.internal.JdbcUrl.redact(url) + " - it reads PostgreSQL, "
                + "MySQL, MariaDB, SQL Server and Oracle");
    }

    /**
     * The URL of connection details that are not a container's, in seclume's
     * form with the server check kept: the vendor's TLS options become
     * seclume's where they mean the same or more ({@code sslmode=verify-full},
     * {@code sslrootcert}, {@code encrypt=strict}); one that asks for less, or
     * for TLS seclume cannot take from here, is refused. Other vendor options
     * are dropped, as for a container, and said to be: a {@code currentSchema} or a timeout
     * that is gone is looked for in the application otherwise.
     */
    static String translateVerified(String url) {
        java.util.Set<String> lost = new java.util.TreeSet<>();
        String translated = translateVerified(url, lost);
        if (!lost.isEmpty()) {
            LOG.log(System.Logger.Level.WARNING, "seclume: these options of the connection "
                    + "details' URL are the vendor driver's and are not carried over: "
                    + space.seclume.internal.ServerText.printable(String.join(", ", lost))
                    + ". What of it the application needs goes into seclume.datasources.main.url");
        }
        return translated;
    }

    /** As {@link #translateVerified(String)}; the names of what is left out go to {@code lost}. */
    static String translateVerified(String url, java.util.Set<String> lost) {
        String lower = url.toLowerCase(Locale.ROOT);
        if (lower.startsWith("jdbc:seclume:")) {
            return url;                            // seclume's own: what it says is what it gets
        }
        java.util.List<String> added = new java.util.ArrayList<>();
        String base;
        java.util.Map<String, String> options;
        if (lower.startsWith("jdbc:postgresql:")) {
            String rest = url.substring("jdbc:postgresql:".length());
            base = "jdbc:seclume:postgresql:" + withoutQuery(rest);
            options = query(rest, "&");
            for (java.util.Map.Entry<String, String> option : options.entrySet()) {
                String value = option.getValue().toLowerCase(Locale.ROOT);
                switch (option.getKey()) {
                    case "sslmode" -> require(url, option, value.equals("verify-full")
                            || value.equals("verify-ca"));
                    case "ssl" -> require(url, option, value.equals("true"));
                    case "sslrootcert" -> added.add("tlsRootCert=" + option.getValue());
                    case "sslnegotiation" -> added.add("tlsNegotiation=" + value);
                    default -> {
                        refuseTls(url, option.getKey(), "ssl");
                        lost.add(option.getKey());
                    }
                }
            }
        } else if (lower.startsWith("jdbc:mysql:") || lower.startsWith("jdbc:mariadb:")) {
            String rest = url.substring(url.indexOf(':', 5) + 1);
            base = "jdbc:seclume:mysql:" + withoutQuery(rest);
            options = query(rest, "&");
            for (java.util.Map.Entry<String, String> option : options.entrySet()) {
                String value = option.getValue().toLowerCase(Locale.ROOT);
                switch (option.getKey()) {
                    case "sslmode" -> require(url, option, value.equals("verify_identity")
                            || value.equals("verify-full") || value.equals("verify_ca")
                            || value.equals("verify-ca"));
                    case "usessl", "requiressl" -> require(url, option, value.equals("true"));
                    case "verifyservercertificate" -> require(url, option, value.equals("true"));
                    case "trustservercertificate", "allowpublickeyretrieval" ->
                            require(url, option, value.equals("false"));
                    default -> {
                        refuseTls(url, option.getKey(), "ssl", "trustcertificate",
                                "clientcertificate", "serversslcert", "keystore", "truststore");
                        lost.add(option.getKey());
                    }
                }
            }
        } else if (lower.startsWith("jdbc:sqlserver:")) {
            String[] parts = url.substring("jdbc:sqlserver:".length()).split(";");
            String database = "master";
            options = new java.util.LinkedHashMap<>();
            for (int i = 1; i < parts.length; i++) {
                int equals = parts[i].indexOf('=');
                if (equals > 0) {
                    options.put(parts[i].substring(0, equals).trim().toLowerCase(Locale.ROOT),
                            parts[i].substring(equals + 1).trim());
                }
            }
            for (java.util.Map.Entry<String, String> option : options.entrySet()) {
                String value = option.getValue().toLowerCase(Locale.ROOT);
                switch (option.getKey()) {
                    case "databasename", "database" -> database = option.getValue();
                    // seclume always encrypts and checks; strict starts with TLS.
                    case "encrypt" -> {
                        if (value.equals("strict")) {
                            added.add("tds=8.0");
                        }
                    }
                    case "trustservercertificate" -> require(url, option, value.equals("false"));
                    default -> {
                        refuseTls(url, option.getKey(), "trust", "hostnameincertificate",
                                "servercertificate", "ssl", "keystore");
                        lost.add(option.getKey());
                    }
                }
            }
            base = "jdbc:seclume:sqlserver:" + parts[0] + "/" + database;
        } else if (lower.startsWith("jdbc:oracle:thin:@")) {
            String address = url.substring("jdbc:oracle:thin:@".length());
            if (address.startsWith("(") || address.contains("(DESCRIPTION")) {
                throw refused(url, "a connect descriptor");
            }
            String scheme = address.toLowerCase(Locale.ROOT);
            if (scheme.startsWith("tcps://")) {
                address = address.substring("tcps://".length());
            } else if (scheme.startsWith("tcp://")) {
                address = address.substring("tcp://".length());
            }
            if (!address.startsWith("//")) {
                address = "//" + address;
            }
            base = "jdbc:seclume:oracle:" + withoutQuery(address);
            options = query(address, "&");
            for (String key : options.keySet()) {
                refuseTls(url, key, "oracle.net.ssl", "javax.net.ssl", "oracle.net.wallet",
                        "wallet");
                lost.add(key);
            }
        } else {
            throw new IllegalStateException("seclume cannot use the connection details' URL "
                    + space.seclume.internal.JdbcUrl.redact(url) + " - it reads PostgreSQL, "
                    + "MySQL, MariaDB, SQL Server and Oracle");
        }
        return added.isEmpty() ? base : base + "?" + String.join("&", added);
    }

    /** The query of {@code address}, by lower-cased key. */
    private static java.util.Map<String, String> query(String address, String separator) {
        java.util.Map<String, String> options = new java.util.LinkedHashMap<>();
        int question = address.indexOf('?');
        if (question < 0) {
            return options;
        }
        for (String pair : address.substring(question + 1).split(separator)) {
            int equals = pair.indexOf('=');
            String key = (equals < 0 ? pair : pair.substring(0, equals)).trim();
            if (!key.isEmpty()) {
                options.put(key.toLowerCase(Locale.ROOT),
                        equals < 0 ? "" : pair.substring(equals + 1).trim());
            }
        }
        return options;
    }

    private static void require(String url, java.util.Map.Entry<String, String> option,
            boolean verified) {
        if (!verified) {
            throw refused(url, option.getKey() + "=" + option.getValue());
        }
    }

    /** A TLS option seclume does not take from connection details: refused, not dropped. */
    private static void refuseTls(String url, String key, String... tlsPrefixes) {
        for (String prefix : tlsPrefixes) {
            if (key.startsWith(prefix)) {
                throw refused(url, key);
            }
        }
        if (key.startsWith("javax.net.ssl")) {
            throw refused(url, key);
        }
    }

    private static IllegalStateException refused(String url, String what) {
        // The option's name and value are the URL's TLS settings, never a secret.
        return new IllegalStateException("seclume: the connection details' URL "
                + space.seclume.internal.JdbcUrl.redact(url) + " asks for " + what
                + ", which seclume does not take from connection details that are not a "
                + "container's: it would weaken the server check or cannot be carried over. "
                + "Configure the data source as seclume.datasources.main (url, username, "
                + "secret.*), with tls, tlsRootCert or tlsPin as the server needs.");
    }

    private static String withoutQuery(String address) {
        int question = address.indexOf('?');
        return question < 0 ? address : address.substring(0, question);
    }

    /**
     * The password of the details as a provider. They have none where the server asks for none -
     * a PostgreSQL container with {@code trust} - and then each driver says so if it does ask.
     */
    static SecretProvider given(String password) {
        return password == null ? NoSecretProvider.INSTANCE : new Given(password);
    }

    /** The container's password, written into native memory for each login. */
    private record Given(String password) implements SecretProvider {

        /** Not a record's own, which has every component in it. */
        @Override
        public String toString() {
            return "the connection details' password";
        }

        @Override
        public int maxSecretLength() {
            return password.length() * 4;
        }

        @Override
        public int writeSecret(MemorySegment target) {
            byte[] bytes = password.getBytes(StandardCharsets.UTF_8); // seclume-allow: a container's test password, a String before seclume sees it
            try {
                MemorySegment.copy(bytes, 0, target, ValueLayout.JAVA_BYTE, 0, bytes.length);
                return bytes.length;
            } finally {
                java.util.Arrays.fill(bytes, (byte) 0);
            }
        }
    }
}
