package space.seclume.r2dbc;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import io.r2dbc.spi.ConnectionFactory;
import io.r2dbc.spi.ConnectionFactoryOptions;
import io.r2dbc.spi.ConnectionFactoryProvider;
import io.r2dbc.spi.Option;

/**
 * {@code r2dbc:seclume:<database>://user@host:port/name?provider=...} -
 * found by {@code ConnectionFactories} and by Spring Boot's
 * {@code spring.r2dbc.url}.
 *
 * <p>The query options are the seclume JDBC driver's own and go to it
 * unchanged: the secret provider ({@code provider}, {@code path}, ...), the
 * TLS settings, everything the driver's URL takes. <b>R2DBC's
 * {@code password} option is refused</b>: it is a {@code CharSequence} the
 * application holds and passes along, on the heap for as long as the
 * factory lives - the leak seclume is there to close.
 */
public final class SeclumeConnectionFactoryProvider implements ConnectionFactoryProvider {

    /** {@code DRIVER} of the URL: {@code r2dbc:seclume:...}. */
    public static final String DRIVER = "seclume";

    private static final Set<String> DATABASES =
            Set.of("postgresql", "postgres", "mysql", "mariadb", "sqlserver", "mssql", "oracle");

    /**
     * The options that have a place of their own: {@code options}, a raw query string
     * ({@code a=1&b=2}), may not set them - see {@link #checkedOptions}.
     */
    private static final List<String> PASSED_ON = List.of(
            "provider", "path", "env", "secret", "vault", "region", "key", "role", "audience",
            "tls", "sslmode", "tlsStack", "tlsRootCert", "tlsPin", "trustServerCertificate",
            "secret-tlsRootCert", "secret-tlsPin",
            "clientCert", "clientKey", "clientCertSubject", "applicationName", "connectTimeout",
            "socketTimeout", "rewriteBatchedInserts", "currentSchema", "encrypt", "tds",
            "nativeEncryption", "legacyVerifier11g", "service", "databaseName",
            "allowCleartextOverUnverifiedTls", "allowLegacyHashOverUnverifiedTls",
            "allowPublicKeyRetrieval", "options");

    /** What the secret providers read, besides what is above - ProviderTest keeps it in step. */
    private static final List<String> OF_PROVIDERS = List.of(
            "aad", "access-key-id", "account", "address", "algorithm", "alt-names", "auth-method",
            "auth-mount", "auth-role", "auth-role-id", "azure-client-id", "azure-resource",
            "azure-resource-group", "azure-subscription-id", "azure-vm-name", "azure-vmss-name",
            "ciphertext", "client-id", "command", "common-name", "container-relative-uri",
            "container-token-file", "container-uri", "context", "credentials", "db-user", "dpapi",
            "endpoint", "entropy", "env-file", "field", "file", "gcp-account", "gcp-audience",
            "ip-sans", "key-name", "key-version", "max-length", "name", "namespace", "pki-mount",
            "pki-role", "project", "renew-at", "request", "resource", "role-arn",
            "role-session-name", "scopes", "secret-id", "session-token", "socket", "spiffe-id",
            "sts-endpoint", "target", "threshold", "timeout-millis", "transit-mount", "ttl",
            "unix-socket", "vault-uri", "verify", "version", "web-identity-token-file");

    /** Ahead of the settings of a provider that another one, or a key, takes its secret from. */
    private static final List<String> PREFIXES = List.of("token-", "secret-id-", "jwt-", "key-",
            "cipher-", "aws-", "session-token-", "share-1-", "share-2-", "share-3-", "share-4-",
            "share-5-", "clientKey-", "clientCertVaultPki-", "clientCertPin-", "columnMasterKey-");

    /**
     * Every name the URL may hold. R2DBC hands a provider the options it asks for by name, and
     * no list of what is there: one that was not asked for - a limit on the size of a result,
     * the login methods the server may ask for - was dropped without a word.
     */
    static final Set<String> NAMES = names();

    private static Set<String> names() {
        Set<String> names = new java.util.LinkedHashSet<>(PASSED_ON);
        names.addAll(new java.util.TreeSet<>(space.seclume.internal.jdbc.DriverOptions.names()));
        List<String> settings = new java.util.ArrayList<>(List.of("provider", "path", "env", "key",
                "region", "audience", "service"));
        settings.addAll(OF_PROVIDERS);
        for (String setting : settings) {
            for (String spelt : List.of(setting, camel(setting))) {
                names.add(spelt);
                PREFIXES.forEach(prefix -> names.add(prefix + spelt));
            }
        }
        // These are R2DBC's own, and in the URL already.
        names.removeAll(Set.of("user", "password", "host", "port", "database"));
        return java.util.Collections.unmodifiableSet(names);
    }

    /** {@code key-name}, as application.properties spells it, is {@code keyName} in a URL. */
    private static String camel(String name) {
        StringBuilder camel = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c != '-') {
                camel.append(i > 0 && name.charAt(i - 1) == '-' ? Character.toUpperCase(c) : c);
            }
        }
        return camel.toString();
    }

    /** For the ServiceLoader. */
    public SeclumeConnectionFactoryProvider() {
    }

    @Override
    public ConnectionFactory create(ConnectionFactoryOptions options) {
        return SeclumeConnectionFactory.forUrl(jdbcUrl(options), protocol(options))
                .withTimeouts(duration(options, ConnectionFactoryOptions.LOCK_WAIT_TIMEOUT),
                        duration(options, ConnectionFactoryOptions.STATEMENT_TIMEOUT));
    }

    /** One of R2DBC's own options that say how long: a Duration, or its text in a URL. */
    private static java.time.Duration duration(ConnectionFactoryOptions options, Option<?> option) {
        Object value = options.getValue(option);
        if (value == null || value instanceof java.time.Duration) {
            return (java.time.Duration) value;
        }
        try {
            return java.time.Duration.parse(String.valueOf(value));
        } catch (java.time.format.DateTimeParseException e) {
            throw new IllegalArgumentException(option.name() + " is a duration like PT5S, not "
                    + value);
        }
    }

    /** The seclume JDBC URL the options describe. */
    static String jdbcUrl(ConnectionFactoryOptions options) {
        if (options.hasOption(ConnectionFactoryOptions.PASSWORD)) {
            throw new IllegalArgumentException("seclume takes no password option - it would be a "
                    + "String on the heap for as long as the factory lives. Name a secret "
                    + "provider instead, as with the JDBC driver: ?provider=file&path=/run/secrets/db, "
                    + "provider=env, provider=vault ...");
        }
        String protocol = protocol(options);
        String host = String.valueOf(options.getRequiredValue(ConnectionFactoryOptions.HOST));
        Object port = options.getValue(ConnectionFactoryOptions.PORT);
        Object database = options.getValue(ConnectionFactoryOptions.DATABASE);
        // Host, port and database go into the URL as they are - every other
        // option is encoded. A database of "tenant?user=postgres&x" was a
        // query of its own: the login name, and any option not set here,
        // came from whoever chose the database.
        if (!host.matches("[A-Za-z0-9._\\-:\\[\\],]+")) {
            throw new IllegalArgumentException("not a host (list): " + host);
        }
        if (port != null && !String.valueOf(port).matches("[0-9]{1,5}")) {
            throw new IllegalArgumentException("not a port: " + port);
        }
        if (database != null && !String.valueOf(database).matches("[^?&#/%\\s\\p{Cntrl}]*")) {
            throw new IllegalArgumentException("a database name holds none of ? & # / % or white space");
        }
        StringBuilder url = new StringBuilder("jdbc:seclume:")
                .append(jdbcName(protocol)).append("://").append(host);
        if (port != null) {
            url.append(':').append(port);
        }
        url.append('/');
        if (database != null) {
            url.append(database);
        }
        char separator = '?';
        Object user = options.getValue(ConnectionFactoryOptions.USER);
        if (user != null) {
            url.append(separator).append("user=").append(encode(user));
            separator = '&';
        }
        Object ssl = options.getValue(ConnectionFactoryOptions.SSL);
        if (Boolean.FALSE.equals(ssl) || "false".equals(String.valueOf(ssl))) {
            url.append(separator).append("tls=off");
            separator = '&';
        }
        for (String name : NAMES) {
            Object value = options.getValue(Option.valueOf(name));
            if (value == null) {
                continue;
            }
            if (name.equals("options")) {
                url.append(separator).append(checkedOptions(String.valueOf(value)));
            } else {
                url.append(separator).append(name).append('=').append(encode(value));
            }
            separator = '&';
        }
        return url.toString();
    }

    /**
     * The raw query of {@code options}, refused where it names an option
     * that has a place of its own or decides where a secret comes from or
     * whom the connection trusts. It was appended as it came, so it could set
     * provider, path or tls - whatever the PASSED_ON list encodes - from a
     * string meant for tuning.
     */
    static String checkedOptions(String query) {
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int equals = pair.indexOf('=');
            String key = java.net.URLDecoder.decode(equals < 0 ? pair : pair.substring(0, equals),
                    java.nio.charset.StandardCharsets.UTF_8);
            String normal = key.replace("-", "").toLowerCase(Locale.ROOT);
            boolean own = PASSED_ON.stream().anyMatch(name -> name.toLowerCase(Locale.ROOT)
                    .equals(normal));
            if (own || ofASecret(normal) || normal.startsWith("tls") || normal.startsWith("ssl")
                    || normal.startsWith("secrettls")
                    || normal.startsWith("vault") || normal.startsWith("client")
                    || java.util.Set.of("user", "password", "command", "verify", "url",
                            "containeruri", "stsendpoint").contains(normal)) {
                throw new IllegalArgumentException("options may not set " + key
                        + " - give it as an option of its own");
            }
            for (int i = 0; i < pair.length(); i++) {
                if (pair.charAt(i) < 0x20 || pair.charAt(i) == '#') {
                    throw new IllegalArgumentException("options holds a control character or #");
                }
            }
        }
        return query;
    }

    /**
     * Whether {@code normal} - lower case, no hyphens - is a setting of a secret provider:
     * {@code endpoint=} sent a signed request to whatever server the string named, and took the
     * password from its answer.
     */
    private static boolean ofASecret(String normal) {
        return OF_PROVIDERS.stream().anyMatch(name -> name.replace("-", "").equals(normal))
                || PREFIXES.stream().anyMatch(prefix -> normal.startsWith(
                        prefix.replace("-", "").toLowerCase(Locale.ROOT)));
    }

    @Override
    public boolean supports(ConnectionFactoryOptions options) {
        Object driver = options.getValue(ConnectionFactoryOptions.DRIVER);
        Object protocol = options.getValue(ConnectionFactoryOptions.PROTOCOL);
        return DRIVER.equals(driver) && protocol != null
                && DATABASES.contains(String.valueOf(protocol).toLowerCase(Locale.ROOT));
    }

    @Override
    public String getDriver() {
        return DRIVER;
    }

    private static String protocol(ConnectionFactoryOptions options) {
        String protocol = String.valueOf(options.getRequiredValue(ConnectionFactoryOptions.PROTOCOL))
                .toLowerCase(Locale.ROOT);
        if (!DATABASES.contains(protocol)) {
            throw new IllegalArgumentException("no seclume driver for '" + protocol + "' - one of "
                    + DATABASES);
        }
        return protocol;
    }

    /** The JDBC URL's name for the database. */
    private static String jdbcName(String protocol) {
        return switch (protocol) {
            case "postgres" -> "postgresql";
            case "mssql" -> "sqlserver";
            default -> protocol;
        };
    }

    private static String encode(Object value) {
        // CONNECT_TIMEOUT is a Duration to R2DBC; the driver reads milliseconds.
        Object plain = value instanceof java.time.Duration duration ? duration.toMillis() : value;
        return URLEncoder.encode(String.valueOf(plain), StandardCharsets.UTF_8);
    }
}
