package space.seclume.spring;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The configuration under {@code seclume}.
 *
 * <p>Here lies the trap this whole library revolves around: Spring binds
 * configuration as {@code String}. A {@code password} field would therefore be
 * a {@code String} in the {@code Environment} - on the heap for the lifetime of
 * the application, in every dump, in every Actuator endpoint.
 *
 * <p>There is therefore no password field here, only the <b>reference to the
 * source</b>. Whoever tries to set one anyway gets an abort with a reason at
 * startup - see {@link SeclumeAutoConfiguration}.
 *
 * <pre>
 * seclume:
 *   datasources:
 *     main:
 *       url: jdbc:seclume:postgresql://db:5432/app
 *       username: app
 *       secret:
 *         provider: file
 *         path: /run/secrets/db-password
 *       pool:
 *         maximum-pool-size: 20
 * </pre>
 */
@ConfigurationProperties("seclume")
public class SeclumeProperties {

    /** Which {@code DataSource} is the primary one when there are several. */
    private String primary = "main";

    private Map<String, DataSourceProperties> datasources = new LinkedHashMap<>();

    public String getPrimary() {
        return primary;
    }

    public void setPrimary(String primary) {
        this.primary = primary;
    }

    private ReadWriteSplitProperties readWriteSplit = new ReadWriteSplitProperties();

    /** {@code seclume.read-write-split.*} - see {@link space.seclume.pool.ReadWriteSplit}. */
    public ReadWriteSplitProperties getReadWriteSplit() {
        return readWriteSplit;
    }

    public void setReadWriteSplit(ReadWriteSplitProperties readWriteSplit) {
        this.readWriteSplit = readWriteSplit;
    }

    /**
     * Two of the data sources as one: read-only work to the replica, the rest
     * to the primary. When both are named, the application's DataSource -
     * the bean called {@code dataSource} - is the split.
     */
    public static class ReadWriteSplitProperties {

        /** The data source that takes writes, by its name under seclume.datasources. */
        private String primary;
        /** The one that takes read-only work. */
        private String replica;
        /** How long a read waits for the replica to catch up with a write; off when unset. */
        private java.time.Duration readYourWrites;

        public String getPrimary() {
            return primary;
        }

        public void setPrimary(String primary) {
            this.primary = primary;
        }

        public String getReplica() {
            return replica;
        }

        public void setReplica(String replica) {
            this.replica = replica;
        }

        public java.time.Duration getReadYourWrites() {
            return readYourWrites;
        }

        public void setReadYourWrites(java.time.Duration readYourWrites) {
            this.readYourWrites = readYourWrites;
        }
    }

    public Map<String, DataSourceProperties> getDatasources() {
        return datasources;
    }

    public void setDatasources(Map<String, DataSourceProperties> datasources) {
        this.datasources = datasources;
    }

    /** One data source: where to, as whom, where the secret comes from, how pooled. */
    public static class DataSourceProperties {

        private String url;
        private String username;
        private Secret secret = new Secret();
        private Pool pool = new Pool();

        public String getUrl() {
            return url;
        }

        public void setUrl(String url) {
            this.url = url;
        }

        public String getUsername() {
            return username;
        }

        public void setUsername(String username) {
            this.username = username;
        }

        public Secret getSecret() {
            return secret;
        }

        public void setSecret(Secret secret) {
            this.secret = secret;
        }

        public Pool getPool() {
            return pool;
        }

        public void setPool(Pool pool) {
            this.pool = pool;
        }
    }

    /**
     * Where the password comes from - not what it is.
     *
     * <p>Every field here is a reference: a file path, an entry name, a bean
     * name. None of them is a secret, none of them has to be protected, and
     * none of them does any harm when it shows up in a log.
     */
    public static class Secret {

        /**
         * {@code file}, {@code env-file}, {@code unix-socket}, {@code process},
         * {@code dpapi}, {@code credential-manager}, {@code bean} or
         * {@code integrated}.
         */
        private String provider;
        /** File or socket, depending on the provider. */
        private String path;
        /** Entry name for {@code env-file}. */
        private String key;
        /** Target name in the Windows Credential Manager. */
        private String target;
        /** Second factor for DPAPI. */
        private String entropy;
        /** Command for {@code process}, space separated. */
        private String command;
        /** Name of the {@code SecretProvider} bean for {@code provider: bean}. */
        private String bean;
        /** Upper bound in bytes; null means the provider's own default (256, or 8192 for tokens). */
        private Integer maxLength;
        /** Additional provider settings, including prefixed ones such as {@code key-provider}. */
        private Map<String, String> settings = new LinkedHashMap<>();

        public String getProvider() {
            return provider;
        }

        public void setProvider(String provider) {
            this.provider = provider;
        }

        public String getPath() {
            return path;
        }

        public void setPath(String path) {
            this.path = path;
        }

        public String getKey() {
            return key;
        }

        public void setKey(String key) {
            this.key = key;
        }

        public String getTarget() {
            return target;
        }

        public void setTarget(String target) {
            this.target = target;
        }

        public String getEntropy() {
            return entropy;
        }

        public void setEntropy(String entropy) {
            this.entropy = entropy;
        }

        public String getCommand() {
            return command;
        }

        public void setCommand(String command) {
            this.command = command;
        }

        public String getBean() {
            return bean;
        }

        public void setBean(String bean) {
            this.bean = bean;
        }

        public int getMaxLength() {
            return maxLength != null ? maxLength : 256;
        }

        public void setMaxLength(int maxLength) {
            this.maxLength = maxLength;
        }

        Integer configuredMaxLength() {
            return maxLength;
        }

        public Map<String, String> getSettings() {
            return settings;
        }

        public void setSettings(Map<String, String> settings) {
            this.settings = settings != null ? new LinkedHashMap<>(settings) : new LinkedHashMap<>();
        }
    }

    /** The pool settings; the defaults live in {@code PoolSettings}. */
    public static class Pool {

        private Integer maximumPoolSize;
        private Integer minimumIdle;
        private Duration connectionTimeout;
        private Duration idleTimeout;
        private Duration maxLifetime;
        /**
         * How long before a dynamic credential expires a connection is
         * retired. Only has an effect when the secret provider reports an
         * expiry at all - Vault's database engine does, a file does not.
         */
        private Duration credentialMargin;
        private Duration credentialSpread;
        private Duration shutdownTimeout;
        private Duration keepaliveTime;
        private Duration validationTimeout;
        private Duration validationBypassWindow;
        private Duration leakDetectionThreshold;
        /** Connections each lane may borrow at once - see {@code PoolLane}. */
        private java.util.Map<String, Integer> lanes = new java.util.LinkedHashMap<>();
        private Integer otherLaneLimit;
        private Boolean warmup;
        private Integer statementCacheSize;

        /** The most logins under way at once; 0 lets the pool find the number itself. */
        private Integer maximumConcurrentLogins;
        /**
         * How often to look whether the password changed at its source, and
         * rotate the pool if it did; unset or zero does not look.
         */
        private Duration secretWatchInterval;

        public Duration getSecretWatchInterval() {
            return secretWatchInterval;
        }

        public void setSecretWatchInterval(Duration secretWatchInterval) {
            this.secretWatchInterval = secretWatchInterval;
        }

        public Integer getMaximumPoolSize() {
            return maximumPoolSize;
        }

        /** How many prepared statements a connection keeps between borrows. */
        public Integer getMaximumConcurrentLogins() {
            return maximumConcurrentLogins;
        }

        public void setMaximumConcurrentLogins(Integer maximumConcurrentLogins) {
            this.maximumConcurrentLogins = maximumConcurrentLogins;
        }

        public Integer getStatementCacheSize() {
            return statementCacheSize;
        }

        public void setStatementCacheSize(Integer statementCacheSize) {
            this.statementCacheSize = statementCacheSize;
        }

        public void setMaximumPoolSize(Integer maximumPoolSize) {
            this.maximumPoolSize = maximumPoolSize;
        }

        public Integer getMinimumIdle() {
            return minimumIdle;
        }

        public void setMinimumIdle(Integer minimumIdle) {
            this.minimumIdle = minimumIdle;
        }

        public Duration getConnectionTimeout() {
            return connectionTimeout;
        }

        public void setConnectionTimeout(Duration connectionTimeout) {
            this.connectionTimeout = connectionTimeout;
        }

        public Duration getIdleTimeout() {
            return idleTimeout;
        }

        public void setIdleTimeout(Duration idleTimeout) {
            this.idleTimeout = idleTimeout;
        }

        public Duration getMaxLifetime() {
            return maxLifetime;
        }

        public void setMaxLifetime(Duration maxLifetime) {
            this.maxLifetime = maxLifetime;
        }

        /** @see #credentialMargin */
        public Duration getCredentialMargin() {
            return credentialMargin;
        }

        /** @see #credentialMargin */
        public void setCredentialMargin(Duration credentialMargin) {
            this.credentialMargin = credentialMargin;
        }

        /** How far apart the deadlines of connections opened together are spread. */
        public Duration getCredentialSpread() {
            return credentialSpread;
        }

        public void setCredentialSpread(Duration credentialSpread) {
            this.credentialSpread = credentialSpread;
        }

        /** How long closing the pool waits for borrowed connections; 10 s by default. */
        public Duration getShutdownTimeout() {
            return shutdownTimeout;
        }

        public void setShutdownTimeout(Duration shutdownTimeout) {
            this.shutdownTimeout = shutdownTimeout;
        }

        public Duration getKeepaliveTime() {
            return keepaliveTime;
        }

        public void setKeepaliveTime(Duration keepaliveTime) {
            this.keepaliveTime = keepaliveTime;
        }

        public Duration getValidationTimeout() {
            return validationTimeout;
        }

        public void setValidationTimeout(Duration validationTimeout) {
            this.validationTimeout = validationTimeout;
        }

        /**
         * How long a returned connection is trusted without being probed - a
         * probe is a round trip, and doing it on every handout is what makes a
         * pool slow. Zero means probe every time.
         */
        public Duration getValidationBypassWindow() {
            return validationBypassWindow;
        }

        public void setValidationBypassWindow(Duration validationBypassWindow) {
            this.validationBypassWindow = validationBypassWindow;
        }

        public Duration getLeakDetectionThreshold() {
            return leakDetectionThreshold;
        }

        public void setLeakDetectionThreshold(Duration leakDetectionThreshold) {
            this.leakDetectionThreshold = leakDetectionThreshold;
        }

        public java.util.Map<String, Integer> getLanes() {
            return lanes;
        }

        public void setLanes(java.util.Map<String, Integer> lanes) {
            this.lanes = lanes;
        }

        public Integer getOtherLaneLimit() {
            return otherLaneLimit;
        }

        public void setOtherLaneLimit(Integer otherLaneLimit) {
            this.otherLaneLimit = otherLaneLimit;
        }

        public Boolean getWarmup() {
            return warmup;
        }

        public void setWarmup(Boolean warmup) {
            this.warmup = warmup;
        }
    }
}
