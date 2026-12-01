package space.seclume.spring;

import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;

import space.seclume.Secured;
import space.seclume.ServerCapacity;
import space.seclume.Version;
import space.seclume.pool.PoolStatistics;
import space.seclume.pool.SeclumePool;

/**
 * {@code /actuator/seclume}: for every data source, how it is secured - the
 * question an audit asks and the application usually cannot answer.
 *
 * <p>Per pool: how the login proved itself, which TLS and which stack carries
 * it, which certificate the server showed and when it expires, how many
 * connections the server allows and has, and the pool's own numbers. What is
 * never here: a password, a host's credentials, a statement. The certificate
 * appears by subject, issuer and expiry - public facts, and the expiry is the
 * one that ends in an outage when nobody looks.
 *
 * <p>And the application's own certificates that seclume-keys keeps current -
 * from Vault's PKI, or reloaded from disk - with their validity, next renewal,
 * last failure and a grade of their own.
 *
 * <p>Exposed like every endpoint: {@code management.endpoints.web.exposure.include=seclume}.
 */
@Endpoint(id = "seclume")
public final class SeclumeEndpoint {

    private final List<SeclumePool> pools;

    /**
     * How long what a connection told about itself - login, TLS, the
     * server's certificate and capacity - is shown again without asking: a
     * dashboard polling the endpoint every second took a connection from each
     * pool every second, away from the application. The pool's own numbers
     * are always current.
     */
    static final java.time.Duration FACTS_FOR = java.time.Duration.ofSeconds(10);

    private record Facts(long until, Map<String, Object> shown) {
    }

    private final Map<SeclumePool, Facts> facts = new java.util.concurrent.ConcurrentHashMap<>();

    public SeclumeEndpoint(List<SeclumePool> pools) {
        this.pools = List.copyOf(pools);
    }

    @ReadOperation
    public Map<String, Object> report() {
        Map<String, Object> report = new LinkedHashMap<>();
        report.put("version", Version.current());
        Map<String, Object> sources = new LinkedHashMap<>();
        for (SeclumePool pool : pools) {
            PoolStatistics statistics = pool.statistics();
            sources.put(statistics.name(), describe(pool, statistics));
        }
        report.put("dataSources", sources);
        // What weakens the defaults - the start-up line's list, here too, where
        // a dashboard or a check asks rather than a log being read.
        List<String> weakened = SeclumeWeakenedSettingsAutoConfiguration.found();
        if (weakened != null) {
            report.put("weakenedSettings", weakened);
        }
        // What the JVM's start-up lets others read or run (ProcessExposure), checked now.
        List<Map<String, String>> exposure = new java.util.ArrayList<>();
        for (space.seclume.ProcessExposure.Finding finding : space.seclume.ProcessExposure.check()) {
            Map<String, String> shown = new LinkedHashMap<>();
            shown.put("id", finding.id());
            shown.put("severity", finding.severity().name());
            shown.put("what", finding.what());
            shown.put("fix", finding.fix());
            exposure.add(shown);
        }
        report.put("processExposure", exposure);
        if (KeyCertificates.PRESENT) {
            report.put("certificates", KeyCertificates.describe(java.time.Instant.now()));
        }
        return report;
    }

    private Map<String, Object> describe(SeclumePool pool, PoolStatistics statistics) {
        Map<String, Object> source = new LinkedHashMap<>();
        Map<String, Object> numbers = new LinkedHashMap<>();
        numbers.put("active", statistics.active());
        numbers.put("idle", statistics.idle());
        numbers.put("total", statistics.total());
        numbers.put("waiting", statistics.waiting());
        source.put("pool", numbers);
        Facts known = facts.get(pool);
        if (known != null && !space.seclume.internal.Deadlines.passed(known.until())) {
            source.putAll(known.shown());
            return source;
        }
        Map<String, Object> asked = ask(pool, statistics);
        if (!asked.containsKey("error")) {
            facts.put(pool, new Facts(space.seclume.internal.Deadlines.after(FACTS_FOR),
                    java.util.Collections.unmodifiableMap(asked)));
        }
        source.putAll(asked);
        return source;
    }

    /** What a connection of {@code pool} says about itself - one borrowed for it. */
    private static Map<String, Object> ask(SeclumePool pool, PoolStatistics statistics) {
        Map<String, Object> source = new LinkedHashMap<>();
        try (Connection connection = pool.getConnection()) {
            Secured secured = Secured.of(connection);
            source.put("authentication", secured.authenticationMethod());
            String tls = secured.tlsDescription();
            source.put("tls", tls == null ? "none - the connection is in the clear" : tls);
            X509Certificate certificate = secured.serverCertificate();
            source.put("assessment", SeclumeAssessment.of(secured.authenticationMethod(), tls,
                    secured.serverAuthenticated(),
                    certificate == null ? null : certificate.getNotAfter().toInstant(), statistics, pool.settings().getMaximumPoolSize(),
                    pool.resetsRefused(), java.time.Instant.now()).asMap());
            if (certificate != null) {
                Map<String, Object> shown = new LinkedHashMap<>();
                shown.put("subject", certificate.getSubjectX500Principal().getName());
                shown.put("issuer", certificate.getIssuerX500Principal().getName());
                shown.put("expires", certificate.getNotAfter().toInstant().toString());
                source.put("serverCertificate", shown);
            }
            if (connection.isWrapperFor(ServerCapacity.class)) {
                ServerCapacity.Capacity capacity =
                        connection.unwrap(ServerCapacity.class).capacity();
                Map<String, Object> server = new LinkedHashMap<>();
                server.put("allowed", capacity.allowed() < 0 ? "not visible" : capacity.allowed());
                server.put("inUse", capacity.inUse() < 0 ? "not visible" : capacity.inUse());
                source.put("serverCapacity", server);
            }
        } catch (SQLException | RuntimeException e) {
            source.put("error", e instanceof SQLException sql ? SeclumePoolHealth.outward(sql)
                    : e.getClass().getSimpleName());
        }
        return source;
    }
}
