package space.seclume.jfr;

import space.seclume.QueryFingerprint;

/**
 * The three lines a driver writes to record something, in one place.
 *
 * <p>JFR's own idiom is begin, end, {@code shouldCommit}, fill, commit - five
 * steps that have to be in the right order and that are easy to get subtly
 * wrong, most commonly by computing the fields before asking whether anybody
 * wants them. Here the expensive part is the fingerprint, and computing one
 * for every statement when no recording is running would make an observability
 * feature into a cost.
 *
 * <p>So each pair below is: ask for a handle, which is {@code null} when the
 * event is off, and hand it back when the work is done. A {@code null} handle
 * makes every method here do nothing, which is what lets a call site be two
 * lines with no {@code if} around them.
 *
 * <p>Nothing in this class ever sees a parameter value. It is given the SQL
 * text and turns it into a fingerprint itself, deliberately: a call site that
 * could pass something else eventually will.
 */
public final class Observed {

    private Observed() {
    }

    // ---- statements --------------------------------------------------------

    /**
     * Who wants to be told about every statement, or {@code null}.
     *
     * <p>One listener, not a list. A second would be a plugin system, and a
     * plugin system on the statement path is a cost every application pays so
     * that one of them can have two tracers.
     */
    private static volatile StatementListener listener;

    /**
     * Installs the listener, or removes it with {@code null}.
     *
     * <p>Deliberately a static: a driver is reached through
     * {@code DriverManager} and a URL, so there is no object an application
     * could hand this to. Whoever installs one owns it for the process - see
     * {@link StatementListener} for why this exists at all when the events
     * already do.
     */
    public static void listen(StatementListener wanted) {
        listener = wanted;
    }

    /** Whether anything is listening - for a caller that wants to know. */
    public static boolean isListening() {
        return listener != null;
    }

    /**
     * One statement in flight: the recording's handle, the listener's, or
     * both.
     *
     * <p>Both halves are nullable and usually both are absent, which is why
     * {@link #beginQuery()} hands back {@code null} in that case rather than
     * an empty object - the common path allocates nothing.
     */
    public static final class Statement {

        private final SeclumeEvents.Query event;
        private final StatementListener.Span span;

        private Statement(SeclumeEvents.Query event, StatementListener.Span span) {
            this.event = event;
            this.span = span;
        }
    }

    /**
     * A handle, or {@code null} when nobody is recording and nobody is
     * listening - which is what almost every call finds.
     *
     * <p>The kind is wanted here rather than only at the end because a
     * listener opens a span now and a span is named when it opens. The
     * recording needs it at the end, so the drivers pass it twice; the
     * alternative was handing a listener a span it could not name.
     */
    public static Statement beginQuery(String kind) {
        StatementListener watching = listener;
        SeclumeEvents.Query event = new SeclumeEvents.Query();
        boolean recording = event.isEnabled();
        if (!recording && watching == null) {
            return null;
        }
        if (recording) {
            event.begin();
        }
        return new Statement(recording ? event : null,
                watching == null ? null : watching.begin(kind));
    }

    /**
     * Ends the statement and records it if it was slow enough to matter.
     *
     * @param sql the statement text. It does not leave this method: only the
     *            fingerprint is written, and only when the event will
     *            actually be committed
     */
    public static void endQuery(Statement statement, String kind, String sql,
            QueryFingerprint.Dialect dialect, long rows, boolean failed) {
        if (statement == null) {
            return;
        }
        SeclumeEvents.Query event = statement.event;
        // The recording asks first, because it is the one with a threshold:
        // an ordinary statement is under it and costs nothing more than the
        // end() above.
        boolean commits = false;
        if (event != null) {
            event.end();
            commits = event.shouldCommit();
        }
        if (!commits && statement.span == null) {
            // Under the threshold and nobody listening. The fingerprint is
            // never computed for the overwhelming majority of statements,
            // which is the point of asking here rather than earlier.
            return;
        }
        // Computed once for both. A listener sees every statement, so with one
        // installed this is no longer the rare path - which is the cost of
        // tracing and is the caller's decision, not this method's.
        String fingerprint = QueryFingerprint.of(sql, dialect);
        if (commits) {
            event.kind = kind;
            event.fingerprint = fingerprint;
            event.fingerprintId = QueryFingerprint.idOf(sql, dialect);
            event.rows = rows;
            event.failed = failed;
            event.commit();
        }
        if (statement.span != null) {
            try {
                statement.span.end(fingerprint, rows, failed);
            } catch (RuntimeException ignored) {
                // The statement has already run. A tracer cannot change its
                // outcome or replace the driver's exception.
            }
        }
    }

    /** Whether anybody records {@link #statementCache}: the fingerprint is worth working out. */
    public static boolean recordsStatementCache() {
        return new SeclumeEvents.StatementCache().isEnabled();
    }

    /** The same, by the fingerprint of the statement. */
    public static void statementCache(String fingerprint, boolean hit) {
        SeclumeEvents.StatementCache event = new SeclumeEvents.StatementCache();
        event.fingerprint = fingerprint;
        event.hit = hit;
        event.commit();
    }

    /** A server-side plan looked up; cheap enough to record every time. */
    public static void statementCache(String sql, QueryFingerprint.Dialect dialect, boolean hit) {
        SeclumeEvents.StatementCache event = new SeclumeEvents.StatementCache();
        if (!event.isEnabled()) {
            return;
        }
        event.fingerprint = QueryFingerprint.of(sql, dialect);
        event.hit = hit;
        event.commit();
    }

    // ---- connections -------------------------------------------------------

    public static SeclumeEvents.ConnectionOpen beginConnect() {
        SeclumeEvents.ConnectionOpen event = new SeclumeEvents.ConnectionOpen();
        if (!event.isEnabled()) {
            return null;
        }
        event.begin();
        return event;
    }

    /**
     * @param tls what the connection negotiated, or {@code null} without
     *            encryption - written as an empty string, because a missing
     *            value and "no TLS" read the same in a recording and only one
     *            of them is true
     */
    public static void endConnect(SeclumeEvents.ConnectionOpen event, String kind, String server,
            String database, String tls, boolean succeeded) {
        if (event == null) {
            return;
        }
        event.end();
        if (!event.shouldCommit()) {
            return;
        }
        event.kind = kind;
        event.server = server;
        event.database = database;
        event.tls = tls == null ? "" : tls;
        event.succeeded = succeeded;
        event.commit();
    }

    /** A handle around the login alone, or {@code null} when nobody records. */
    public static SeclumeEvents.Authentication beginLogin() {
        SeclumeEvents.Authentication event = new SeclumeEvents.Authentication();
        if (!event.isEnabled()) {
            return null;
        }
        event.begin();
        return event;
    }

    /**
     * @param method what the server asked for, by its own name - and never
     *               anything derived from what was sent back
     */
    public static void endLogin(SeclumeEvents.Authentication event, String kind, String server,
            String method, boolean succeeded) {
        if (event == null) {
            return;
        }
        event.end();
        if (!event.shouldCommit()) {
            return;
        }
        event.kind = kind;
        event.server = server;
        event.method = method == null ? "" : method;
        event.succeeded = succeeded;
        event.commit();
    }

    public static SeclumeEvents.CertificateReload beginCertificateReload() {
        SeclumeEvents.CertificateReload event = new SeclumeEvents.CertificateReload();
        if (!event.isEnabled()) {
            return null;
        }
        event.begin();
        return event;
    }

    public static void endCertificateReload(SeclumeEvents.CertificateReload event,
            String certificate, boolean succeeded, String reason) {
        if (event == null) {
            return;
        }
        event.end();
        if (!event.shouldCommit()) {
            return;
        }
        event.certificate = certificate;
        event.succeeded = succeeded;
        event.reason = reason == null ? "" : reason;
        event.commit();
    }

    public static SeclumeEvents.RemoteSignature beginRemoteSignature() {
        SeclumeEvents.RemoteSignature event = new SeclumeEvents.RemoteSignature();
        if (!event.isEnabled()) {
            return null;
        }
        event.begin();
        return event;
    }

    public static void endRemoteSignature(SeclumeEvents.RemoteSignature event, String key,
            String digest, boolean succeeded, String reason) {
        if (event == null) {
            return;
        }
        event.end();
        if (!event.shouldCommit()) {
            return;
        }
        event.key = key;
        event.digest = digest;
        event.succeeded = succeeded;
        event.reason = reason == null ? "" : reason;
        event.commit();
    }

    public static SeclumeEvents.CertificateRenewal beginCertificateRenewal() {
        SeclumeEvents.CertificateRenewal event = new SeclumeEvents.CertificateRenewal();
        if (!event.isEnabled()) {
            return null;
        }
        event.begin();
        return event;
    }

    /**
     * @param notAfter when the certificate in use ends, in milliseconds since
     *                 the epoch - the new one, or the old one after a failure
     */
    public static void endCertificateRenewal(SeclumeEvents.CertificateRenewal event,
            String certificate, String source, boolean succeeded, long notAfter,
            String reason) {
        if (event == null) {
            return;
        }
        event.end();
        if (!event.shouldCommit()) {
            return;
        }
        event.certificate = certificate;
        event.source = source;
        event.succeeded = succeeded;
        event.notAfter = notAfter;
        event.reason = reason == null ? "" : reason;
        event.commit();
    }

    public static SeclumeEvents.SecretRotation beginSecretRotation() {
        SeclumeEvents.SecretRotation event = new SeclumeEvents.SecretRotation();
        if (!event.isEnabled()) {
            return null;
        }
        event.begin();
        return event;
    }

    public static void endSecretRotation(SeclumeEvents.SecretRotation event, String watch,
            boolean succeeded, String reason) {
        if (event == null) {
            return;
        }
        event.end();
        if (!event.shouldCommit()) {
            return;
        }
        event.watch = watch;
        event.succeeded = succeeded;
        event.reason = reason == null ? "" : reason;
        event.commit();
    }

    /** A secret written into a request: one line at the call site, nothing when nobody records. */
    public static void secretUse(String kind, String target, String mechanism) {
        SeclumeEvents.SecretUse event = new SeclumeEvents.SecretUse();
        if (!event.shouldCommit()) {
            return;
        }
        event.kind = kind;
        event.target = target == null ? "" : target;
        event.mechanism = mechanism;
        event.commit();
    }

    /** A protection that refused - see SeclumeEvents.ProtectionRefused. */
    public static void protectionRefused(String rule, String setting) {
        SeclumeEvents.ProtectionRefused event = new SeclumeEvents.ProtectionRefused();
        if (!event.shouldCommit()) {
            return;
        }
        event.rule = rule;
        event.setting = setting == null ? "" : setting;
        event.commit();
    }

    /** A connection detached from or adopted into a pool - see SeclumeEvents.PoolHandover. */
    public static void poolHandover(String pool, String direction, boolean succeeded) {
        SeclumeEvents.PoolHandover event = new SeclumeEvents.PoolHandover();
        if (!event.shouldCommit()) {
            return;
        }
        event.pool = pool == null ? "" : pool;
        event.direction = direction;
        event.succeeded = succeeded;
        event.commit();
    }

    /** A placeholder nobody here handed out, refused - see SeclumeEvents.PlaceholderRefused. */
    public static void placeholderRefused(String kind, String target, long refused) {
        SeclumeEvents.PlaceholderRefused event = new SeclumeEvents.PlaceholderRefused();
        if (!event.shouldCommit()) {
            return;
        }
        event.kind = kind;
        event.target = target == null ? "" : target;
        event.refused = refused;
        event.commit();
    }

    public static SeclumeEvents.Signature beginSignature() {
        SeclumeEvents.Signature event = new SeclumeEvents.Signature();
        if (!event.isEnabled()) {
            return null;
        }
        event.begin();
        return event;
    }

    public static void endSignature(SeclumeEvents.Signature event, String algorithm,
            String operation, boolean succeeded) {
        if (event == null) {
            return;
        }
        event.end();
        if (!event.shouldCommit()) {
            return;
        }
        event.algorithm = algorithm;
        event.operation = operation;
        event.succeeded = succeeded;
        event.commit();
    }

    public static SeclumeEvents.TlsHandshake beginHandshake() {
        SeclumeEvents.TlsHandshake event = new SeclumeEvents.TlsHandshake();
        if (!event.isEnabled()) {
            return null;
        }
        event.begin();
        return event;
    }

    public static void endHandshake(SeclumeEvents.TlsHandshake event, String server,
            String stack, String negotiated) {
        if (event == null) {
            return;
        }
        event.end();
        if (!event.shouldCommit()) {
            return;
        }
        event.server = server;
        event.stack = stack;
        event.negotiated = negotiated == null ? "" : negotiated;
        event.commit();
    }

    /**
     * Begun before a server of the list is tried, ended only if it fails.
     *
     * <p>A handle is taken on every attempt and committed on none of the ones
     * that work - an attempt that succeeds is not a failover and has an event
     * of its own already. Begun rather than measured afterwards because the
     * fact worth having is how long the server took to not answer.
     */
    public static SeclumeEvents.Failover beginAttempt() {
        SeclumeEvents.Failover event = new SeclumeEvents.Failover();
        if (!event.isEnabled()) {
            return null;
        }
        event.begin();
        return event;
    }

    /**
     * The 0.9.0 form, without the time it took: kept so that code built
     * against 0.9.0 still links. Records an event of no duration.
     */
    public static void failover(String from, String to, String reason) {
        failover(beginAttempt(), from, to, reason, 0);
    }

    /** A host of the list was unreachable and the next one was tried. */
    public static void failover(SeclumeEvents.Failover event, String from, String to,
            String reason, int attempt) {
        if (event == null) {
            return;
        }
        event.end();
        if (!event.shouldCommit()) {
            return;
        }
        event.from = from;
        event.to = to;
        event.reason = reason;
        event.attempt = attempt;
        event.commit();
    }

    // ---- the secret --------------------------------------------------------

    public static SeclumeEvents.CredentialRotation beginCredential() {
        SeclumeEvents.CredentialRotation event = new SeclumeEvents.CredentialRotation();
        if (!event.isEnabled()) {
            return null;
        }
        event.begin();
        return event;
    }

    /**
     * @param expiresInSeconds how long the credential lasts, or -1 when it
     *                         does not expire. Never anything derived from
     *                         the credential itself - not its length, not a
     *                         hash
     */
    public static void endCredential(SeclumeEvents.CredentialRotation event, String provider,
            long expiresInSeconds, boolean succeeded) {
        if (event == null) {
            return;
        }
        event.end();
        if (!event.shouldCommit()) {
            return;
        }
        event.provider = provider;
        event.expiresInSeconds = expiresInSeconds;
        event.succeeded = succeeded;
        event.commit();
    }
}
