package space.seclume.jfr;

import jdk.jfr.Category;
import jdk.jfr.Description;
import jdk.jfr.Event;
import jdk.jfr.Label;
import jdk.jfr.Name;
import jdk.jfr.StackTrace;
import jdk.jfr.Threshold;

/**
 * What seclume tells the Flight Recorder.
 *
 * <p>Production debugging with no runtime dependency at all: JFR is in the
 * JDK, it is off until somebody starts a recording, and when it is off an
 * event costs an {@code isEnabled()} that the JIT folds away. That fits this
 * project's no-dependencies stance exactly, which is why it is here rather
 * than a logging facade.
 *
 * <p><b>One rule governs every field below, and it has no exceptions.</b> No
 * parameter value and no SQL text. A statement appears as a
 * {@link space.seclume.QueryFingerprint} - the shape with the values taken
 * out - because a recording is written to a file, kept for weeks and passed
 * to whoever is debugging, which is a longer life and a wider audience than
 * anything else this library touches. A JFR event carrying raw SQL would be
 * a leak with a nice user interface.
 *
 * <p>What is deliberately not recorded, beyond the obvious: <b>the database
 * user</b>. It is not a secret, and it is not needed to diagnose anything
 * here - the connection is already identified by server and database - and in
 * a deployment where users are people it is personal data that nobody asked
 * to have in a profiling file.
 *
 * <p>Each class is nested rather than separate because they are one contract
 * read together, and because the rule above is easier to keep when every
 * field in the project's event vocabulary is on one screen.
 */
public final class SeclumeEvents {

    private static final String CATEGORY = "seclume";

    private SeclumeEvents() {
    }

    /** A physical connection being opened - the expensive one. */
    @Name("space.seclume.ConnectionOpen")
    @Label("Connection Open")
    @Category({CATEGORY, "Connection"})
    @Description("A physical database connection being established, including login")
    @StackTrace(false)
    public static final class ConnectionOpen extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public ConnectionOpen() {
        }

        @Label("Database Kind")
        public String kind;

        @Label("Server")
        @Description("Host and port dialled, never the user or the secret")
        public String server;

        @Label("Database")
        public String database;

        @Label("TLS")
        @Description("Protocol, cipher suite and which stack carried it; empty without TLS")
        public String tls;

        @Label("Succeeded")
        public boolean succeeded;
    }

    /**
     * A TLS handshake.
     *
     * <p>Separate from the connection it belongs to because it is the part
     * that is slow for reasons outside this process - a distant CA, an OCSP
     * lookup, a loaded server - and folding it into the connection time hides
     * exactly that.
     */
    @Name("space.seclume.TlsHandshake")
    @Label("TLS Handshake")
    @Category({CATEGORY, "Connection"})
    @Description("The TLS handshake of one connection")
    @StackTrace(false)
    public static final class TlsHandshake extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public TlsHandshake() {
        }

        @Label("Server")
        public String server;

        @Label("Stack")
        @Description("jsse or seclume")
        public String stack;

        @Label("Negotiated")
        @Description("Protocol and cipher suite")
        public String negotiated;
    }

    /**
     * The login, on its own.
     *
     * <p>Separate from the connection for the reason the handshake above is
     * separate, and it is not tidiness: <b>the three phases of an open fail
     * for different reasons and are slow for different reasons.</b> A connect
     * that takes a second is a route or a firewall; a handshake that takes a
     * second is a distant CA or an OCSP lookup; a login that takes a second is
     * the directory behind the database - LDAP, PAM, Kerberos, an AWS IAM
     * token - and none of the three is visible in the one number an operator
     * otherwise has.
     *
     * <p>The method is the server's own name for what it asked for:
     * {@code scram-sha-256}, {@code caching_sha2_password}, {@code ntlm},
     * {@code o5logon}. It says what was negotiated and nothing about what was
     * sent, which is the line this whole library draws - and it is worth being
     * explicit that the <b>absence</b> of a length here is deliberate. See
     * {@link space.seclume.Flight}, where the same question was answered the
     * same way for four protocols.
     */
    @Name("space.seclume.Authentication")
    @Label("Authentication")
    @Category({CATEGORY, "Connection"})
    @Description("The login exchange of one connection, without the connect or the handshake")
    @StackTrace(false)
    public static final class Authentication extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public Authentication() {
        }

        @Label("Kind")
        @Description("The database or protocol: postgresql, oracle, smtp, imap, pop3 ...")
        public String kind;

        @Label("Server")
        @Description("Host and port, never the user and never the secret")
        public String server;

        @Label("Method")
        @Description("What the server asked for, by its own name")
        public String method;

        @Label("Succeeded")
        public boolean succeeded;
    }

    /**
     * A client certificate that changed on disk, and whether it was taken up.
     *
     * <p>The failures are the reason this exists. A rotation that lands the
     * certificate before its key is refused by the pair check and the
     * previous identity keeps working - which is right, and which would be
     * invisible until the old certificate expired and every connection failed
     * at once. A recording that shows a string of refused reloads is the
     * warning, hours or days before that.
     *
     * <p>The path is where the certificate lives, which the configuration
     * already says and which is no secret. Nothing about the key is here.
     */
    @Name("space.seclume.CertificateReload")
    @Label("Certificate Reload")
    @Category({CATEGORY, "Connection"})
    @Description("A client certificate that changed on disk, taken up or refused")
    @StackTrace(false)
    public static final class CertificateReload extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public CertificateReload() {
        }

        @Label("Certificate")
        @Description("The file the certificate chain is read from")
        public String certificate;

        @Label("Succeeded")
        public boolean succeeded;

        @Label("Reason")
        @Description("Why a changed certificate was not taken up; empty when it was")
        public String reason;
    }

    /**
     * A signature made by a key that lives in a key management service -
     * Vault's transit engine, a cloud KMS - and the request that asked for it:
     * each TLS handshake that presents such a key costs one.
     *
     * <p>Its duration is the round trip, which is what a handshake now waits
     * for; a failure says why the service did not sign. The key is named as
     * the configuration names it; the hash sent and the signature that came
     * back are public and still not recorded.
     */
    @Name("space.seclume.RemoteSignature")
    @Label("Remote Signature")
    @Category({CATEGORY, "Connection"})
    @Description("A signature made by a key held in a key management service, or a failed request")
    @StackTrace(false)
    public static final class RemoteSignature extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public RemoteSignature() {
        }

        @Label("Key")
        @Description("The key as configured - service, name and version")
        public String key;

        @Label("Digest")
        @Description("SHA256, SHA384 or SHA512")
        public String digest;

        @Label("Succeeded")
        public boolean succeeded;

        @Label("Reason")
        @Description("Why it failed; empty when it did not")
        public String reason;
    }

    /**
     * A certificate a key manager obtained for a key of its own - from Vault's
     * PKI, say - or failed to: each issue and renewal.
     *
     * <p>A failed renewal is harmless until the certificate in hand expires,
     * and then every handshake fails at once; a recording with a string of
     * failures is the warning. The certificate is named as the configuration
     * names it, and by its end; nothing about the key is here.
     */
    @Name("space.seclume.CertificateRenewal")
    @Label("Certificate Renewal")
    @Category({CATEGORY, "Connection"})
    @Description("A certificate obtained for a key generated off the heap, or a failed attempt")
    @StackTrace(false)
    public static final class CertificateRenewal extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public CertificateRenewal() {
        }

        @Label("Certificate")
        @Description("The name it is configured under")
        public String certificate;

        @Label("Source")
        @Description("Where it comes from - the Vault path it is signed at")
        public String source;

        @Label("Succeeded")
        public boolean succeeded;

        @Label("Valid Until")
        @Description("When the certificate now in use ends")
        @jdk.jfr.Timestamp(jdk.jfr.Timestamp.MILLISECONDS_SINCE_EPOCH)
        public long notAfter;

        @Label("Reason")
        @Description("Why it failed; empty when it did not")
        public String reason;
    }

    /**
     * A secret that changed at its source and was taken up without a restart
     * - see {@code SecretWatch}.
     *
     * <p>The watch is named by what it is for - a data source, a key file -
     * which the configuration already says. Nothing about the secret is here.
     */
    @Name("space.seclume.SecretRotation")
    @Label("Secret Rotation")
    @Category({CATEGORY, "Secret"})
    @Description("A secret that changed at its source, and whether taking it up worked")
    @StackTrace(false)
    public static final class SecretRotation extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public SecretRotation() {
        }

        @Label("Watch")
        @Description("What the secret is for - a data source, a key")
        public String watch;

        @Label("Succeeded")
        public boolean succeeded;

        @Label("Reason")
        @Description("Why the new secret was not taken up; empty when it was")
        public String reason;
    }

    /**
     * A secret written into a request by seclume - a bearer token into an
     * HTTP header, a password into an LDAP bind, a session token into an AWS
     * request, an HMAC over a request for AWS or Azure.
     *
     * <p>An instant, not a duration: the time it takes is the request's. What
     * it carries is what an operator asks after an incident - which credential
     * went where, how often - and nothing that would help anybody else: the
     * kind of credential, never its value, its length or a hash of it.
     */
    @Name("space.seclume.SecretUse")
    @Label("Secret Use")
    @Category({CATEGORY, "Secret"})
    @Description("A secret written into a request from native memory")
    @StackTrace(false)
    public static final class SecretUse extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public SecretUse() {
        }

        @Label("Kind")
        @Description("Where: http, h2, aws, azure-storage, ldap, rabbitmq ...")
        public String kind;

        @Label("Target")
        @Description("Host and port the request went to")
        public String target;

        @Label("Mechanism")
        @Description("How: bearer, basic, api-key, sigv4, session-token, shared-key, simple-bind ...")
        public String mechanism;
    }

    /**
     * A protection that refused rather than let something weaker through:
     * {@code -Dseclume.strict=true} refusing a setting or {@code tlsStack=jsse},
     * a secret page that could not be locked or kept out of dumps under
     * {@code seclume.mlock.required}. The rule and the name of the setting,
     * never a value - a value could be anything an operator typed.
     */
    @Name("space.seclume.ProtectionRefused")
    @Label("Protection Refused")
    @Category({CATEGORY, "Secret"})
    @Description("A protection refused instead of letting something weaker through")
    @StackTrace(false)
    public static final class ProtectionRefused extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public ProtectionRefused() {
        }

        @Label("Rule")
        @Description("strict-setting, strict-tls or memory-lock")
        public String rule;

        @Label("Setting")
        @Description("The name of the setting refused, never its value")
        public String setting;
    }

    /**
     * A live connection handed out of a pool ({@code detach}) or taken into
     * one ({@code adopt}) - the seam a session moves through. Pool, direction
     * and whether it worked; nothing of the session.
     */
    @Name("space.seclume.PoolHandover")
    @Label("Pool Handover")
    @Category({CATEGORY, "Connection"})
    @Description("A live connection detached from or adopted into a pool")
    @StackTrace(false)
    public static final class PoolHandover extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public PoolHandover() {
        }

        @Label("Pool")
        public String pool;

        @Label("Direction")
        @Description("detach or adopt")
        public String direction;

        @Label("Succeeded")
        public boolean succeeded;
    }

    /**
     * A request that carried a credential placeholder this process never
     * handed out - refused. Not a typo: somebody guessing at, or replaying,
     * what seclume substitutes. Recorded every time, where the log only says
     * it at 1, 2, 4, 8 ...; the placeholder itself is not in it.
     */
    @Name("space.seclume.PlaceholderRefused")
    @Label("Placeholder Refused")
    @Category({CATEGORY, "Secret"})
    @Description("A request with a credential placeholder this process did not hand out")
    @StackTrace(false)
    public static final class PlaceholderRefused extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public PlaceholderRefused() {
        }

        @Label("Kind")
        @Description("Where: http, h2 ...")
        public String kind;

        @Label("Target")
        @Description("Host and port the request was meant for")
        public String target;

        @Label("Refused So Far")
        @Description("How many such requests this process has refused")
        public long refused;
    }

    /**
     * A signature made - or checked - with a key seclume holds: an opaque
     * OpenSSL key for TLS, SSH or a Google service account, an HMAC key for a
     * JWT or a webhook.
     */
    @Name("space.seclume.Signature")
    @Label("Signature")
    @Category({CATEGORY, "Secret"})
    @Description("A signature made or checked with a key held off the heap")
    @StackTrace(false)
    public static final class Signature extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public Signature() {
        }

        @Label("Algorithm")
        @Description("SHA256withECDSA, Ed25519, HS256 ...")
        public String algorithm;

        @Label("Operation")
        @Description("sign or verify")
        public String operation;

        @Label("Succeeded")
        @Description("For verify: whether the signature matched")
        public boolean succeeded;
    }

    /**
     * One statement shape run many times in a moment, on one thread.
     *
     * <p>No threshold annotation and no duration: this is not a slow event,
     * it is a <b>counted</b> one. The problem it names is the opposite of a
     * slow query - two hundred statements of a millisecond each, every one of
     * which looks perfectly healthy in the Query event above, and which
     * together are the reason a page takes a second. Nothing that looks at
     * statements one at a time can see it.
     */
    @Name("space.seclume.QueryStorm")
    @Label("Query Storm")
    @Category({CATEGORY, "Statement"})
    @Description("The same statement shape, run many times in a moment on one thread")
    @StackTrace(true)
    public static final class QueryStorm extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public QueryStorm() {
        }

        @Label("Database Kind")
        public String kind;

        @Label("Fingerprint")
        @Description("The statement with every literal and parameter replaced by a question mark")
        public String fingerprint;

        @Label("Executions")
        @Description("How many times this shape ran inside the window")
        public int executions;

        @Label("Window (ms)")
        public long windowMillis;
    }

    /**
     * A statement, named by its shape.
     *
     * <p>The threshold is what makes this a slow-query event by default: at
     * ten milliseconds an ordinary workload records almost nothing and a
     * problem records itself. Anybody who wants every statement lowers it in
     * the recording settings rather than in the code.
     */
    @Name("space.seclume.Query")
    @Label("Query")
    @Category({CATEGORY, "Statement"})
    @Description("A statement, identified by its fingerprint - never by its text")
    @Threshold("10 ms")
    @StackTrace(false)
    public static final class Query extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public Query() {
        }

        @Label("Database Kind")
        public String kind;

        @Label("Fingerprint")
        @Description("The statement with every literal and parameter replaced by a question mark")
        public String fingerprint;

        @Label("Fingerprint Id")
        @Description("A stable number for the same shape, for grouping")
        public long fingerprintId;

        @Label("Rows")
        public long rows;

        @Label("Failed")
        public boolean failed;
    }

    /**
     * A connection moving to another server of the list.
     *
     * <p><b>Timed, and the duration is the point.</b> What it measures is how
     * long that server took to not answer, which is the number an operator
     * asks about after a switchover: a list of three behind a connect timeout
     * of ten seconds can cost twenty before the connection that works, and
     * every one of those seconds is spent inside {@code getConnection} with
     * nothing to show for it. A refused connection costs a millisecond and a
     * silently dropped packet costs the whole timeout; they read identically
     * in a count and not at all alike here.
     */
    @Name("space.seclume.Failover")
    @Label("Failover")
    @Category({CATEGORY, "Connection"})
    @Description("A server of the host list could not be reached and the next was tried")
    @StackTrace(false)
    public static final class Failover extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public Failover() {
        }

        @Label("From")
        public String from;

        @Label("To")
        public String to;

        @Label("Reason")
        @Description("The failure that caused it - a message, never a credential")
        public String reason;

        @Label("Attempt")
        @Description("Which server of the list this was, counting from one")
        public int attempt;
    }

    /**
     * A credential being fetched or replaced.
     *
     * <p>Records that it happened and how long it took. Nothing about what it
     * was: not the secret, not its length, not a hash of it. The provider's
     * kind is configuration and is the only part worth having.
     */
    @Name("space.seclume.CredentialRotation")
    @Label("Credential Rotation")
    @Category({CATEGORY, "Secret"})
    @Description("A secret provider producing a credential")
    @StackTrace(false)
    public static final class CredentialRotation extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public CredentialRotation() {
        }

        @Label("Provider")
        @Description("The kind of provider, such as file or vault")
        public String provider;

        @Label("Expires In Seconds")
        @Description("How long the credential is valid, or -1 when it does not expire")
        public long expiresInSeconds;

        @Label("Succeeded")
        public boolean succeeded;
    }

    /** Whether a server-side plan was reused. */
    @Name("space.seclume.StatementCache")
    @Label("Statement Cache")
    @Category({CATEGORY, "Statement"})
    @Description("A lookup in the server-side statement cache")
    @StackTrace(false)
    public static final class StatementCache extends Event {

        /** Public and explicit because the Flight Recorder instantiates it. */
        public StatementCache() {
        }

        @Label("Fingerprint")
        public String fingerprint;

        @Label("Hit")
        public boolean hit;
    }
}
