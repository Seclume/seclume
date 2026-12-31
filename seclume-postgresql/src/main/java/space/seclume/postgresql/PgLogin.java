package space.seclume.postgresql;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.sql.SQLNonTransientConnectionException;
import java.util.ArrayList;
import java.util.List;

import space.seclume.postgresql.PgSession.Settings;
import space.seclume.postgresql.auth.Md5Password;
import space.seclume.postgresql.auth.ScramSha256;
import space.seclume.postgresql.wire.PgChannel;
import space.seclume.internal.WireBuffer;
import space.seclume.internal.jdbc.TlsMode;
import space.seclume.secret.NoSecretProvider;
import space.seclume.secret.SecretScope;

/**
 * The login of a {@link PgSession}: the switch to TLS, the startup message and
 * whichever authentication the server demands, up to the first ReadyForQuery.
 *
 * <p>The password is fetched here, into a {@link SecretScope} that is wiped when
 * the exchange is over; the session never sees it. This object ends with the
 * login; what it learnt - the method, the channel binding - the session takes.
 * A session taken over with {@link PgSession#resume} never has one.
 */
final class PgLogin {

    /** PostgreSQL 18's OAuth login (SASL, RFC 7628). */
    private static final String OAUTHBEARER = "OAUTHBEARER";
    private static final String BEARER_PREFIX = "n,,auth=Bearer ";

    private final PgSession session;
    private final PgChannel channel;

    /** Which login method the server demanded. */
    private String authenticationMethod = "trust";

    /** The user this login went out as: the URL's, or a dynamic secret's own (Vault). */
    private String loginUser;

    private ScramSha256.Binding channelBinding = ScramSha256.Binding.NOT_POSSIBLE;

    PgLogin(PgSession session, PgChannel channel) {
        this.session = session;
        this.channel = channel;
    }

    /** Which login method the server demanded, {@code trust} as long as it has not. */
    String authenticationMethod() {
        return authenticationMethod;
    }

    /** What the login said about channel binding. */
    ScramSha256.Binding channelBinding() {
        return channelBinding;
    }

    /**
     * Asks for TLS before anything else happens on the connection.
     *
     * <p>The order is not ours to choose: the login has to travel inside TLS,
     * so the switch happens before the startup message and after nothing.
     */
    static void negotiateTls(PgChannel channel, Settings settings) throws SQLException {
        TlsMode mode = settings.tls();
        if (mode == TlsMode.OFF) {
            return;
        }
        try {
            if (settings.directTls()) {
                // PostgreSQL 17's direct TLS: the handshake at once, no
                // SSLRequest before it and no round trip for its answer. The
                // server tells TLS for it from plain text by the ClientHello
                // and insists on ALPN "postgresql", so nothing else speaking
                // TLS on the port can be mistaken for it.
                channel.startTls(settings.host(), settings.port(), mode.verifies(),
                        settings.tlsStack(), settings.identity(), "postgresql");
                return;
            }
            if (!channel.requestTls()) {
                if (mode.demands()) {
                    throw new SQLNonTransientConnectionException(
                            "the server at " + settings.host() + ":" + settings.port()
                            + " does not offer TLS, and tls=" + mode.name().toLowerCase()
                            + " was asked for", "08001");
                }
                return;
            }
            channel.startTls(settings.host(), settings.port(), mode.verifies(),
                    settings.tlsStack(), settings.identity());
        } catch (IOException | WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException(
                    "TLS to " + settings.host() + ":" + settings.port() + " failed: "
                    + e.getMessage(), "08001", e);
        }
    }

    /** The startup message, the login the server asks for, and what it says until it is ready. */
    void startup(Settings settings) throws SQLException {
        // The server does not send the database back among its parameters, so
        // it is kept here - getCatalog() has to answer with something, and
        // guessing from the URL in the JDBC layer would be a second source of
        // truth for the same fact.
        session.database(settings.database());
        try {
            WireBuffer out = channel.beginUntagged();
            out.putInt(PgProtocol.VERSION_3);
            loginUser = space.seclume.secret.DynamicUser.loginUser(settings.user(),
                    settings.secret());
            out.putCString("user").putCString(PgSession.startupValue("user", loginUser));
            out.putCString("database").putCString(PgSession.startupValue("database", settings.database()));
            out.putCString("application_name").putCString(PgSession.startupValue("applicationName", settings.applicationName()));
            out.putCString("client_encoding").putCString("UTF8");
            // Dates in ISO, whatever the role or database default: getString
            // passes the server's text on, and pgjdbc asks for ISO the same
            // way. Held to it below - see handleAsynchronous.
            out.putCString("DateStyle").putCString("ISO");
            if (settings.currentSchema() != null && !settings.currentSchema().isBlank()) {
                // pgjdbc's currentSchema, sent as it sends it: the search path
                // from the first statement on, and - being a startup value -
                // still the session's default after a pool's RESET ALL.
                out.putCString("search_path").putCString(
                        PgSession.startupValue("currentSchema", settings.currentSchema()));
            }
            if (settings.options() != null && !settings.options().isBlank()) {
                // pgjdbc's options: -c name=value settings, applied by the
                // server as the session's own defaults - a pool's RESET ALL
                // keeps them. Sent before seclume's own values below, which
                // the server applies after the options and which so stay as
                // the driver reads the session.
                out.putCString("options").putCString(PgSession.startupValue("options", settings.options()));
            }
            if (settings.replication()) {
                // A walsender for logical replication of this database: simple
                // queries and the replication commands - see PgReplicationStream.
                out.putCString("replication").putCString("database");
            }
            // The JVM's zone, as pgjdbc sends it: ::date, date_trunc and
            // timestamptz text then agree with the vendor driver.
            out.putCString("TimeZone").putCString(PgSession.sessionTimeZone());
            // Every digit of a float in text: before PostgreSQL 12 the default
            // was 15 significant digits, so 1.0/3 came back as
            // 0.333333333333333 in text and as 0.3333333333333333 in binary.
            // 3 is what pgjdbc sends; from 12 on any positive value means the
            // shortest exact form, which is the default there anyway.
            out.putCString("extra_float_digits").putCString("3");
            out.putByte((byte) 0);
            channel.end();
            channel.flush();

            authenticate(settings);
            waitForReady();
        } catch (IOException | WireBuffer.Truncated e) {
            // 08001: the connection was being established, not lost in the
            // middle of work. Without a SQLState this failure is invisible to
            // everything that reacts to one - a host list would not move on to
            // the next server, which is exactly what a failed startup should
            // cause it to do.
            channel.close();
            throw new SQLNonTransientConnectionException(
                    "the connection failed during startup: " + e.getMessage(), "08001", e);
        }
    }

    /**
     * Runs the login, whichever method the server demands.
     *
     * <p>The {@link SecretScope} wraps the whole procedure: several methods
     * only need the password in the second step, and every reload would be a
     * second reach into the secret source.
     */
    private void authenticate(Settings settings) throws IOException, SQLException {
        try {
            authenticating(settings);
        } catch (IllegalStateException refused) {
            // Every refusal SCRAM can raise - a server nonce that is not ours,
            // an implausible iteration count, a server signature that does not
            // verify - used to leave here as an IllegalStateException, out of
            // a method whose signature promises SQLException. That is the
            // wrong shape for any failure and the wrong shape twice over for
            // this one: "the server could not prove that it knows the
            // password" is not a mishap, it is the driver saying the far end
            // may not be the database. An application catches SQLException;
            // what went past it here was the one exception it most needed to
            // see. Found by the login fuzz corpus on 23.09.2026.
            throw new java.sql.SQLInvalidAuthorizationSpecException(
                    "the authentication exchange was refused: " + refused.getMessage(),
                    "28000", refused);
        }
    }

    /**
     * The login, from the startup message to AuthenticationOk. The login ends
     * at AuthenticationOk and nowhere else - every check hangs on it: the
     * SCRAM server signature, requireAuth, GSSAPI's mutual authentication. A
     * second way out - a ReadyForQuery or an error read as the end - is a way
     * round all of them, and was one (audit, finding 8).
     */
    private void authenticating(Settings settings) throws IOException, SQLException {
        space.seclume.internal.Gssapi.Context gss = null;
        try (SecretScope secret = SecretScope.fromProvider(settings.secret());
             ScramSha256 scram = new ScramSha256()) {
            boolean scramStarted = false;
            boolean scramAnswered = false;       // client-final is out: only then can the server prove itself
            boolean scramServerProved = false;
            boolean oauthRefused = false;
            boolean oauthStarted = false;
            boolean asked = false;
            // Set once the password itself went out: what the server says after
            // that may repeat it - "password authentication failed for ..." -
            // and is masked in native memory before any of it becomes text.
            boolean passwordSent = false;
            while (true) {
                byte tag = channel.nextMessage();
                WireBuffer in = channel.message();
                if (passwordSent && (tag == PgProtocol.ERROR_RESPONSE
                        || tag == PgProtocol.NOTICE_RESPONSE)) {
                    space.seclume.internal.EchoMask.mask(
                            in.segment().asSlice(in.position(), in.limit() - in.position()),
                            in.limit() - in.position(), secret.secret(), secret.length());
                }
                if (tag == PgProtocol.ERROR_RESPONSE) {
                    throw session.readError();
                }
                if (tag != PgProtocol.AUTHENTICATION) {
                    if (tag == PgProtocol.READY_FOR_QUERY) {
                        // The login ends with AuthenticationOk and nothing else:
                        // every check below (requireAuth, SCRAM's server proof,
                        // Kerberos' mutual authentication) hangs on it.
                        throw new java.sql.SQLInvalidAuthorizationSpecException(
                                "the server sent ReadyForQuery before AuthenticationOk - "
                                + "refused as a server that skipped the login", "28000");
                    }
                    if (tag != PgProtocol.NOTICE_RESPONSE && tag != NEGOTIATE_PROTOCOL_VERSION) {
                        // Parameters, the cancel key and notifications come behind
                        // AuthenticationOk. Taken here they were kept, from a server that had
                        // not logged anybody in. No pooler sends them early: libpq refuses
                        // every message but the login's own at this point.
                        throw session.protocolError("the server sent a message of type 0x"
                                + Integer.toHexString(tag & 0xff) + " before AuthenticationOk");
                    }
                    channel.endMessage();
                    continue;
                }
                int code = in.getInt();
                if (asked && firstRequest(code)) {
                    // One login, one method: a server that had one answer and asks for another
                    // collects them.
                    throw session.protocolError("the server asked for a login twice "
                            + "(authentication request " + code + " after "
                            + authenticationMethod + ")");
                }
                boolean kerberos = code == PgProtocol.AUTH_GSS || code == PgProtocol.AUTH_GSS_CONTINUE;
                if (code != PgProtocol.AUTH_OK && !kerberos
                        && NoSecretProvider.isNone(settings.secret())) {
                    throw new java.sql.SQLInvalidAuthorizationSpecException(
                            "the server asks for a password (authentication request " + code
                            + "), but this connection has provider=none - it was meant to log "
                            + "in by client certificate alone. pg_hba.conf has to say 'cert' "
                            + "for this user and address; nothing was sent", "28000");
                }
                switch (code) {
                    case PgProtocol.AUTH_OK -> {
                        channel.endMessage();
                        if (!asked) {
                            settings.requireAuth().check("none");
                        }
                        // An OK is only as good as the exchange before it. A
                        // server that skips SCRAM's final message never proved
                        // it knows the password (and skips channel binding with
                        // it), and one that skips Kerberos's reply never proved
                        // it is the service the ticket was for. Either would
                        // otherwise be let in (found in review, 25.09.2026).
                        if (scramStarted && !scramServerProved) {
                            throw new java.sql.SQLInvalidAuthorizationSpecException(
                                    "the server accepted the SCRAM login without its final "
                                    + "message, so it never proved it knows the password - "
                                    + "refused as a server that may not be the database",
                                    "28000");
                        }
                        if (gss != null && !gss.complete()) {
                            throw new java.sql.SQLInvalidAuthorizationSpecException(
                                    "the server accepted the Kerberos login before mutual "
                                    + "authentication was complete - refused as a server that "
                                    + "may not be the service the ticket was for", "28000");
                        }
                        if (settings.identity() != null
                                && NoSecretProvider.isNone(settings.secret())) {
                            // Nothing was asked and no password exists: the
                            // certificate is what let this session in. (With
                            // a password configured, an unasked login is
                            // trust, whatever certificate went along.)
                            authenticationMethod = "cert";
                        }
                        return;
                    }
                    case PgProtocol.AUTH_CLEARTEXT -> {
                        settings.requireAuth().check("password");
                        refuseUnlessAuthenticated(settings, "the password itself (password "
                                + "authentication: pg_hba.conf's password, ldap, pam or radius)");
                        asked = true;
                        authenticationMethod = "password";
                        channel.endMessage();
                        sendPassword(secret.secret());
                        passwordSent = true;
                        // password, ldap, pam, radius - and RDS IAM - are checked
                        // elsewhere, and that can be slow: see awaitingVerdict.
                        space.seclume.internal.Transports.awaitingVerdict(channel.transport());
                    }
                    case PgProtocol.AUTH_MD5 -> {
                        settings.requireAuth().check("md5");
                        // md5(md5(password || user) || salt), for a salt the
                        // server chose: a server in the middle of unverified
                        // TLS takes it and guesses against a fast hash.
                        if (!settings.allowLegacyHashOverUnverifiedTls()) {
                            refuseUnlessAuthenticated(settings, "md5, whose answer a server in "
                                    + "the middle can take and guess the password against "
                                    + "(allowLegacyHashOverUnverifiedTls=true allows it anyway)");
                        }
                        asked = true;
                        authenticationMethod = "md5";
                        MemorySegment salt = in.slice(in.position(), 4);
                        sendMd5(loginUser, secret.secret(), salt);
                        channel.endMessage();
                    }
                    case PgProtocol.AUTH_SASL -> {
                        String mechanism = chooseMechanism(in, scram, settings);
                        settings.requireAuth().check(OAUTHBEARER.equals(mechanism) ? "oauth"
                                : "scram-sha-256");
                        asked = true;
                        authenticationMethod = mechanism.toLowerCase(java.util.Locale.ROOT);
                        channel.endMessage();
                        if (OAUTHBEARER.equals(mechanism)) {
                            sendBearerToken(secret);
                            oauthStarted = true;
                        } else {
                            startScram(scram, mechanism);
                            scramStarted = true;
                        }
                    }
                    case PgProtocol.AUTH_SASL_CONTINUE -> {
                        if (oauthStarted) {
                            // The token was refused; the server says why in
                            // JSON (RFC 7628) and waits for the one-byte
                            // acknowledgement before it sends the error.
                            if (oauthRefused) {
                                throw session.protocolError("the server refused the token twice");
                            }
                            oauthRefused = true;
                            channel.endMessage();
                            WireBuffer out = channel.begin(PgProtocol.PASSWORD);
                            out.putByte((byte) 0x01);
                            channel.end();
                            channel.flush();
                            continue;
                        }
                        if (!scramStarted) {
                            throw session.protocolError("the server continued a SASL exchange "
                                    + "that never started");
                        }
                        if (scramAnswered) {
                            throw session.protocolError("the server continued a SASL exchange "
                                    + "that was already answered");
                        }
                        continueScram(scram, secret.secret());
                        scramAnswered = true;
                    }
                    case PgProtocol.AUTH_SASL_FINAL -> {
                        if (!scramStarted) {
                            throw session.protocolError("the server finished a SASL exchange that "
                                    + "was not SCRAM");
                        }
                        if (!scramAnswered || scramServerProved) {
                            throw session.protocolError(scramServerProved
                                    ? "the server finished the SASL exchange twice"
                                    : "the server finished the SASL exchange before its "
                                            + "challenge");
                        }
                        int length = channel.messageRemaining();
                        scram.verifyServerFinal(in.segment(), in.position(), length);
                        scramServerProved = true;
                        channel.endMessage();
                    }
                    case PgProtocol.AUTH_GSS -> {
                        // Kerberos: the ticket is the operating system's, in its
                        // credential cache - nothing secret passes through here.
                        channel.endMessage();
                        settings.requireAuth().check("gss");
                        if (!NoSecretProvider.isNone(settings.secret())) {
                            // The ticket is the process's identity, not this
                            // connection's password: a server - or whoever is
                            // in front of one - does not get it for asking.
                            throw new java.sql.SQLInvalidAuthorizationSpecException(
                                    "the server asks for Kerberos (gss), but this connection "
                                    + "has a password to log in with. If Kerberos is meant, use "
                                    + "provider=none; nothing was sent", "28000");
                        }
                        requireKerberosAllowed(settings);
                        asked = true;
                        if (!space.seclume.internal.Gssapi.available()) {
                            throw new SQLException("this server asks for Kerberos (GSSAPI), "
                                    + "which seclume speaks through the system's GSSAPI library "
                                    + "on Linux (libgssapi_krb5) and through SSPI on Windows - "
                                    + "neither is there on this platform", "28000");
                        }
                        authenticationMethod = "gss";
                        gss = kerberos(space.seclume.internal.Gssapi.initiate("postgres",
                                settings.host()), null, 0, 0);
                    }
                    case PgProtocol.AUTH_GSS_CONTINUE -> {
                        if (gss == null) {
                            throw session.protocolError("the server continued a GSSAPI exchange "
                                    + "that never started");
                        }
                        kerberos(gss, in.segment(), in.position(), channel.messageRemaining());
                        channel.endMessage();
                    }
                    case PgProtocol.AUTH_SSPI, PgProtocol.AUTH_KERBEROS_V5 -> {
                        if (code == PgProtocol.AUTH_SSPI) {
                            settings.requireAuth().check("sspi");
                        }
                        throw new SQLException(
                                    "this server asks for " + (code == PgProtocol.AUTH_SSPI
                                    ? "SSPI" : "Kerberos V5 (the pre-GSSAPI kind)")
                                    + " authentication, which seclume does not speak - "
                                    + "GSSAPI ('gss' in pg_hba.conf) it does", "28000");
                    }
                    default -> throw new SQLException(
                            "unknown authentication request " + code, "28000");
                }
            }
        } catch (IllegalStateException kerberosRefused) {
            if (gss == null) {
                throw kerberosRefused;
            }
            throw new java.sql.SQLInvalidAuthorizationSpecException("the Kerberos login did "
                    + "not succeed: " + kerberosRefused.getMessage(), "28000", kerberosRefused);
        } finally {
            if (gss != null) {
                gss.close();
            }
        }
    }

    private static void requireKerberosAllowed(Settings settings)
            throws java.sql.SQLInvalidAuthorizationSpecException {
        try {
            NoSecretProvider.requireKerberosAllowed(settings.secret());
        } catch (IllegalArgumentException refused) {
            throw new java.sql.SQLInvalidAuthorizationSpecException(refused.getMessage(), "28000",
                    refused);
        }
    }

    /** NegotiateProtocolVersion, which may come ahead of the login; there is nothing to it for 3.0. */
    private static final byte NEGOTIATE_PROTOCOL_VERSION = 'v';

    /** Whether this request begins a login, rather than going on with one. */
    private static boolean firstRequest(int code) {
        return code == PgProtocol.AUTH_CLEARTEXT || code == PgProtocol.AUTH_MD5
                || code == PgProtocol.AUTH_SASL || code == PgProtocol.AUTH_GSS
                || code == PgProtocol.AUTH_SSPI || code == PgProtocol.AUTH_KERBEROS_V5;
    }

    /** One GSSAPI step: the server's token in, ours out - when there is one to send. */
    private space.seclume.internal.Gssapi.Context kerberos(
            space.seclume.internal.Gssapi.Context gss, MemorySegment token, long at, int length)
            throws IOException {
        byte[] next = gss.step(token, at, length);
        if (next.length > 0) {
            WireBuffer out = channel.begin(PgProtocol.PASSWORD);
            out.putBytes(MemorySegment.ofArray(next), 0, next.length);
            channel.end();
            channel.flush();
        }
        return gss;
    }

    /**
     * A credential that works for whoever receives it - the password itself -
     * goes only to a server that has proved who it is: tls=verify-full, or
     * the pinned key. Under the default tls=prefer, TLS that checks nothing,
     * a server in the middle asked for the password and got it; so did one
     * that answered the SSLRequest with "no".
     */
    private void refuseUnlessAuthenticated(Settings settings, String what)
            throws java.sql.SQLInvalidAuthorizationSpecException {
        boolean encrypted = channel.tlsDescription() != null;
        if (encrypted && (settings.tls().verifies()
                || space.seclume.internal.TrustChoice.pinned())) {
            return;
        }
        throw new java.sql.SQLInvalidAuthorizationSpecException(
                "the server asks for " + what + ", which may only go to a server whose "
                + "certificate was checked - this connection "
                + (encrypted ? "does not check it (tls=" + settings.tls().name()
                        .toLowerCase(java.util.Locale.ROOT).replace('_', '-') + ")"
                    : "is not encrypted")
                + ". Use tls=verify-full (with tlsRootCert for your own CA) or tlsPin, or have "
                + "the server ask for scram-sha-256; nothing was sent", "28000");
    }

    private void sendPassword(MemorySegment password) throws IOException {
        WireBuffer out = channel.begin(PgProtocol.PASSWORD);
        out.putBytes(password);
        out.putByte((byte) 0);
        channel.end();
        channel.flush();
    }

    private void sendMd5(String user, MemorySegment password, MemorySegment salt)
            throws IOException {
        try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
            byte[] userBytes = user.getBytes(StandardCharsets.UTF_8); // seclume-allow: the user name is configuration, not a secret
            MemorySegment userSegment = arena.allocate(userBytes.length);
            MemorySegment.copy(MemorySegment.ofArray(userBytes), 0, userSegment, 0,
                    userBytes.length);
            MemorySegment response = arena.allocate(Md5Password.RESPONSE_LENGTH);
            try {
                int length = Md5Password.response(password, userSegment, salt, response);
                WireBuffer out = channel.begin(PgProtocol.PASSWORD);
                out.putBytes(response, 0, length);
                channel.end();
                channel.flush();
            } finally {
                response.fill((byte) 0);
            }
        }
    }

    /**
     * Picks the mechanism and tells the exchange what to say about channel
     * binding.
     *
     * <p>Three cases, and the middle one is the interesting one:
     *
     * <ul>
     *   <li>encrypted and PLUS offered - bind to this connection's
     *       certificate;</li>
     *   <li>encrypted and PLUS <b>not</b> offered - plain SCRAM, but the GS2
     *       header says {@code y}: „I can do this, you did not offer it". A
     *       server that can do it sees the contradiction and refuses, which is
     *       what catches somebody who stripped the PLUS from the list on the
     *       way;</li>
     *   <li>not encrypted - {@code n}, because there is nothing to bind
     *       to.</li>
     * </ul>
     */
    private String chooseMechanism(WireBuffer in, ScramSha256 scram, Settings settings)
            throws SQLException {
        List<String> mechanisms = new ArrayList<>();
        while (channel.messageRemaining() > 0) {
            int length = in.cStringLength();
            if (length == 0) {
                break;
            }
            mechanisms.add(in.readCString());
        }
        if (!mechanisms.contains("SCRAM-SHA-256")
                && !mechanisms.contains("SCRAM-SHA-256-PLUS")) {
            if (mechanisms.contains(OAUTHBEARER)) {
                // A bearer token works for whoever holds it, and unlike SCRAM
                // nothing in it is bound to this connection - so it goes only
                // to a server that has proved who it is: verify-full, or the
                // pinned key. tls=require encrypts but would hand the token to
                // anybody in the middle (found in review, 25.09.2026).
                boolean authenticated = channel.tlsDescription() != null
                        && (settings.tls() == TlsMode.VERIFY_FULL
                            || space.seclume.internal.TrustChoice.pinned());
                if (!authenticated) {
                    throw new java.sql.SQLInvalidAuthorizationSpecException(
                            "the server asks for an OAuth token (OAUTHBEARER), which may only "
                            + "go to a server whose certificate was checked - this connection "
                            + (channel.tlsDescription() == null ? "is not encrypted"
                               : "does not check it (tls=" + settings.tls().name()
                                 .toLowerCase(java.util.Locale.ROOT).replace('_', '-') + ")")
                            + ". Use tls=verify-full or tlsPin; nothing was sent", "28000");
                }
                return OAUTHBEARER;
            }
            throw new SQLException(
                    "the server offers " + mechanisms + ", but seclume speaks SCRAM-SHA-256, "
                    + "SCRAM-SHA-256-PLUS and OAUTHBEARER", "28000");
        }
        if (channel.tlsDescription() == null) {
            return "SCRAM-SHA-256";
        }
        if (!mechanisms.contains("SCRAM-SHA-256-PLUS")) {
            scram.channelBindingNotOffered();
            return "SCRAM-SHA-256";
        }
        try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
            MemorySegment fingerprint =
                    arena.allocate(space.seclume.internal.ChannelBinding.MAX_LENGTH);
            int length = space.seclume.internal.ChannelBinding.endPoint(
                    channel.peerCertificate(), fingerprint);
            scram.useChannelBinding(fingerprint, length);
            return "SCRAM-SHA-256-PLUS";
        } catch (IOException | IllegalArgumentException e) {
            throw new SQLException(
                    "the server offers channel binding, but seclume cannot compute it for "
                    + "this connection: " + e.getMessage(), "28000", e);
        }
    }

    /**
     * The OAUTHBEARER client response: {@code n,,^Aauth=Bearer <token>^A^A}.
     * The token is the provider's secret - an Azure managed identity's, the
     * GCP metadata server's, a file's - and goes from its scope straight into
     * the send buffer, as a password does.
     */
    private void sendBearerToken(SecretScope token) throws IOException {
        WireBuffer out = channel.begin(PgProtocol.PASSWORD);
        out.putCString(OAUTHBEARER);
        out.putInt(BEARER_PREFIX.length() + token.length() + 2);
        for (int i = 0; i < BEARER_PREFIX.length(); i++) {
            out.putByte((byte) BEARER_PREFIX.charAt(i));
        }
        out.putBytes(token.secret(), 0, token.length());
        out.putByte((byte) 0x01);
        out.putByte((byte) 0x01);
        channel.end();
        channel.flush();
    }

    private void startScram(ScramSha256 scram, String mechanism) throws IOException {
        try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
            MemorySegment first = arena.allocate(256);
            int length = scram.clientFirst(first);
            this.channelBinding = scram.binding();
            WireBuffer out = channel.begin(PgProtocol.PASSWORD);
            out.putCString(mechanism);
            out.putInt(length);
            out.putBytes(first, 0, length);
            channel.end();
            channel.flush();
        }
    }

    private void continueScram(ScramSha256 scram, MemorySegment password)
            throws IOException {
        WireBuffer in = channel.message();
        int length = channel.messageRemaining();
        scram.serverFirst(in.segment(), in.position(), length);
        channel.endMessage();

        try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
            MemorySegment message = arena.allocate(512);
            try {
                int written = scram.clientFinal(message, password);
                WireBuffer out = channel.begin(PgProtocol.PASSWORD);
                out.putBytes(message, 0, written);
                channel.end();
                channel.flush();
            } finally {
                message.fill((byte) 0);
            }
        }
    }

    /** Reads up to the ReadyForQuery - after that the session is usable. */
    private void waitForReady() throws IOException, SQLException {
        while (true) {
            byte tag = channel.nextMessage();
            if (tag == PgProtocol.READY_FOR_QUERY) {
                session.ready();
                channel.endMessage();
                return;
            }
            if (tag == PgProtocol.ERROR_RESPONSE) {
                throw session.readError();
            }
            session.handleAsynchronous(tag);
        }
    }
}
