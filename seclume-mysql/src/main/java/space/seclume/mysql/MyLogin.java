package space.seclume.mysql;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.sql.SQLException;
import java.sql.SQLNonTransientConnectionException;
import java.util.Locale;

import space.seclume.crypto.HashAlgorithm;
import space.seclume.crypto.RsaPublicKey;
import space.seclume.internal.WireBuffer;
import space.seclume.internal.jdbc.TlsMode;
import space.seclume.mysql.MySession.Settings;
import space.seclume.mysql.auth.CachingSha2Password;
import space.seclume.mysql.auth.Ed25519Login;
import space.seclume.mysql.auth.NativePassword;
import space.seclume.mysql.auth.ServerPublicKey;
import space.seclume.mysql.wire.MyChannel;
import space.seclume.mysql.wire.MyPackets;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.NoSecretProvider;
import space.seclume.secret.SecretScope;

/**
 * The login of a {@link MySession}: the server's greeting, the switch to TLS,
 * the answer, and whatever the server's authentication plugin asks beyond it.
 *
 * <p>The password is fetched here, into a {@link SecretScope} for each packet
 * that needs it, and goes from there into the send buffer, which is cleared
 * when the login is over; the session never sees it. This object ends with the
 * login. A session taken over with {@link MySession#resume} never has one.
 */
final class MyLogin {

    /** utf8mb4_general_ci - the character set this driver uses everywhere. */
    private static final byte CHARSET_UTF8MB4 = 45;

    /**
     * The plugin named in a first answer that is no answer: no server has it,
     * so the server asks for the account's own plugin by an AuthSwitch.
     */
    static final String NO_FAST_HASH = "seclume_no_fast_hash";

    /** What {@link #writeAuthResponse} returns when it computed nothing - see {@link #NO_FAST_HASH}. */
    private static final int NO_ANSWER = -1;

    /**
     * MariaDB's {@code auth_gssapi_client}: Kerberos, with the operating
     * system's ticket and no password anywhere. The server named its principal
     * in the switch; the tokens go back and forth as plain packets until the
     * library says the context stands, and the server's OK follows.
     */
    private static final String KERBEROS_PLUGIN = "auth_gssapi_client";

    private final MySession session;
    private final MyChannel channel;

    /**
     * This login has asked the server for its public key and not yet used the
     * answer - the one condition under which a key that arrives is taken.
     */
    private boolean publicKeyRequested;

    private MyLogin(MySession session, MyChannel channel) {
        this.session = session;
        this.channel = channel;
    }

    /**
     * The whole login on a fresh connection: greeting, TLS, answer, and what the server asks beyond it.
     *
     * @return the session, logged in
     */
    static MySession handshake(MyChannel channel, Settings settings) throws SQLException {
        try (Arena arena = Arena.ofConfined()) {
            // The scramble is needed until the end of the login: a plugin
            // switch sends a new one, the old holds until then.
            MemorySegment scramble = arena.allocate(NativePassword.SCRAMBLE_LENGTH);
            channel.login(true);
            Handshake greeting = readHandshake(channel, scramble);

            int wanted = MyCapabilities.CLIENT_DEFAULTS;
            if (!settings.useAffectedRows()) {
                wanted |= MyCapabilities.FOUND_ROWS;    // as Connector/J - see FOUND_ROWS
            }
            if (Boolean.TRUE.equals(MySession.LOCAL_DATA.get())) {
                wanted |= MyCapabilities.LOCAL_FILES;   // loadDataLocal=true - see loadData
            }
            if (greeting.version().contains("MariaDB")) {
                wanted |= MyCapabilities.SESSION_TRACK;
            }
            int clientCapabilities = wanted & greeting.capabilities();
            if (!MyCapabilities.has(clientCapabilities, MyCapabilities.PROTOCOL_41)) {
                throw new SQLException(
                        "the server does not speak protocol 4.1 - seclume needs it "
                        + "(server version " + greeting.version() + ")", "08004");
            }
            if (!settings.database().isEmpty()) {
                clientCapabilities |= MyCapabilities.CONNECT_WITH_DB;
            }

            // TLS before the login answer, not after it: the password is in
            // that answer, so anything later would be too late.
            clientCapabilities = negotiateTls(channel, settings, clientCapabilities, greeting);

            String plugin = firstPlugin(settings, greeting.plugin(),
                    authenticatedServer(channel, settings));
            // From here on it is the login and nothing else - the greeting is
            // read and TLS is up. Timed apart because the three phases of an
            // open are slow for three different reasons; see
            // SeclumeEvents.Authentication.
            space.seclume.jfr.SeclumeEvents.Authentication login =
                    space.seclume.jfr.Observed.beginLogin();
            MySession session = null;
            // Not "session != null": the object exists before the server has
            // said OK, so a failure in finishAuthentication would otherwise be
            // recorded as a login that succeeded.
            boolean loggedIn = false;
            try {
                plugin = writeHandshakeResponse(channel, settings, clientCapabilities, plugin,
                        scramble);

                session = new MySession(channel, clientCapabilities, greeting.version(),
                        greeting.connectionId(), plugin);
                new MyLogin(session, channel).finishAuthentication(settings, plugin, scramble, arena);
                channel.login(false);
                session.setResultLimit(settings.resultLimit());
                loggedIn = true;
                return session;
            } finally {
                // The plugin the server named, where the login never got far
                // enough to record the one that settled it. Both are the
                // server's own word and neither is derived from what was sent.
                space.seclume.jfr.Observed.endLogin(login, "mysql",
                        settings.host() + ":" + settings.port(),
                        loggedIn ? session.authenticationMethod() : plugin, loggedIn);
            }
        } finally {
            // The send buffer was carrying the login answer.
            channel.clearSendBuffer();
        }
    }

    /**
     * Switches the connection to TLS, if it is wanted and offered.
     *
     * <p>MySQL does it with a packet of its own: the <b>first 32 bytes</b> of
     * the login answer - capabilities, packet size, character set, filler - and
     * nothing more. The server reads the SSL bit in them and starts the
     * handshake; the real login answer then goes out again in full, encrypted.
     * It is the same sequence of packets, so the sequence number keeps running
     * and is not touched here.
     *
     * @return the capabilities, with the SSL bit when TLS was switched on
     */
    private static int negotiateTls(MyChannel channel, Settings settings, int capabilities,
                                    Handshake greeting) throws SQLException {
        TlsMode mode = settings.tls();
        if (mode == TlsMode.OFF) {
            return capabilities;
        }
        if (!MyCapabilities.has(greeting.capabilities(), MyCapabilities.SSL)) {
            if (mode.demands()) {
                throw new SQLNonTransientConnectionException(
                        "the server at " + settings.host() + ":" + settings.port()
                        + " does not offer TLS, and tls=" + mode.name().toLowerCase(Locale.ROOT)
                        + " was asked for", "08001");
            }
            return capabilities;
        }
        int withSsl = capabilities | MyCapabilities.SSL;
        try {
            WireBuffer out = channel.beginPacket();
            out.putIntLe(withSsl);
            out.putIntLe(MyPackets.MAX_PAYLOAD);
            out.putByte(CHARSET_UTF8MB4);
            out.putZeroes(23);                     // filler, as the protocol wants it
            channel.end();
            channel.flush();
            channel.startTls(settings.host(), settings.port(), mode.verifies(),
                    settings.tlsStack(), settings.identity());
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException(
                    "TLS to " + settings.host() + ":" + settings.port() + " failed: "
                    + e.getMessage(), "08001", e);
        }
        return withSsl;
    }

    /** What the greeting packet holds - the scramble sits beside it, off-heap. */
    private record Handshake(String version, long connectionId, int capabilities, String plugin) {
    }

    private static Handshake readHandshake(MyChannel channel, MemorySegment scramble)
            throws SQLException {
        try {
            int first = channel.nextPacket();
            WireBuffer in = channel.packet();
            if (first == MyPackets.ERR) {
                throw MySession.readError(in, "the server refused the connection");
            }
            int protocol = in.getByte() & 0xff;
            if (protocol != 10) {
                throw new SQLException(
                        "the server speaks handshake protocol " + protocol
                        + "; seclume implements version 10", "08004");
            }
            String version = in.readCString();
            long connectionId = in.getIntLe() & 0xffff_ffffL;

            MemorySegment part1 = in.slice(in.position(), 8);
            MemorySegment.copy(part1, 0, scramble, 0, 8);
            in.skip(8);
            in.skip(1);                       // Fueller

            int capabilities = in.getShortLe() & 0xffff;
            String plugin = "mysql_native_password";
            if (in.remaining() > 0) {
                in.skip(1);                   // Zeichensatz des Servers
                in.skip(2);                   // Statusbits
                capabilities |= (in.getShortLe() & 0xffff) << 16;
                int scrambleLength = in.getByte() & 0xff;
                in.skip(10);                  // reserviert
                // The rest of the scramble: at least 13 bytes, the last of
                // which is a terminator and does not belong to it.
                int rest = Math.max(13, scrambleLength - 8) - 1;
                MemorySegment part2 = in.slice(in.position(), Math.min(rest, 12));
                MemorySegment.copy(part2, 0, scramble, 8, Math.min(rest, 12));
                in.skip(Math.max(13, scrambleLength - 8));
                if (MyCapabilities.has(capabilities, MyCapabilities.PLUGIN_AUTH)
                        && in.remaining() > 0) {
                    plugin = in.readCString();
                }
            }
            channel.endPacket();
            return new Handshake(version, connectionId, capabilities, plugin);
        } catch (IOException e) {
            throw new SQLNonTransientConnectionException(
                    "the connection broke during the handshake", "08006", e);
        } catch (WireBuffer.Truncated e) {
            // Left alone on purpose where the blanket rule below was applied
            // everywhere else: this one says more than "the connection broke",
            // and it says it with the SQLState that fits a greeting rather
            // than a statement.
            // Anything that can answer on the port reaches this parser before
            // a single credential is exchanged, so it has to fail the way a
            // library fails. A greeting that runs out mid-field used to come
            // out as an IllegalStateException - not what a caller catches,
            // and not something it could have done anything about. Found by
            // pointing the driver at a server that sends an empty packet.
            throw new SQLNonTransientConnectionException(
                    "the server's greeting is not a MySQL handshake: " + e.getMessage(),
                    "08001", e);
        }
    }

    /** A HandshakeResponse field ends at the first zero byte; one inside would shift every field after it. */
    static String handshakeValue(String what, String value) throws SQLException {
        if (value.indexOf('\0') >= 0) {
            throw new SQLException(what + " holds a zero byte, which would end it and shift "
                    + "the fields after it", "08001");
        }
        return value;
    }

    /**
     * Writes the login answer.
     *
     * <p>This is where the password passes through: from the
     * {@link SecretProvider} straight into native memory, from there through
     * the plugin into the send buffer, which is zeroed afterwards. No
     * {@code String}, no {@code char[]}, no {@code byte[]}.
     */
    private static String writeHandshakeResponse(MyChannel channel, Settings settings,
                                               int clientCapabilities, String plugin,
                                               MemorySegment scramble) throws SQLException {
        try {
            channel.nextPacketCarriesTheCredential();
            WireBuffer out = channel.beginPacket();
            out.putIntLe(clientCapabilities);
            out.putIntLe(MyPackets.MAX_PAYLOAD);   // groesstes Paket, das wir annehmen
            out.putByte(CHARSET_UTF8MB4);
            out.putZeroes(23);                     // Fueller, so will es das Protokoll
            // The URL's user, or a dynamic secret's own (Vault's database engine).
            out.putCString(handshakeValue("user", space.seclume.secret.DynamicUser.loginUser(settings.user(),
                    settings.secret())));

            int lengthAt = out.position();
            out.putByte((byte) 0);                 // a placeholder for the length
            boolean authenticated = authenticatedServer(channel, settings);
            int written = writeAuthResponse(settings, plugin, scramble, out,
                    channel.isEncrypted(), authenticated);
            String named = plugin;
            if (written == NO_ANSWER) {
                // No fast hash for this server: an empty answer under a name
                // no account uses, and the server switches to the account's
                // own plugin - parsec, mysql_clear_password, ... - which is
                // judged on its own. A fast hash it switches to is refused there.
                if (!MyCapabilities.has(clientCapabilities, MyCapabilities.PLUGIN_AUTH)) {
                    refuseFastHash(settings, authenticated, plugin);
                }
                written = 0;
                named = NO_FAST_HASH;
            }
            if (written > 250) {
                throw new SQLException(
                        "the authentication response is " + written + " bytes; seclume writes "
                        + "a one-byte length here and needs it to fit", "08004");
            }
            out.putByteAt(lengthAt, (byte) written);

            if (MyCapabilities.has(clientCapabilities, MyCapabilities.CONNECT_WITH_DB)) {
                out.putCString(handshakeValue("database", settings.database()));
            }
            if (MyCapabilities.has(clientCapabilities, MyCapabilities.PLUGIN_AUTH)) {
                out.putCString(named);
            }
            if (MyCapabilities.has(clientCapabilities, MyCapabilities.CONNECT_ATTRS)) {
                writeConnectAttributes(out, settings.applicationName());
            }
            channel.end();
            channel.flush();
            // The credential is out; a server checking it elsewhere - LDAP, PAM,
            // RDS IAM - can be slow: see awaitingVerdict. Holds for every
            // further answer of this login (switches, key exchange).
            space.seclume.internal.Transports.awaitingVerdict(channel.transport());
            return named;
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException(
                    "the connection broke while sending the login"
                    + certificateHint(settings, channel), "08006", e);
        }
    }

    /**
     * Computes the answer of the respective plugin - in the buffer, not beside
     * it - or nothing ({@link #NO_ANSWER}) where that answer would be a fast
     * hash for a server that has not proved who it is.
     */
    private static int writeAuthResponse(Settings settings, String plugin,
                                         MemorySegment scramble, WireBuffer out,
                                         boolean encrypted, boolean authenticated)
            throws SQLException {
        int at = out.position();
        try (SecretScope password = SecretScope.fromProvider(settings.secret())) {
            // Room for a hash or, inside TLS, the secret itself - which can be
            // longer than any hash: an RDS IAM token is some 370 bytes, and a
            // fixed 256 broke every IAM login (found against RDS, 26.09.2026).
            out.putZeroes(Math.max(256, password.length() + 1));
            out.position(at);
            if (password.length() > 0 && fastHash(plugin) && legacyRefused(settings, authenticated)) {
                return NO_ANSWER;              // nothing computed, nothing in the buffer
            }
            int written = switch (plugin) {
                case "mysql_native_password" -> NativePassword.response(
                        password.secret(), 0, password.length(), scramble, 0,
                        out.segment(), at);
                case "caching_sha2_password" -> CachingSha2Password.response(
                        password.secret(), 0, password.length(), scramble, 0,
                        out.segment(), at);
                case "sha256_password" -> {
                    // Inside TLS this plugin wants the password itself;
                    // without TLS only the request for the key can stand
                    // here and the real answer follows in the exchange.
                    if (!encrypted) {
                        yield 0;
                    }
                    refuseCleartext(settings, authenticated, "sha256_password");
                    yield writeClearPassword(password, out, at);
                }
                case "mysql_clear_password" -> {
                    if (!encrypted) {
                        throw new SQLException(
                                "the server asked for mysql_clear_password, which sends the "
                                + "password in the clear - seclume refuses that on an "
                                + "unencrypted connection. Use tls=verify-full.", "28000");
                    }
                    refuseCleartext(settings, authenticated, "mysql_clear_password");
                    yield writeClearPassword(password, out, at);
                }
                default -> throw new SQLException(
                        "the server asked for the authentication plugin '" + plugin
                        + "', which seclume does not implement", "08004");
            };
            out.position(at + written);
            return written;
        }
    }

    /**
     * Whether the server has proved who it is: TLS whose certificate was
     * checked (tls=verify-full) or whose key is the pinned one.
     */
    private boolean authenticatedServer(Settings settings) {
        return authenticatedServer(channel, settings);
    }

    private static boolean authenticatedServer(MyChannel channel, Settings settings) {
        return channel.isEncrypted() && (settings.tls().verifies()
                || space.seclume.internal.TrustChoice.pinned());
    }

    /**
     * The password itself goes only to a server that has proved who it is.
     * Encrypted is not enough: under the default tls=prefer the certificate
     * is not checked, and a server in the middle that asked for the full
     * caching_sha2_password path - or for sha256_password or
     * mysql_clear_password - was handed the password in the clear, inside
     * TLS it had terminated itself. {@code allowCleartextOverUnverifiedTls}
     * (or {@code -Dseclume.mysql.allowCleartextOverUnverifiedTls}) sends it
     * anyway, for whoever cannot check the certificate yet.
     */
    private static void refuseCleartext(Settings settings, boolean authenticated, String why)
            throws java.sql.SQLInvalidAuthorizationSpecException {
        if (authenticated || settings.allowCleartextOverUnverifiedTls()) {
            return;
        }
        throw new java.sql.SQLInvalidAuthorizationSpecException(
                "the server needs the password itself (" + why + "), which goes only to a "
                + "server whose certificate was checked - this connection does not check it "
                + "(tls=" + settings.tls().name().toLowerCase(java.util.Locale.ROOT)
                        .replace('_', '-') + "). Use tls=verify-full (with tlsRootCert for your "
                + "own CA) or tlsPin; allowCleartextOverUnverifiedTls=true sends it anyway. "
                + "Nothing was sent", "28000");
    }

    /**
     * The password itself, NUL-terminated - what every plugin falls back to
     * once the line is encrypted.
     *
     * <p>Callers have to have checked that it <b>is</b> encrypted. The bytes go
     * from the secret straight into the send buffer, which is zeroed after the
     * login like every other path here.
     */
    private static int writeClearPassword(SecretScope password, WireBuffer out, int at) {
        MemorySegment.copy(password.secret(), 0, out.segment(), at, password.length());
        out.putByteAt(at + password.length(), (byte) 0);
        return password.length() + 1;
    }

    /**
     * The second part of the login: everything the server still demands after
     * the first answer - plugin switch, full SHA-2 path, errors.
     */
    private void finishAuthentication(Settings settings, String plugin, MemorySegment scramble,
                                      Arena arena) throws SQLException {
        publicKeyRequested = false;
        try {
            String currentPlugin = plugin;
            while (true) {
                int first = channel.nextPacket();
                WireBuffer in = channel.packet();
                switch (first) {
                    case MyPackets.OK -> {
                        session.readOk(in);
                        channel.endPacket();
                        // Whatever the exchange ended on, not what it started
                        // with: a server may switch the client to another
                        // plugin mid-login, and the one that actually settled
                        // it is the one worth reporting.
                        session.authenticationMethod = currentPlugin;
                        return;
                    }
                    case MyPackets.ERR -> {
                        SQLException failure = readLoginError(in, settings);
                        channel.endPacket();
                        throw failure;
                    }
                    case MyPackets.AUTH_MORE_DATA -> {
                        if (NO_FAST_HASH.equals(currentPlugin)) {
                            throw new SQLException("the server answered a login without an "
                                    + "answer as if it had one, instead of naming the account's "
                                    + "plugin", "08P01");
                        }
                        in.skip(1);
                        currentPlugin = handleAuthMoreData(settings, currentPlugin, scramble,
                                in, arena);
                    }
                    case MyPackets.AUTH_SWITCH -> {
                        in.skip(1);
                        currentPlugin = in.readCString();
                        refuseDisabled(settings, currentPlugin);
                        if (KERBEROS_PLUGIN.equals(currentPlugin)) {
                            String principal = in.readCString();
                            channel.endPacket();
                            if (!NoSecretProvider.isNone(settings.secret())) {
                                // The server names the service the ticket is
                                // for. A connection with a password was not
                                // meant to fetch one, for any service.
                                throw new java.sql.SQLInvalidAuthorizationSpecException(
                                        "the server switches the login to Kerberos ("
                                        + KERBEROS_PLUGIN + "), but this connection has a "
                                        + "password to log in with. If Kerberos is meant, use "
                                        + "provider=none; nothing was sent", "28000");
                            }
                            try {
                                NoSecretProvider.requireKerberosAllowed(settings.secret());
                                space.seclume.internal.KerberosService.requireHost(principal,
                                        settings.host());
                            } catch (IllegalArgumentException refused) {
                                throw new java.sql.SQLInvalidAuthorizationSpecException(
                                        refused.getMessage(), "28000", refused);
                            }
                            kerberos(principal);
                            continue;
                        }
                        if (Ed25519Login.handles(currentPlugin)) {
                            if (in.remaining() < Ed25519Login.SCRAMBLE_LENGTH) {
                                throw new SQLException("the server's switch to " + currentPlugin
                                        + " carries " + in.remaining() + " bytes of scramble, "
                                        + "not " + Ed25519Login.SCRAMBLE_LENGTH, "08P01");
                            }
                            MemorySegment nonce = arena.allocate(Ed25519Login.SCRAMBLE_LENGTH);
                            MemorySegment.copy(in.slice(in.position(),
                                    Ed25519Login.SCRAMBLE_LENGTH), 0, nonce, 0,
                                    Ed25519Login.SCRAMBLE_LENGTH);
                            channel.endPacket();
                            signatureLogin(settings, currentPlugin, nonce);
                            continue;
                        }
                        int available = Math.min(in.remaining(),
                                NativePassword.SCRAMBLE_LENGTH);
                        if (available > 0) {
                            MemorySegment.copy(in.slice(in.position(), available), 0,
                                    scramble, 0, available);
                        }
                        channel.endPacket();
                        sendAuthResponse(settings, currentPlugin, scramble);
                    }
                    default -> throw new SQLException(
                            "unexpected packet 0x" + Integer.toHexString(first)
                            + " during authentication", "08P01");
                }
            }
        } catch (IOException | space.seclume.internal.WireBuffer.Truncated e) {
            throw new SQLNonTransientConnectionException(
                    "the connection broke during authentication"
                    + certificateHint(settings, channel), "08006", e);
        }
    }

    /**
     * What to say when the connection dies during the login after a client
     * certificate went out. Under TLS 1.3 the server checks the certificate
     * only after the client's Finished, so the handshake looks complete and
     * the refusal - an alert, usually lost to the reset behind it - meets the
     * login on its way out or the first answer to it. The same hint the
     * handshake gives when it sees the refusal itself.
     */
    private static String certificateHint(Settings settings, MyChannel channel) {
        // Under TLS 1.2 the server's Finished already said the certificate
        // was taken; a break after it is something else.
        String tls = channel.tlsDescription();
        return settings.identity() == null || tls == null || !tls.startsWith("TLSv1.3") ? ""
                : " - right after the client certificate was sent, which is how a server "
                + "refuses one: check that it trusts the certificate's issuer, and that the "
                + "certificate is valid and meant for client authentication";
    }

    /**
     * MariaDB's {@code client_ed25519} and {@code parsec}: a signature with a
     * key from the password, see {@link Ed25519Login}. For {@code parsec} an
     * empty packet asks for the ext-salt first. The server's OK or ERR follows
     * in the caller's loop.
     */
    private void signatureLogin(Settings settings, String plugin, MemorySegment scramble)
            throws SQLException, IOException {
        MemorySegment extSalt = null;
        int extSaltLength = 0;
        try (Arena arena = Arena.ofConfined()) {
            if (Ed25519Login.PARSEC.equals(plugin)) {
                channel.beginPacket();                  // empty: "send me the ext-salt"
                channel.end();
                channel.flush();
                int first = channel.nextPacket();
                WireBuffer in = channel.packet();
                if (first == MyPackets.ERR) {
                    SQLException failure = readLoginError(in, settings);
                    channel.endPacket();
                    throw failure;
                }
                long at = in.position();
                int length = channel.packetRemaining();
                if (first == MyPackets.AUTH_MORE_DATA) {    // the server's escape byte
                    at++;
                    length--;
                }
                extSaltLength = length;
                extSalt = arena.allocate(Math.max(1, length));
                MemorySegment.copy(in.segment(), at, extSalt, 0, length);
                channel.endPacket();
            }
            channel.nextPacketCarriesTheCredential();
            WireBuffer out = channel.beginPacket();
            int at = out.position();
            out.putZeroes(Ed25519Login.PARSEC_RESPONSE_LENGTH);
            try (SecretScope password = SecretScope.fromProvider(settings.secret())) {
                if (password.length() > 0) {
                    refuseFastHash(settings, authenticatedServer(settings), plugin);
                }
                int written = extSalt == null
                        ? Ed25519Login.ed25519Response(password.secret(), 0, password.length(),
                                scramble, 0, out.segment(), at)
                        : Ed25519Login.parsecResponse(password.secret(), 0, password.length(),
                                scramble, 0, extSalt, 0, extSaltLength, out.segment(), at);
                out.position(at + written);
            } catch (IllegalArgumentException refused) {
                throw new java.sql.SQLInvalidAuthorizationSpecException(
                        "the " + plugin + " login cannot go on: " + refused.getMessage(),
                        "28000", refused);
            }
            channel.end();
            channel.flush();
        }
    }

    private void kerberos(String principal) throws SQLException, IOException {
        if (!space.seclume.internal.Gssapi.available()) {
            throw new java.sql.SQLInvalidAuthorizationSpecException(
                    "the server asks for Kerberos (auth_gssapi_client), which seclume speaks "
                    + "through the system's GSSAPI library (libgssapi_krb5.so.2) on 64-bit "
                    + "Linux and through SSPI on 64-bit Windows - neither is there", "28000");
        }
        try (space.seclume.internal.Gssapi.Context gss =
                     space.seclume.internal.Gssapi.initiatePrincipal(principal)) {
            byte[] token = gss.step(null, 0, 0);
            while (true) {
                if (token.length > 0) {
                    WireBuffer out = channel.beginPacket();
                    out.putBytes(MemorySegment.ofArray(token), 0, token.length);
                    channel.end();
                    channel.flush();
                }
                if (gss.complete()) {
                    return;
                }
                int first = channel.nextPacket();
                WireBuffer in = channel.packet();
                if (first == MyPackets.ERR) {
                    SQLException failure = MySession.readError(in, "the server rejected the login");
                    channel.endPacket();
                    throw failure;
                }
                // The server escapes a token that would look like a status
                // byte with a leading 0x01.
                long at = in.position();
                int length = channel.packetRemaining();
                if (first == MyPackets.AUTH_MORE_DATA) {
                    at++;
                    length--;
                }
                token = gss.step(in.segment(), at, length);
                channel.endPacket();
            }
        } catch (IllegalStateException e) {
            throw new java.sql.SQLInvalidAuthorizationSpecException(
                    "Kerberos login to " + principal + " failed: " + e.getMessage(), "28000", e);
        }
    }

    /**
     * {@code AuthMoreData} - with {@code caching_sha2_password} either "done"
     * or "I need the password", and the PEM block for the key request.
     */
    private String handleAuthMoreData(Settings settings, String plugin, MemorySegment scramble,
                                      WireBuffer in, Arena arena)
            throws SQLException, IOException {
        if (!"caching_sha2_password".equals(plugin) && !"sha256_password".equals(plugin)) {
            // Only these two go on after their answer. Asked for "the password itself" under
            // another plugin's name, the client sent it - past a caching_sha2_password that
            // disabledAuthenticationPlugins excludes.
            throw new java.sql.SQLInvalidAuthorizationSpecException("the server sent "
                    + "authentication data the driver did not ask for, to a login by " + plugin
                    + ", which ends with one answer; nothing was sent", "28000");
        }
        int marker = in.getByte(in.position()) & 0xff;
        if (marker == CachingSha2Password.FAST_AUTH_SUCCESS && in.remaining() == 1) {
            // The server knows the user; the OK packet follows right away.
            channel.endPacket();
            return plugin;
        }
        if (marker == CachingSha2Password.FULL_AUTH_REQUIRED && in.remaining() == 1
                && "caching_sha2_password".equals(plugin)) {
            channel.endPacket();
            if (channel.isEncrypted()) {
                // Inside TLS the password travels as it is - that is what the
                // encryption is for, and it is what every other client does
                // here. The RSA detour below exists only for the unencrypted
                // case. But only inside TLS that checked whom it reached.
                refuseCleartext(settings, authenticatedServer(settings),
                        "caching_sha2_password full authentication");
                sendClearPassword(settings);
                return plugin;
            }
            if (!settings.allowPublicKeyRetrieval()) {
                throw new SQLException(
                        "the server needs the password itself (caching_sha2_password full "
                        + "authentication) but the connection is not encrypted. seclume can "
                        + "ask the server for its public key and encrypt with it, but asking "
                        + "an unauthenticated server for a key is exactly what a "
                        + "man-in-the-middle would answer - so it is off unless you set "
                        + "allowPublicKeyRetrieval=true. Use TLS instead where you can.",
                        "28000");
            }
            requestPublicKey(plugin);
            return plugin;
        }
        // Everything else is the public key in PEM format - and only ever the
        // answer to a request for it. Taken unasked, it let a man in the
        // middle of an unencrypted connection have the password encrypted
        // under his own key, past allowPublicKeyRetrieval=false, which guarded
        // only the request (found in review, 20.10.2026). sha256_password's
        // empty first answer stands for the request; it counts as one only
        // where retrieval is allowed and the connection is not encrypted.
        boolean asked = publicKeyRequested
                || ("sha256_password".equals(plugin) && !channel.isEncrypted()
                    && settings.allowPublicKeyRetrieval());
        if (!asked) {
            throw new java.sql.SQLInvalidAuthorizationSpecException(
                    "the server sent a public key the driver did not ask for - it would have "
                    + "encrypted the password under it. A server does not do that; something "
                    + "between here and the server might. Nothing was sent.", "28000");
        }
        publicKeyRequested = false;
        int length = in.remaining();
        MemorySegment pem = in.slice(in.position(), length);
        RsaPublicKey key;
        try {
            key = ServerPublicKey.parsePem(pem, 0, length);
        } catch (IllegalArgumentException notAKey) {
            // The most sensitive refusal in this driver, and it used to leave
            // as an IllegalArgumentException out of open(). This is the point
            // where the password is about to be encrypted under a key the
            // *server* just supplied: a server that sends something which is
            // not a key is either broken or is not the server. Either way the
            // caller has to be able to catch it, and 28000 says what it is -
            // the authentication exchange, refused. Found by the login fuzz
            // corpus on 23.09.2026, and only by the full corpus: the sample
            // never produced a packet that reached this line.
            throw new java.sql.SQLInvalidAuthorizationSpecException(
                    "the server's public key cannot be used: " + notAKey.getMessage(),
                    "28000", notAKey);
        }
        channel.endPacket();
        try (key) {
            sendEncryptedPassword(settings, key, scramble, arena);
        }
        return plugin;
    }

    /** The password itself in a packet of its own - only ever inside TLS. */
    private void sendClearPassword(Settings settings) throws IOException {
        channel.nextPacketCarriesTheCredential();
        WireBuffer out = channel.beginPacket();
        int at = out.position();
        out.putZeroes(512);
        out.position(at);
        try (SecretScope password = SecretScope.fromProvider(settings.secret())) {
            out.position(at + writeClearPassword(password, out, at));
        }
        channel.end();
        channel.flush();
    }

    private void requestPublicKey(String plugin) throws IOException {
        publicKeyRequested = true;
        byte request = "sha256_password".equals(plugin)
                ? 0x01 : CachingSha2Password.REQUEST_PUBLIC_KEY;
        WireBuffer out = channel.beginPacket();
        out.putByte(request);
        channel.end();
        channel.flush();
    }

    private void sendEncryptedPassword(Settings settings, RsaPublicKey key,
                                       MemorySegment scramble, Arena arena)
            throws SQLException, IOException {
        WireBuffer out = channel.beginPacket();
        int at = out.position();
        out.putZeroes(key.modulusBytes());
        try (SecretScope password = SecretScope.in(arena, 512)) {
            password.length(settings.secret().writeSecret(password.segment()));
            int written = CachingSha2Password.encryptedPassword(key, HashAlgorithm.SHA_1,
                    password.secret(), 0, password.length(), scramble, 0, out.segment(), at);
            out.position(at + written);
        }
        channel.end();
        channel.flush();
    }

    /**
     * The plugin of the first answer, given whether the server has proved who
     * it is. {@code mysql_native_password} is not computed for one that has
     * not: its answer is a fast hash of the password over the server's
     * scramble, and a server in the middle of unverified TLS collects it to
     * guess against. {@code caching_sha2_password} is offered instead - whose
     * answer is a fast hash as well: unless the password is empty, nothing of
     * it is computed, and the first answer is an empty one under
     * {@link #NO_FAST_HASH}, so that the server names the account's plugin
     * (see writeHandshakeResponse).
     */
    static String firstPlugin(Settings settings, String proposed, boolean authenticated)
            throws SQLException {
        if ("mysql_native_password".equals(proposed) && legacyRefused(settings, authenticated)) {
            if (settings.disabledAuthenticationPlugins().contains("caching_sha2_password")) {
                refuseFastHash(settings, authenticated, proposed);
            }
            return "caching_sha2_password";
        }
        return firstPlugin(settings, proposed);
    }

    private static boolean legacyRefused(Settings settings, boolean authenticated) {
        return !authenticated && !settings.allowLegacyHashOverUnverifiedTls();
    }

    /**
     * The plugins whose answer is a fast, unsalted hash of the password over
     * the server's scramble: {@code mysql_native_password} (SHA-1),
     * {@code caching_sha2_password} (three SHA-256), {@code client_ed25519}
     * (one SHA-512). Whoever chose the scramble tests a guess with a few
     * hashes. {@code parsec} is not among them: PBKDF2 with a salt and at
     * least 1,024 rounds, like SCRAM.
     */
    static boolean fastHash(String plugin) {
        return "mysql_native_password".equals(plugin) || "caching_sha2_password".equals(plugin)
                || "client_ed25519".equals(plugin);
    }

    /**
     * A fast hash of the password ({@link #fastHash}) goes only to a server
     * that has proved who it is: tls=verify-full or tlsPin. Under tls=prefer,
     * require or off a server in the middle asks for it, takes the answer and
     * guesses the password offline at billions of tries a second.
     * {@code allowLegacyHashOverUnverifiedTls} (or
     * {@code -Dseclume.mysql.allowLegacyHashOverUnverifiedTls}) sends it
     * anyway. An empty password has nothing to guess and is not refused.
     */
    static void refuseFastHash(Settings settings, boolean authenticated, String plugin)
            throws java.sql.SQLInvalidAuthorizationSpecException {
        if (!fastHash(plugin) || !legacyRefused(settings, authenticated)) {
            return;
        }
        throw new java.sql.SQLInvalidAuthorizationSpecException("the server asks for "
                + plugin + ", whose answer a server in the middle can take and guess the "
                + "password against - it goes only to a server whose certificate was checked, "
                + "and this connection does not check it (tls=" + settings.tls().name()
                        .toLowerCase(java.util.Locale.ROOT).replace('_', '-') + "). Use "
                + "tls=verify-full (with tlsRootCert for your own CA) or tlsPin; "
                + "allowLegacyHashOverUnverifiedTls=true sends it anyway. Nothing was sent",
                "28000");
    }

    /**
     * The plugin the first answer is computed with. The server proposes one;
     * when that one is disabled, the answer goes out under
     * {@code caching_sha2_password} instead and nothing of the disabled one is
     * computed - a server that insists switches back, and is refused there.
     */
    static String firstPlugin(Settings settings, String proposed) throws SQLException {
        java.util.Set<String> disabled = settings.disabledAuthenticationPlugins();
        if (!disabled.contains(proposed)) {
            return proposed;
        }
        if (!disabled.contains("caching_sha2_password")) {
            return "caching_sha2_password";
        }
        throw new java.sql.SQLInvalidAuthorizationSpecException("the server proposes " + proposed
                + ", and it and caching_sha2_password are both in disabledAuthenticationPlugins; "
                + "nothing was sent", "28000");
    }

    /** Refuses a switch to a disabled plugin - before anything is computed for it. */
    private static void refuseDisabled(Settings settings, String plugin)
            throws java.sql.SQLInvalidAuthorizationSpecException {
        if (settings.disabledAuthenticationPlugins().contains(plugin)) {
            throw new java.sql.SQLInvalidAuthorizationSpecException("the server switches the "
                    + "login to " + plugin + ", which disabledAuthenticationPlugins excludes; "
                    + "nothing was sent", "28000");
        }
    }

    /** The answer to a plugin switch - the same computation, a new packet. */
    private void sendAuthResponse(Settings settings, String plugin, MemorySegment scramble)
            throws SQLException, IOException {
        channel.nextPacketCarriesTheCredential();
        WireBuffer out = channel.beginPacket();
        int at = out.position();
        try (SecretScope password = SecretScope.fromProvider(settings.secret())) {
            // Room for a hash or, inside TLS, the secret itself - which can be
            // longer than any hash: an RDS IAM token is some 370 bytes, and a
            // fixed 256 broke every IAM login (found against RDS, 26.09.2026).
            out.putZeroes(Math.max(256, password.length() + 1));
            out.position(at);
            if (password.length() > 0) {
                refuseFastHash(settings, authenticatedServer(settings), plugin);
            }
            int written = switch (plugin) {
                case "mysql_native_password" -> NativePassword.response(
                        password.secret(), 0, password.length(), scramble, 0, out.segment(), at);
                case "caching_sha2_password" -> CachingSha2Password.response(
                        password.secret(), 0, password.length(), scramble, 0, out.segment(), at);
                case "sha256_password", "mysql_clear_password" -> {
                    if (!channel.isEncrypted() && plugin.equals("mysql_clear_password")) {
                        // No key exchange for this one, as for the first answer:
                        // an empty answer would only end in "access denied".
                        throw new SQLException(
                                "the server asked for mysql_clear_password, which sends the "
                                + "password in the clear - seclume refuses that on an "
                                + "unencrypted connection. Use tls=verify-full.", "28000");
                    }
                    if (!channel.isEncrypted()) {
                        yield 0;     // the key exchange follows, see handleAuthMoreData
                    }
                    refuseCleartext(settings, authenticatedServer(settings), plugin);
                    yield writeClearPassword(password, out, at);
                }
                default -> throw new SQLException(
                        "the server switched to the authentication plugin '" + plugin
                        + "', which seclume does not implement", "08004");
            };
            out.position(at + written);
        }
        channel.end();
        channel.flush();
    }

    private static void writeConnectAttributes(WireBuffer out, String applicationName) {
        int lengthAt = out.position();
        out.putByte((byte) 0);
        int start = out.position();
        MyPackets.writeLengthEncodedString(out, "_client_name");
        MyPackets.writeLengthEncodedString(out, "seclume");
        MyPackets.writeLengthEncodedString(out, "program_name");
        MyPackets.writeLengthEncodedString(out, applicationName);
        int length = out.position() - start;
        if (length > 250) {
            throw new IllegalStateException("the connection attributes do not fit in one byte");
        }
        out.putByteAt(lengthAt, (byte) length);
    }

    /**
     * The server's refusal of the login, with the password taken out of it
     * first. sha256_password and caching_sha2_password over TLS, and
     * mysql_clear_password, send the password itself; a server - or one in
     * the middle given it - may repeat it in its refusal, and the message
     * would have it on the heap and in every log. The secret is read again
     * into native memory for this, and the packet masked before it is text;
     * where it cannot be read, the message is withheld whole.
     */
    private static SQLException readLoginError(WireBuffer in, Settings settings) {
        int from = in.position();
        int length = in.limit() - from;
        try (SecretScope secret = SecretScope.fromProvider(settings.secret())) {
            space.seclume.internal.EchoMask.mask(in.segment().asSlice(from, length), length,
                    secret.secret(), secret.length());
        } catch (RuntimeException unreadable) {
            // Past the error number and the SQLState: the text goes, the codes stay.
            int text = Math.min(length, 9);
            in.segment().asSlice(from + text, length - text).fill((byte) '*');
        }
        return MySession.readError(in, "the server rejected the login");
    }
}
