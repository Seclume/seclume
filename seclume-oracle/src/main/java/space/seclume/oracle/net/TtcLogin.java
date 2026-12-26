package space.seclume.oracle.net;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.sql.SQLException;

import space.seclume.internal.Entropy;
import space.seclume.internal.SecretMemoryArena;
import space.seclume.internal.WireBuffer;
import space.seclume.oracle.auth.O5Login;
import space.seclume.oracle.auth.O5Login12c;
import space.seclume.secret.SecretProvider;
import space.seclume.secret.SecretScope;

/**
 * The second login stage - the one that touches the password.
 *
 * <p>Everything before this was preparation; here the password is used, and
 * this is the piece the whole library exists for. It never becomes a
 * {@code String}, never a {@code char[]}, never a heap {@code byte[]}: it comes
 * out of its source into native memory, is run through PBKDF2, AES and hex
 * there, and that memory is wiped afterwards.
 *
 * <p>The derivation, for a 32-byte session key:
 *
 * <ol>
 *   <li>{@code passwordKey = PBKDF2-SHA512(password, AUTH_VFR_DATA ‖
 *       "AUTH_PBKDF2_SPEEDY_KEY", AUTH_PBKDF2_VGEN_COUNT, 64)}</li>
 *   <li>{@code passwordHash = SHA512(passwordKey ‖ AUTH_VFR_DATA)[0..32]}</li>
 *   <li>the server's {@code AUTH_SESSKEY} decrypted with it gives its half;
 *       the client rolls its own 32 bytes and sends them encrypted the same
 *       way</li>
 *   <li>{@code comboKey = PBKDF2-SHA512(hex(clientHalf ‖ serverHalf),
 *       AUTH_PBKDF2_CSK_SALT, AUTH_PBKDF2_SDER_COUNT, 32)} - the halves as
 *       <b>upper-case hex text</b>, which is the detail that no description of
 *       this protocol mentions</li>
 *   <li>{@code AUTH_PASSWORD = hex(AES-CBC(comboKey, 16 random bytes ‖
 *       password))}</li>
 *   <li>{@code AUTH_PBKDF2_SPEEDY_KEY = hex(AES-CBC(comboKey, 16 random bytes ‖
 *       passwordKey))} - with this the server can check the password next time
 *       without the 4096 rounds</li>
 * </ol>
 *
 * <p>Established by measurement, not by guessing: see
 * {@code PROVENANCE.md}.
 */
public final class TtcLogin {

    /** The login mode of the second stage. */
    private static final int AUTH_MODE_PHASE_TWO = 0x0101;
    /** The salt that goes in front of an encrypted value. */
    private static final int SALT_LENGTH = 16;
    /** How many pairs the second stage sends with the 12c verifier; 11g has no speedy key. */
    private static final int PAIR_COUNT = 8;
    /** How many bytes of the speedy key travel. */
    private static final int SPEEDY_KEY_BYTES = 80;
    /**
     * The most PBKDF2 rounds this client will run for a server that asks.
     *
     * <p>Oracle asks for 4096 in the generation and 3 in the derivation.
     * The number comes off the wire, and both ends of it are a weapon: a
     * <b>0</b> reaches the JDK as "iterations must be at least 1" - an
     * {@code IllegalArgumentException} out of {@code getConnection}, which is
     * not a failure a pool can act on - and a <b>2,000,000,000</b> is a
     * server telling a client to spend an hour on a login it will then
     * refuse. Both were found by the login sweep, in the same run.
     */
    private static final int MOST_ITERATIONS = 1_000_000;
    /** The most pairs the answer to the second stage may carry; Oracle sends about thirty. */
    private static final int MOST_ANSWER_PAIRS = 1024;
    /** Oracle's identifier for AL32UTF8. */
    private static final String CHARSET = "873";
    /** How the session shows up in the server's own view of its clients. */
    private static final String DRIVER_NAME = "seclume thin : 0.1";
    /** The version as a packed number, the way Oracle counts. */
    private static final String DRIVER_VERSION = "67117056";
    /**
     * Sessions start in the JVM's zone, as with ojdbc: a region name such as
     * {@code Europe/Vienna} when the JVM has one, so daylight saving follows,
     * otherwise the current offset.
     */
    static String alterTimeZone() {
        java.time.ZoneId zone = java.time.ZoneId.systemDefault();
        String id = zone.getId();
        String name = id.indexOf('/') > 0 && !id.startsWith("Etc/")
                ? id
                : zone.getRules().getOffset(java.time.Instant.now()).getId()
                        .replace("Z", "+00:00");
        return "ALTER SESSION SET TIME_ZONE='" + name + "'\0";
    }

    private TtcLogin() {
    }

    /**
     * Sends the second stage and reads the answer.
     *
     * <p>The password lives from the first line of this method to the last,
     * and only in native memory. What the caller keeps is a
     * {@link SecretProvider} - the source, not the secret.
     */
    public static void phaseTwo(NsChannel channel, String user, SecretProvider secret,
                                TtcAuth.Challenge challenge, String connectString)
            throws IOException, SQLException {
        phaseTwo(channel, user, secret, challenge, connectString, false);
    }

    /**
     * The same, and with {@code legacyVerifier11g} an account that has only
     * the 11g verifier may log in too.
     */
    public static void phaseTwo(NsChannel channel, String user, SecretProvider secret,
                                TtcAuth.Challenge challenge, String connectString,
                                boolean legacyVerifier11g)
            throws IOException, SQLException {
        if (!challenge.is12c()) {
            int type = challenge.verifierType();
            if (type != O5Login12c.VERIFIER_TYPE_11G_1 && type != O5Login12c.VERIFIER_TYPE_11G_2) {
                // The 10g verifier (DES) or one nobody knows: a SHA-1 key
                // derived for it would only end in ORA-01017, which sends
                // people to reset passwords that are right.
                throw new IOException("this account has a password verifier seclume does not "
                        + "implement (0x" + Integer.toHexString(type) + "); reset the password "
                        + "so the server keeps a 12c verifier");
            }
            if (!legacyVerifier11g) {
                throw new IOException("this account has only the 11g verifier (0x"
                        + Integer.toHexString(challenge.verifierType())
                        + "), a SHA-1 hash that seclume does not use unless asked to;"
                        + " allow it with legacyVerifier=11g, or reset the password"
                        + " so the server keeps a 12c verifier");
            }
            phaseTwo11g(channel, user, secret, challenge, connectString);
            return;
        }
        int keyLength = challenge.sessionKey().length() / 2;
        if (keyLength != O5Login12c.SESSION_KEY_LENGTH_32) {
            throw new IOException("the server sent a session key of " + keyLength
                    + " bytes; seclume has only established the 32-byte derivation");
        }
        checkIterations("AUTH_PBKDF2_VGEN_COUNT", challenge.generationCount());
        // The verifier's rounds are what an offline guess against AUTH_PASSWORD
        // costs - a server, or whoever sits between where TLS does not prove
        // the server, that asks for one makes each guess 4096 times cheaper.
        int fewest = fewestGenerationRounds();
        if (challenge.generationCount() < fewest) {
            throw new IOException("the server asked for " + challenge.generationCount()
                    + " rounds in AUTH_PBKDF2_VGEN_COUNT; Oracle's own is 4096, and seclume "
                    + "takes no fewer than " + fewest + " (" + MIN_GENERATION_ROUNDS_PROPERTY
                    + " lowers it for a server set so on purpose)");
        }
        checkIterations("AUTH_PBKDF2_SDER_COUNT", challenge.derivationCount());

        // The combo key outlives the password by one round trip: the server's
        // answer carries its proof, made with that key (checkServerProof).
        try (SecretScope proofKey = SecretScope.allocate(O5Login12c.COMBO_KEY_LENGTH)) {
            sendPhaseTwo12c(channel, user, secret, challenge, connectString, keyLength,
                    proofKey.segment());
            readAnswer(channel, proofKey.segment(), O5Login12c.COMBO_KEY_LENGTH);
        }
    }

    /** The second stage with the 12c verifier, sent; its combo key copied to {@code proofKey}. */
    private static void sendPhaseTwo12c(NsChannel channel, String user, SecretProvider secret,
                                        TtcAuth.Challenge challenge, String connectString,
                                        int keyLength, MemorySegment proofKey)
            throws IOException {
        try (Arena arena = SecretMemoryArena.ofConfined();
             SecretScope password = SecretScope.fromProvider(secret)) {
            MemorySegment verifier = hexToBytes(arena, challenge.salt());
            MemorySegment cskSalt = hexToBytes(arena, challenge.saltForComboKey());
            MemorySegment serverEncrypted = hexToBytes(arena, challenge.sessionKey());

            MemorySegment passwordKey = arena.allocate(O5Login12c.DERIVED_LENGTH);
            MemorySegment passwordHash = arena.allocate(O5Login12c.PASSWORD_HASH_LENGTH);
            MemorySegment serverHalf = arena.allocate(keyLength);
            MemorySegment clientHalf = arena.allocate(keyLength);
            MemorySegment clientEncrypted = arena.allocate(keyLength);
            MemorySegment comboKey = arena.allocate(O5Login12c.COMBO_KEY_LENGTH);
            MemorySegment salt = arena.allocate(SALT_LENGTH);
            try {
                O5Login12c.passwordKey(password.secret(), 0, password.length(),
                        verifier, 0, (int) verifier.byteSize(),
                        challenge.generationCount(), passwordKey, 0);
                O5Login12c.passwordHashFrom(passwordKey, 0, verifier, 0,
                        (int) verifier.byteSize(), passwordHash, 0);

                O5Login12c.decryptSessionKey(passwordHash, 0, serverEncrypted, 0,
                        keyLength, serverHalf, 0);
                Entropy.fill(clientHalf);
                O5Login12c.encryptSessionKey(passwordHash, 0, clientHalf, 0,
                        keyLength, clientEncrypted, 0);

                O5Login12c.comboKey32(clientHalf, 0, serverHalf, 0,
                        cskSalt, 0, (int) cskSalt.byteSize(),
                        challenge.derivationCount(), comboKey, 0);
                MemorySegment.copy(comboKey, 0, proofKey, 0,
                        O5Login12c.COMBO_KEY_LENGTH);

                WireBuffer out = channel.beginData();
                putHeader(out, user, PAIR_COUNT);
                putHexPair(out, "AUTH_SESSKEY", clientEncrypted, keyLength, 1);

                Entropy.fill(salt);
                putEncryptedPair(out, "AUTH_PBKDF2_SPEEDY_KEY", comboKey, salt,
                        passwordKey, O5Login12c.DERIVED_LENGTH, SPEEDY_KEY_BYTES * 2);

                Entropy.fill(salt);
                putEncryptedPair(out, "AUTH_PASSWORD", comboKey, salt,
                        password.secret(), password.length(), Integer.MAX_VALUE);

                putSessionPairs(out, connectString);
                channel.sendData();
            } finally {
                // Everything derived from the password goes too - the hash is
                // as good as the password for this server.
                passwordKey.fill((byte) 0);
                passwordHash.fill((byte) 0);
                serverHalf.fill((byte) 0);
                clientHalf.fill((byte) 0);
                comboKey.fill((byte) 0);
                salt.fill((byte) 0);
            }
        }
    }

    /**
     * The second stage with the 11g verifier - for accounts whose password was
     * last set where only that one is kept, as on Oracle 11g itself.
     *
     * <ol>
     *   <li>{@code key = SHA1(password ‖ AUTH_VFR_DATA) ‖ 0000} - AES-192</li>
     *   <li>the server's 48-byte {@code AUTH_SESSKEY} decrypted with it; the
     *       client's 48 random bytes encrypted the same way</li>
     *   <li>{@code comboKey = MD5(x[0..16]) ‖ MD5(x[16..24])}, first 24
     *       bytes, where {@code x} is bytes 16 to 40 of both halves XORed</li>
     *   <li>{@code AUTH_PASSWORD = hex(AES-CBC(comboKey, 16 random bytes ‖
     *       password))} - no speedy key, there is no PBKDF2 to skip</li>
     * </ol>
     *
     * <p>Only reached when the configuration asks for it by name: the hash
     * the server keeps for such an account is a single SHA-1 round.
     */
    private static void phaseTwo11g(NsChannel channel, String user, SecretProvider secret,
                                    TtcAuth.Challenge challenge, String connectString)
            throws IOException, SQLException {
        int keyLength = challenge.sessionKey().length() / 2;
        if (keyLength != O5Login12c.SESSION_KEY_LENGTH) {
            throw new IOException("the server sent an 11g session key of " + keyLength
                    + " bytes; the 11g verifier uses " + O5Login12c.SESSION_KEY_LENGTH);
        }
        try (SecretScope proofKey = SecretScope.allocate(O5Login.KEY_LENGTH)) {
            sendPhaseTwo11g(channel, user, secret, challenge, connectString, keyLength,
                    proofKey.segment());
            readAnswer(channel, proofKey.segment(), O5Login.KEY_LENGTH);
        }
    }

    /** The second stage with the 11g verifier, sent; its combo key copied to {@code proofKey}. */
    private static void sendPhaseTwo11g(NsChannel channel, String user, SecretProvider secret,
                                        TtcAuth.Challenge challenge, String connectString,
                                        int keyLength, MemorySegment proofKey)
            throws IOException {
        try (Arena arena = SecretMemoryArena.ofConfined();
             SecretScope password = SecretScope.fromProvider(secret)) {
            MemorySegment verifier = hexToBytes(arena, challenge.salt());
            MemorySegment serverEncrypted = hexToBytes(arena, challenge.sessionKey());

            MemorySegment passwordHash = arena.allocate(O5Login.KEY_LENGTH);
            MemorySegment serverHalf = arena.allocate(keyLength);
            MemorySegment clientHalf = arena.allocate(keyLength);
            MemorySegment clientEncrypted = arena.allocate(keyLength);
            MemorySegment comboKey = arena.allocate(O5Login12c.COMBO_KEY_LENGTH);
            MemorySegment salt = arena.allocate(SALT_LENGTH);
            try {
                O5Login.deriveKey(password.secret(), 0, password.length(),
                        verifier, 0, (int) verifier.byteSize(), passwordHash, 0);
                O5Login.decryptSessionKey(passwordHash, 0, serverEncrypted, 0,
                        keyLength, serverHalf, 0);
                Entropy.fill(clientHalf);
                O5Login.encryptSessionKey(passwordHash, 0, clientHalf, 0,
                        keyLength, clientEncrypted, 0);
                O5Login12c.comboKey(serverHalf, 0, clientHalf, 0, comboKey, 0);
                MemorySegment.copy(comboKey, 0, proofKey, 0, O5Login.KEY_LENGTH);

                WireBuffer out = channel.beginData();
                putHeader(out, user, PAIR_COUNT - 1);
                putHexPair(out, "AUTH_SESSKEY", clientEncrypted, keyLength, 1);
                Entropy.fill(salt);
                putEncryptedPair(out, "AUTH_PASSWORD", comboKey, O5Login.KEY_LENGTH, salt,
                        password.secret(), password.length(), Integer.MAX_VALUE);
                putSessionPairs(out, connectString);
                channel.sendData();
            } finally {
                passwordHash.fill((byte) 0);
                serverHalf.fill((byte) 0);
                clientHalf.fill((byte) 0);
                comboKey.fill((byte) 0);
                salt.fill((byte) 0);
            }
        }
    }

    /** The pairs after the credential, the same for both verifiers. */
    private static void putSessionPairs(WireBuffer out, String connectString) {
        TtcParameters.putPair(out, "SESSION_CLIENT_CHARSET", CHARSET, 0);
        TtcParameters.putPair(out, "SESSION_CLIENT_DRIVER_NAME", DRIVER_NAME, 0);
        TtcParameters.putPair(out, "SESSION_CLIENT_VERSION", DRIVER_VERSION, 0);
        // The time zone has to be set here, not later: a session that
        // starts in the server's zone and is moved afterwards has
        // already written timestamps in the wrong one.
        TtcParameters.putPair(out, "AUTH_ALTER_SESSION", alterTimeZone(), 1);
        TtcParameters.putPair(out, "AUTH_CONNECT_STRING", connectString, 0);
    }

    /**
     * A new session for {@code sessionUser}, opened through the session this
     * connection logged in with - Oracle's proxy authentication.
     *
     * <p>One call, and no credential in it: the server takes the session
     * named by {@code sessionId} and {@code serialNumber} - the ones the
     * login's answer gave, see NsChannel.sessionId - as the proof, and
     * opens the new one if that session's user may connect through to
     * {@code sessionUser} ({@code ALTER USER ... GRANT CONNECT THROUGH}).
     * Every call after it runs in the new session. Without the two numbers
     * the server refuses (ORA-01017). The reference driver sends the login's
     * {@code AUTH_SESSKEY} along; the server does not need it, and it is not
     * kept - it is what an offline guess at the password starts from.
     *
     * <p>The answer carries no proof of the password, and needs none: it
     * comes over the connection whose server proved itself at the login.
     *
     * @param sequence the call's sequence number
     */
    public static void sessionThrough(NsChannel channel, int sequence, String sessionUser,
                                      String sessionId, String serialNumber,
                                      String connectString)
            throws IOException, SQLException {
        if (sessionId == null || serialNumber == null) {
            throw new SQLException("the login's answer named no session, so no session can be "
                    + "opened through it", "08003");
        }
        WireBuffer out = channel.beginData();
        out.putByte((byte) TtcMessage.TYPE_FUNCTION);
        out.putByte((byte) TtcMessage.FUNC_AUTH_PHASE_TWO);
        out.putByte((byte) sequence);
        TtcParameters.putNumber(out, 0);                   // token number
        out.putByte((byte) 1);                             // a user follows
        TtcParameters.putNumber(out, sessionUser.length());
        TtcParameters.putNumber(out, AUTH_MODE_THROUGH);
        out.putByte((byte) 1);
        TtcParameters.putNumber(out, THROUGH_PAIR_COUNT);
        TtcParameters.putNumber(out, 1);
        TtcParameters.putText(out, sessionUser);
        TtcParameters.putPair(out, "AUTH_TERMINAL", "unknown", 0);
        TtcParameters.putPair(out, "AUTH_PROGRAM_NM", "seclume", 0);
        TtcParameters.putPair(out, "AUTH_MACHINE", "seclume", 0);
        TtcParameters.putPair(out, "AUTH_PID", "1", 0);
        TtcParameters.putPair(out, "AUTH_SESSION_ID", sessionId, 0);
        TtcParameters.putPair(out, "AUTH_SERIAL_NUM", serialNumber, 0);
        putSessionPairs(out, connectString);
        channel.sendData();
        // The answer names the new session; the one it was opened through is
        // what the next one is opened through as well, so it is kept.
        readAnswerKeeping(channel, sessionId, serialNumber);
    }

    /** Logon (0x0001) of a session opened through the current one (0x0400). */
    static final int AUTH_MODE_THROUGH = 0x0401;

    /** Six pairs of its own, five of putSessionPairs. */
    private static final int THROUGH_PAIR_COUNT = 11;

    /** Reads a login's answer and leaves the session the channel names as it was. */
    private static void readAnswerKeeping(NsChannel channel, String sessionId,
                                          String serialNumber)
            throws IOException, SQLException {
        try {
            readAnswer(channel);
        } finally {
            channel.keepSession(sessionId, serialNumber);
        }
    }

    /**
     * The second stage for a login the negotiation already authenticated -
     * Kerberos: no user, no password, no session key; the server knows who
     * this is from the ticket.
     */
    public static void phaseTwoExternal(NsChannel channel, String connectString)
            throws IOException, SQLException {
        WireBuffer out = channel.beginData();
        out.putByte((byte) TtcMessage.TYPE_FUNCTION);
        out.putByte((byte) TtcMessage.FUNC_AUTH_PHASE_TWO);
        TtcParameters.putNumberWide(out, 0, 2);            // no user
        TtcParameters.putNumber(out, 0);
        TtcParameters.putNumber(out, AUTH_MODE_EXTERNAL);
        out.putByte((byte) 1);
        TtcParameters.putNumber(out, 5);
        TtcParameters.putNumber(out, 1);
        TtcParameters.putPair(out, "SESSION_CLIENT_CHARSET", CHARSET, 0);
        TtcParameters.putPair(out, "SESSION_CLIENT_DRIVER_NAME", DRIVER_NAME, 0);
        TtcParameters.putPair(out, "SESSION_CLIENT_VERSION", DRIVER_VERSION, 0);
        TtcParameters.putPair(out, "AUTH_ALTER_SESSION", alterTimeZone(), 1);
        TtcParameters.putPair(out, "AUTH_CONNECT_STRING", connectString, 0);
        channel.sendData();
        readAnswer(channel);
    }

    /** The login mode without a user and password. */
    private static final int AUTH_MODE_EXTERNAL = 0x0001;

    /**
     * The fewest PBKDF2 rounds the 12c verifier may take, by default Oracle's
     * own 4096. Lower it only for a server that is set so on purpose.
     */
    public static final String MIN_GENERATION_ROUNDS_PROPERTY = "seclume.oracle.minVerifierRounds";

    static final int DEFAULT_MIN_GENERATION_ROUNDS = 4096;

    static int fewestGenerationRounds() throws IOException {
        String value = System.getProperty(MIN_GENERATION_ROUNDS_PROPERTY);
        if (value == null || value.isBlank()) {
            return DEFAULT_MIN_GENERATION_ROUNDS;
        }
        String number = value.strip();
        int rounds = digits(number, 7);
        if (rounds < 1 || rounds > MOST_ITERATIONS) {
            throw new IOException(MIN_GENERATION_ROUNDS_PROPERTY + " is a number of 1 to "
                    + MOST_ITERATIONS + ", not " + number);
        }
        return rounds;
    }

    /** {@code text} as a number of at most {@code most} plain digits, or -1 when it is not one. */
    private static int digits(String text, int most) {
        if (text.isEmpty() || text.length() > most
                || !text.chars().allMatch(c -> c >= '0' && c <= '9')) {
            return -1;
        }
        try {
            return Integer.parseInt(text);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /**
     * A round count the server asked for, before it reaches a key derivation.
     *
     * <p>Checked here rather than inside the derivation because this is the
     * layer that knows the number came off the wire. An unreadable value
     * arrives as a zero - {@link TtcAuth} parses these leniently, and it
     * should - so zero and "the server said something that is not a number"
     * are the same case, and both are a server this client will not follow.
     */
    private static void checkIterations(String name, int count) throws IOException {
        if (count < 1 || count > MOST_ITERATIONS) {
            throw new IOException("the server asked for " + count + " rounds in "
                    + name + "; seclume runs between 1 and " + MOST_ITERATIONS);
        }
    }

    /** The header of the second stage - the pairs follow the user name. */
    private static void putHeader(WireBuffer out, String user, int pairCount) {
        out.putByte((byte) TtcMessage.TYPE_FUNCTION);
        out.putByte((byte) TtcMessage.FUNC_AUTH_PHASE_TWO);
        // Two bytes, not one: the reference client writes this first field
        // with a fixed width, and a minimal encoding shifts everything after
        // it. Found by comparing the bytes, not by reading a description.
        TtcParameters.putNumberWide(out, 1, 2);
        TtcParameters.putNumber(out, user.length());
        TtcParameters.putNumber(out, AUTH_MODE_PHASE_TWO);
        out.putByte((byte) 1);                     // the one field that is not a number
        TtcParameters.putNumber(out, pairCount);
        TtcParameters.putNumber(out, 1);
        TtcParameters.putText(out, user);
    }

    /**
     * A pair whose value is upper-case hex of native bytes.
     *
     * <p>The hex is written straight into the send buffer - there is no
     * {@code String} in between, because for the session key there must not
     * be one.
     */
    private static void putHexPair(WireBuffer out, String name, MemorySegment value,
                                   int length, long flags) {
        TtcParameters.putNumber(out, name.length());
        TtcParameters.putText(out, name);
        TtcParameters.putNumber(out, length * 2L);
        out.putByte((byte) (length * 2));
        for (int i = 0; i < length; i++) {
            int b = value.get(java.lang.foreign.ValueLayout.JAVA_BYTE, i) & 0xff;
            out.putByte(hexDigit(b >>> 4));
            out.putByte(hexDigit(b & 0x0f));
        }
        TtcParameters.putNumber(out, flags);
    }

    /**
     * A pair whose value is salt and content, AES-encrypted and hex-encoded.
     *
     * <p>The encryption happens in a scratch buffer that is wiped afterwards,
     * and only the hex text reaches the send buffer - which then goes over the
     * wire and is overwritten by the next message.
     */
    private static void putEncryptedPair(WireBuffer out, String name, MemorySegment comboKey,
                                         MemorySegment salt, MemorySegment content,
                                         int contentLength, int maxHexLength) {
        putEncryptedPair(out, name, comboKey, O5Login12c.COMBO_KEY_LENGTH, salt, content,
                contentLength, maxHexLength);
    }

    /** The same under a combo key of {@code keyLength} bytes - 24 for the 11g verifier. */
    private static void putEncryptedPair(WireBuffer out, String name, MemorySegment comboKey,
                                         int keyLength, MemorySegment salt, MemorySegment content,
                                         int contentLength, int maxHexLength) {
        int room = (SALT_LENGTH + contentLength + 16) * 2;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment hex = arena.allocate(room);
            try {
                int written = O5Login12c.encryptedPassword(comboKey, 0, keyLength, content, 0,
                        contentLength, salt, 0, hex, 0);
                int length = Math.min(written, maxHexLength);
                TtcParameters.putNumber(out, name.length());
                TtcParameters.putText(out, name);
                TtcParameters.putNumber(out, length);
                out.putByte((byte) length);
                out.putBytes(hex, 0, length);
                TtcParameters.putNumber(out, 0);
            } finally {
                hex.fill((byte) 0);
            }
        }
    }

    private static byte hexDigit(int value) {
        return (byte) (value < 10 ? '0' + value : 'A' + value - 10);
    }

    /** Hex text from the server into native bytes. */
    private static MemorySegment hexToBytes(Arena arena, String hex) {
        MemorySegment out = arena.allocate(hex.length() / 2);
        for (int i = 0; i < hex.length() / 2; i++) {
            int high = Character.digit(hex.charAt(i * 2), 16);
            int low = Character.digit(hex.charAt(i * 2 + 1), 16);
            out.set(java.lang.foreign.ValueLayout.JAVA_BYTE, i, (byte) ((high << 4) | low));
        }
        return out;
    }

    /**
     * Reads the answer to the second stage.
     *
     * <p>A successful login is answered with parameters about the session; a
     * failed one with an error message. Anything else means the message was
     * malformed - and then it is better to say so than to carry on with a
     * session that may not exist.
     */
    private static void readAnswer(NsChannel channel) throws IOException, SQLException {
        readAnswer(channel, null, 0);
    }

    /**
     * The same, and with a combo key the server's answer has to carry its
     * proof of the password - see {@link #checkServerProof}.
     */
    private static void readAnswer(NsChannel channel, MemorySegment comboKey, int keyLength)
            throws IOException, SQLException {
        // A refused login arrives behind a marker handshake, like every other
        // failure in this protocol - see NsChannel.answerMarkers. Without this
        // the driver reported "the login failed" with SQLState 08001, which
        // says the connection is at fault and sends a host list on to the next
        // server, where the same password is refused again.
        int packetType = channel.answerMarkers(channel.nextPacket());
        if (packetType != NsPacket.TYPE_DATA) {
            throw new IOException("expected a DATA packet after the login, got "
                    + NsPacket.typeName(packetType));
        }
        WireBuffer in = channel.packet();
        int end = in.limit();
        for (int at = in.position(); at < end; at++) {
            int type = in.getByte(at) & 0xff;
            if (type == TtcMessage.TYPE_ERROR) {
                String said = serverSaid(in, at, end);
                throw new SQLException(said == null
                        ? "the server refused the login"
                        : "the server refused the login: " + said, "28000");
            }
            if (type == TtcMessage.TYPE_PARAMETER) {
                if (comboKey == null) {
                    java.util.List<TtcParameters.Pair> pairs =
                            TtcAuth.parametersAt(in, at, MOST_ANSWER_PAIRS);
                    channel.instance(pairs == null ? null
                            : space.seclume.oracle.OracleInstance.of(pairs));
                    channel.loggedIn(pairs);
                    return;
                }
                // The same message the login has always taken for the
                // success, now read: the server's answer has some thirty
                // pairs about the session, its proof among them. Not searched
                // for further on - past this point an error byte could be any
                // byte of a pair: the first version of this check searched on,
                // and the Oracle job's logins came back "refused".
                java.util.List<TtcParameters.Pair> pairs =
                        TtcAuth.parametersAt(in, at, MOST_ANSWER_PAIRS);
                if (pairs == null) {
                    throw new IOException("the server's answer to the login could not be read, "
                            + "so its proof of the password could not be checked");
                }
                checkServerProof(pairs, comboKey, keyLength);
                channel.instance(space.seclume.oracle.OracleInstance.of(pairs));
                channel.loggedIn(pairs);
                return;
            }
        }
        throw new IOException("the server neither confirmed nor refused the login");
    }

    /**
     * {@code AUTH_SVR_RESPONSE}: the server's proof that it knows the
     * password, required before the login counts.
     *
     * <p>The client proves itself with {@code AUTH_PASSWORD}; this is the
     * other direction, and until 20.10.2026 nothing looked at it. Whatever
     * answered the second stage with a parameter message was taken for the
     * database - it never needed the password - and the session that
     * followed, statements and all, went to it. PostgreSQL's SCRAM has the
     * same check in its final message, and it is enforced there.
     */
    private static void checkServerProof(java.util.List<TtcParameters.Pair> pairs,
                                         MemorySegment comboKey, int keyLength)
            throws SQLException {
        String proof = null;
        for (TtcParameters.Pair pair : pairs) {
            if ("AUTH_SVR_RESPONSE".equals(pair.name())) {
                proof = pair.value();
            }
        }
        if (proof == null || proof.isEmpty()) {
            throw new java.sql.SQLInvalidAuthorizationSpecException("the server accepted the "
                    + "login without proving that it knows the password (no AUTH_SVR_RESPONSE) "
                    + "- refused as a server that may not be the database", "28000");
        }
        boolean proved;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment bytes = hexOrNull(arena, proof);
            proved = bytes != null && O5Login12c.serverProofMatches(comboKey, 0, keyLength,
                    bytes, 0, (int) bytes.byteSize());
        }
        if (!proved) {
            throw new java.sql.SQLInvalidAuthorizationSpecException("the server could not "
                    + "prove that it knows the password (AUTH_SVR_RESPONSE does not match) - "
                    + "refused as a server that may not be the database", "28000");
        }
    }

    /** Hex text into bytes, or null for anything that is not even-length hex. */
    private static MemorySegment hexOrNull(Arena arena, String hex) {
        if (hex.length() % 2 != 0) {
            return null;
        }
        MemorySegment out = arena.allocate(Math.max(1, hex.length() / 2));
        for (int i = 0; i < hex.length() / 2; i++) {
            int high = Character.digit(hex.charAt(i * 2), 16);
            int low = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (high < 0 || low < 0) {
                return null;
            }
            out.set(java.lang.foreign.ValueLayout.JAVA_BYTE, i, (byte) ((high << 4) | low));
        }
        return out.asSlice(0, hex.length() / 2);
    }

    /**
     * The server's own sentence about why the login failed.
     *
     * <p><b>Why the text and not the field.</b> The number is in the message
     * too - {@code 02 03 f9} is 1017 - and reading it would mean walking the
     * fields of a TTC error, which is written for the errors a statement
     * produces and has a different shape here. A parser that is slightly wrong
     * about a failure turns it into a second failure, and the second one is
     * the one nobody can diagnose. So this looks for the sentence the server
     * already wrote, and finds it or gives up quietly.
     *
     * <p>The find checks itself: the byte in front of the text is its length,
     * and the text starts with {@code ORA-}. If either does not hold, this was
     * not the message and {@code null} is the honest answer.
     *
     * <p>Worth having because these are not the same problem:
     * {@code ORA-01017} is a wrong password, {@code ORA-28000} a locked
     * account, {@code ORA-28001} an expired one. Retrying helps with none of
     * them and the right action differs for each, which an operator cannot
     * choose from "the server refused the login".
     */
    private static String serverSaid(WireBuffer in, int from, int end) {
        for (int at = from; at + 4 < end; at++) {
            if (in.getByte(at) != 'O' || in.getByte(at + 1) != 'R'
                    || in.getByte(at + 2) != 'A' || in.getByte(at + 3) != '-') {
                continue;
            }
            if (at == 0) {
                return null;
            }
            int length = in.getByte(at - 1) & 0xff;
            if (length < 5 || at + length > end) {
                return null;
            }
            int keep = in.position();
            try {
                in.position(at);
                return in.readString(length).strip();
            } catch (RuntimeException unreadable) {
                // An error must never become a second error while it is being
                // read. The caller still reports the refusal, without the why.
                return null;
            } finally {
                in.position(keep);
            }
        }
        return null;
    }
}
