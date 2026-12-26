package space.seclume.secret;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import space.seclume.internal.JsonOff;
import space.seclume.internal.SecretFetch;

/**
 * A secret from HashiCorp Vault, read without it becoming a {@code String}.
 *
 * <p>The Vault Java driver, like every other client, answers with a
 * {@code Map<String, String>}. The password is in it, on the heap, for as long
 * as the garbage collector takes - which for a library whose whole point is
 * that it is not there is a strange way to end. So the HTTP is
 * {@link SecretFetch} and the JSON is {@link JsonOff}: the answer lands in
 * native memory and the one field asked for is copied out of it into the
 * caller's segment. The rest of the response is wiped when the fetch returns.
 *
 * <h2>Both engines</h2>
 *
 * <p>The path decides, and the shape of the answer is detected rather than
 * configured:
 *
 * <ul>
 *   <li>{@code secret/data/app} - KV v2, a static secret at
 *       {@code data.data.<field>}, no lease.
 *   <li>{@code database/creds/app} - the <b>database secrets engine</b>, at
 *       {@code data.<field>}, with a {@code lease_duration}. Each request
 *       creates a new database user.
 * </ul>
 *
 * <h2>Why it caches, and why that is not laziness</h2>
 *
 * <p>A provider is normally asked once per physical connection. Against
 * {@code database/creds} that would create <b>one database user per
 * connection</b> and leave every one of them behind until its lease ran out -
 * a pool of sixteen would quietly accumulate hundreds of roles. So the
 * credential is fetched once and reused until it is close to expiring, which
 * is also how Vault expects its clients to behave.
 *
 * <p>The cached credential lives in a {@link SecretScope} - native, locked,
 * zeroed when this provider is closed or when it is replaced by a newer one.
 *
 * <h2>The part nobody else has</h2>
 *
 * <p>{@link #credentialsValidUntil()} reports when the credential stops
 * working, so {@code seclume-pool} can retire connections <b>before</b> they
 * start failing instead of after. Dynamic credentials without that are a
 * scheduled outage; with it they are just credentials.
 *
 * <h2>The user, the renewal, the revocation</h2>
 *
 * <p>A credential from {@code database/creds} is a user and its password, and
 * the user is a new one each time: {@link #currentUser()} hands it to the
 * driver, which logs in with it ({@link DynamicUser}). Halfway through the
 * lease the lease is <b>renewed</b> ({@code sys/leases/renew}) - the same
 * user, longer - for as long as Vault extends it; only when the role's
 * {@code max_ttl} caps the renewal is a new user fetched. When the provider
 * is closed the lease is <b>revoked</b>, and Vault drops the user then rather
 * than at the end of its lease.
 *
 * <p>The Vault token itself is a secret and comes from another provider - a
 * file a Vault Agent keeps fresh, an agent socket - or from a
 * {@link VaultLogin}, which logs in with the workload's Kubernetes or JWT
 * identity or an AppRole and holds the token it gets in native memory. It is
 * written into the request from native memory and never concatenated into a
 * header string. A token from a login takes its leases with it when it ends,
 * so its end bounds {@link #credentialsValidUntil()} as well.
 */
public final class VaultSecretProvider implements SecretProvider, ExpiringCredentials,
        DynamicUser {

    /** Fetch again once the remaining lease is under this fraction of its length. */
    private static final double REFRESH_AT = 0.5;
    /** And never later than this before the end, however long the lease is. */
    private static final Duration LATEST_REFRESH = Duration.ofSeconds(30);

    private final String host;
    private final int port;
    private final boolean verify;
    private final int timeoutMillis;
    private final String path;
    private final String field;
    private final String namespace;
    private final SecretProvider token;
    private final int maxLength;
    private final Clock clock;

    /** Ten years. See {@link #refresh}. */
    static final long MAX_LEASE_SECONDS = 10L * 366 * 24 * 3600;

    /**
     * How long a KV secret is used before it is read again:
     * {@code seclume.vault.kvMaxAgeSeconds} (60), at least one second. Read
     * when it is needed - it was read once, when the class was loaded, so a
     * setting made after that was ignored.
     */
    static java.time.Duration staticMaxAge() {
        return java.time.Duration.ofSeconds(Math.max(1,
                Long.getLong("seclume.vault.kvMaxAgeSeconds", 60)));
    }
    /** The credential in hand, or {@code null} before the first fetch. */
    private SecretScope cached;
    private Instant fetchedAt;
    private Instant validUntil;
    private boolean closed;
    /** The lease of the credential in hand - an id, not a secret - and its length as granted. */
    private String leaseId;
    private long leaseSeconds;
    /** The database user of the credential in hand, from {@code data.username}; or null. */
    private String username;
    /** Set when the user was handed out: the password read next is that user's, unchanged. */
    private boolean userHandedOut;
    /**
     * Which credential each thread was handed the user of. Two logins at a
     * refresh: one took user U1, the other's currentUser() fetched U2 and P2,
     * and the first then read P2 - a login that failed. The thread's own
     * user's password is written, the one before kept for that.
     */
    private final ThreadLocal<Long> handedGeneration = new ThreadLocal<>();
    private long generation;
    private SecretScope previousCredential;
    private long previousGeneration = -1;
    /**
     * With a {@link VaultLogin}: the login the credential in hand was fetched
     * under. Vault revokes a lease together with the token that created it,
     * so that token's end is the credential's end too.
     */
    private long tokenGeneration;

    /**
     * @param address   the Vault address, e.g. {@code https://vault:8200}
     * @param path      the secret path without the {@code /v1/} prefix
     * @param field     which field of the answer holds the secret
     * @param token     where the Vault token comes from
     * @param namespace a Vault Enterprise namespace, or {@code null}
     * @param verify    whether to check Vault's certificate - {@code false}
     *                  only for a development server, and it has to be said
     */
    public VaultSecretProvider(String address, String path, String field, SecretProvider token,
            String namespace, boolean verify, int timeoutMillis, int maxLength) {
        this(address, path, field, token, namespace, verify, timeoutMillis, maxLength,
                Clock.systemUTC());
    }

    /** The same with a clock of the caller's choosing - for the tests. */
    public VaultSecretProvider(String address, String path, String field, SecretProvider token,
            String namespace, boolean verify, int timeoutMillis, int maxLength, Clock clock) {
        URI uri = URI.create(address);
        if (!"https".equalsIgnoreCase(uri.getScheme()) && !"http".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException(
                    "the Vault address must be http:// or https://, not " + address);
        }
        if ("http".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("refusing to fetch a secret over plain http. "
                    + "Vault over http means the token and the password travel in the clear, "
                    + "which is worse than the file this was meant to replace");
        }
        this.host = uri.getHost();
        this.port = uri.getPort() > 0 ? uri.getPort() : 8200;
        this.verify = verify;
        this.timeoutMillis = timeoutMillis;
        this.path = path.startsWith("/") ? path.substring(1) : path;
        this.field = field;
        this.namespace = namespace;
        this.token = token;
        this.maxLength = maxLength;
        this.clock = clock;
        space.seclume.internal.Checkpoint.register(this, VaultSecretProvider::forgetCached);
    }

    /**
     * Wipes the cached credential; the next read fetches it again. Called
     * before a checkpoint, so that the image does not carry it.
     */
    private synchronized void forgetCached() {
        if (cached != null) {
            SecretScope wiped = cached;
            cached = null;
            validUntil = null;
            wiped.close();
        }
        if (previousCredential != null) {
            previousCredential.close();
            previousCredential = null;
        }
    }

    @Override
    public int maxSecretLength() {
        return maxLength;
    }

    @Override
    public int writeSecret(MemorySegment target) {
        synchronized (lending) {
            if (lent != null) {
                return copy(lent, target);
            }
        }
        return writeCurrent(target);
    }

    /**
     * What the others take while one thread asks Vault again: a secret that has no end and no
     * user of its own. They all waited for that one, and for as long as Vault said nothing it
     * was the timeout for each connection - to be told that the one in hand is used.
     */
    private SecretScope lent;
    private final Object lending = new Object();

    private void lend(SecretScope secret) {
        synchronized (lending) {
            lent = secret;
        }
    }

    private int copy(SecretScope secret, MemorySegment target) {
        int length = secret.length();
        if (length > target.byteSize()) {
            throw new SecretUnavailableException("the secret from " + path + " is " + length
                    + " bytes and does not fit into the " + target.byteSize() + " provided");
        }
        MemorySegment.copy(secret.segment(), 0, target, 0, length);
        return length;
    }

    private synchronized int writeCurrent(MemorySegment target) {
        if (closed) {
            throw new SecretUnavailableException("this Vault provider is closed");
        }
        Long mine = handedGeneration.get();
        handedGeneration.remove();
        if (mine != null && mine != generation && mine == previousGeneration
                && previousCredential != null) {
            // This thread's user is the one before: its password, not the new one.
            return copy(previousCredential, target);
        }
        if (cached == null || (dueForRefresh() && !userHandedOut)) {
            renewOrRefresh();
        }
        userHandedOut = false;
        return copy(cached, target);
    }

    @Override
    public synchronized Instant credentialsValidUntil() {
        return effectiveUntil();
    }

    /** The token source when it is a login, whose tokens end and take their leases with them. */
    private VaultLogin login() {
        return token instanceof VaultLogin login ? login : null;
    }

    /**
     * When the credential in hand stops working: the end of its lease, or
     * the end of the token it was fetched with when that comes first. A
     * static secret has neither - KV secrets do not belong to a token.
     */
    private Instant effectiveUntil() {
        VaultLogin login = login();
        if (validUntil == null || login == null) {
            return validUntil;
        }
        Instant tokenEnd = login.validUntil(tokenGeneration);
        return tokenEnd == null || tokenEnd.isAfter(validUntil) ? validUntil : tokenEnd;
    }

    /** Whether the login has a newer token than the one the credential in hand was fetched with. */
    private boolean tokenReplaced() {
        VaultLogin login = login();
        return login != null && login.generation() != tokenGeneration;
    }

    /**
     * The database user of the credential the next {@link #writeSecret} will
     * write - renewed or replaced here, if it is due, so that the two belong
     * together.
     */
    @Override
    public String currentUser() {
        synchronized (lending) {
            if (lent != null) {
                return null;                    // what is lent has none
            }
        }
        return userNow();
    }

    private synchronized String userNow() {
        if (closed) {
            throw new SecretUnavailableException("this Vault provider is closed");
        }
        if (cached == null || dueForRefresh()) {
            renewOrRefresh();
        }
        userHandedOut = true;
        handedGeneration.set(generation);
        return username;
    }

    /**
     * Extends the lease when there is one Vault will extend; fetches a new
     * credential when it will not, or no longer far enough - a lease capped
     * by its role's {@code max_ttl} ends whatever is asked for.
     */
    private void renewOrRefresh() {
        // The one that is replaced stays open for as long as this one is current: nobody
        // reads what is lent after it was wiped.
        lend(validUntil == null && username == null ? cached : null);
        try {
            askVault();
        } finally {
            lend(null);
        }
    }

    private void askVault() {
        // A lease fetched under a token that has since been replaced is
        // revoked with that token, however often it is renewed: fetch anew.
        // Checked again afterwards, since the renewal itself may have needed
        // a new login.
        VaultLogin login = login();
        if (login != null && cached != null && leaseId != null) {
            login.ensureFresh();
        }
        if (cached != null && leaseId != null && !tokenReplaced() && renew()
                && !tokenReplaced()) {
            return;
        }
        try {
            refresh();
        } catch (NoAnswer e) {
            Instant now = clock.instant();
            if (cached == null || validUntil != null
                    && (tokenReplaced() || !now.isBefore(effectiveUntil()))) {
                throw e;
            }
            // Vault did not say no, it said nothing: what is in hand is still good, and a Vault
            // that restarts need not stop every new connection for as long as it does.
            askAgain = now.plusSeconds(VaultLogin.RETRY_SECONDS);
            LOG.log(System.Logger.Level.WARNING, path + " could not be read again; the one in " // mutation-equivalent: a warning only
                    + "hand is used" + (validUntil == null ? "" : " until " + effectiveUntil()) + ": " // mutation-equivalent: words of a warning
                    + e.getMessage());
        }
    }

    /** Vault was not reached, or could not answer (sealed, a standby, too many requests). */
    static final class NoAnswer extends SecretUnavailableException {
        private static final long serialVersionUID = 1L;

        NoAnswer(String message, Throwable cause) {
            super(message, cause);
        }

        static boolean is(int status) {
            return status >= 500 || status == 429;
        }
    }

    private static final System.Logger LOG = System.getLogger(VaultSecretProvider.class.getName());
    /** Vault is not asked again before this, after it did not answer. */
    private Instant askAgain = Instant.MIN;

    private boolean renew() {
        try (Arena arena = Arena.ofConfined();
             SecretScope answer = SecretScope.in(arena, 64 * 1024)) {
            SecretFetch.Response response = send("PUT", "/v1/sys/leases/renew",
                    "{\"lease_id\":\"" + jsonText(leaseId) + "\",\"increment\":"
                            + leaseSeconds + "}", answer.segment());
            if (!response.ok()) {
                return false;                  // not renewable, or gone: a new credential
            }
            answer.length(response.bodyLength());
            long granted = Math.min(JsonOff.number(answer.segment(), answer.length(),
                    "lease_duration"), MAX_LEASE_SECONDS);
            Instant now = clock.instant();
            Instant until = now.plusSeconds(granted);
            // Worth keeping only if it grants at least half a lease more: near
            // max_ttl Vault grants what is left, and a renewal that was due
            // again at once would only put the new user off.
            if (granted * 2 < leaseSeconds) {
                return false;
            }
            fetchedAt = now;
            validUntil = until;
            return true;
        } catch (IOException | JsonOff.NotFound | SecretUnavailableException e) {
            return false;                      // a renewal that failed is a fetch, not an outage
        }
    }

    /** A lease id in a JSON string: it is Vault's own path-like id, quotes and backslashes escaped. */
    private static String jsonText(String text) {
        return text.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    /**
     * Halfway through the lease, or thirty seconds before the end.
     *
     * <p>Halfway is what Vault's own agent does and it leaves room for a
     * failed fetch to be retried. The absolute floor matters for a long lease,
     * where half of twenty-four hours would still be twelve hours of
     * confidence in a credential that might have been revoked.
     */
    private boolean dueForRefresh() {
        if (validUntil == null) {
            // No lease: a KV secret. It does not expire, but it is rotated -
            // a new version - and is read again after staticMaxAge(), or a
            // rotation at the source is never taken up (nor seen by a watch).
            Duration age = staticMaxAge();
            if (leaseSeconds > 0
                    && leaseSeconds < age.toSeconds()) { // mutation-equivalent: (< to <=) of two equal ages either is the one
                age = Duration.ofSeconds(leaseSeconds);     // KV version 1's own "read again after"
            }
            return fetchedAt != null && !clock.instant().isBefore(fetchedAt.plus(age))
                    && !clock.instant().isBefore(askAgain);
        }
        if (tokenReplaced()) {
            return true;
        }
        Instant end = effectiveUntil();
        if (clock.instant().isBefore(askAgain) && clock.instant().isBefore(end)) {
            return false;
        }
        if (!end.isAfter(fetchedAt)) {
            return true;                        // its token is gone already
        }
        Instant now = clock.instant();
        Duration whole = Duration.between(fetchedAt, end);
        Instant half = fetchedAt.plus(Duration.ofMillis((long) (whole.toMillis() * REFRESH_AT)));
        // Thirty seconds, or half a lease shorter than a minute: thirty
        // seconds before the end of a twenty second lease lie before it began,
        // and every connection fetched a new user.
        Duration margin = whole.dividedBy(2).compareTo(LATEST_REFRESH) < 0 ? whole.dividedBy(2)
                : LATEST_REFRESH;
        Instant latest = end.minus(margin);
        return now.isAfter(half) || now.isAfter(latest);
    }

    private void refresh() {
        try (Arena arena = Arena.ofConfined();
             SecretScope answer = SecretScope.in(arena, SecretFetch.MAX_RESPONSE)) {

            SecretFetch.Response response = fetch(answer.segment());
            VaultLogin login = login();
            if (response.status() == 403 && login != null) {
                // A token from a login can be revoked from outside or end
                // early; one new login is worth trying before giving up.
                login.forget(true);
                response = fetch(answer.segment());
            }
            if (NoAnswer.is(response.status())) {
                throw new NoAnswer("Vault answered " + response.status() + " for " + path
                        + ": sealed, a standby or overloaded", null);
            }
            if (!response.ok()) {
                throw new SecretUnavailableException("Vault answered " + response.status()
                        + " for " + path + ". 403 means the token may not read this path, "
                        + "404 that the path or the mount does not exist");
            }
            answer.length(response.bodyLength());

            // Shared, not confined: the credential is fetched on whichever
            // thread happens to log in first - often the pool's housekeeper -
            // and read and closed by others. In a confined arena every read
            // from another thread threw WrongThreadException, and so did the
            // wipe in close(): the credential stayed in native memory, unwiped,
            // until the process ended.
            SecretScope fresh = SecretScope.allocateShared(maxLength);
            try {
                int length = extract(answer, fresh.segment());
                fresh.length(length);
                Instant now = clock.instant();
                long lease = JsonOff.present(answer.segment(), answer.length(), "lease_duration")
                        ? JsonOff.number(answer.segment(), answer.length(), "lease_duration")
                        : 0;
                // A lease longer than this is not one Vault hands out (its
                // max_ttl defaults to 32 days); taken at face value, it made
                // the refresh arithmetic overflow on every later read. Shorter
                // is the safe direction: the credential is only fetched sooner.
                lease = Math.min(lease, MAX_LEASE_SECONDS);

                SecretScope previous = cached;
                cached = fresh;
                fetchedAt = now;
                leaseId = lease > 0 ? text(answer, "lease_id") : null;
                // KV version 1 names a duration with an empty lease_id: when to read again, 32
                // days by default. Taken for a lease, a rotated secret was not seen for sixteen.
                boolean advice = leaseId == null
                        && JsonOff.present(answer.segment(), answer.length(), "lease_id");
                validUntil = lease > 0 && !advice ? now.plusSeconds(lease) : null;
                leaseSeconds = lease;
                // The database engine's user, beside the password; a KV secret
                // nests its fields one level deeper and names no user here.
                username = text(answer, "data", "username");
                tokenGeneration = login == null ? 0 : login.generation();
                if (previousCredential != null) {
                    previousCredential.close();     // two back: wiped, not dropped
                }
                // The one before stays for a login that took its user already.
                previousCredential = previous;
                previousGeneration = generation;
                generation++; // mutation-equivalent: generations are only compared for equality, and counting down tells them apart as well
            } catch (Throwable e) {
                fresh.close();
                throw e;
            }
        } catch (IOException e) {
            throw new NoAnswer("cannot reach Vault at " + host + ":" + port
                    + ": " + e.getMessage(), e);
        } catch (JsonOff.NotFound e) {
            throw new SecretUnavailableException(
                    "Vault answered, but not in a shape this understands: " + e.getMessage(), e);
        }
    }

    /** A field that is no secret - a lease id, a user name - as text; null when absent or empty. */
    private static String text(SecretScope answer, String... field) {
        if (!JsonOff.present(answer.segment(), answer.length(), field)) {
            return null;
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(1024);
            int length = JsonOff.string(answer.segment(), answer.length(), out, field);
            // seclume-allow: a lease id or a database user name - neither is a secret
            String value = new String(out.asSlice(0, length).toArray(
                    java.lang.foreign.ValueLayout.JAVA_BYTE), java.nio.charset.StandardCharsets.UTF_8);
            return value.isEmpty() ? null : value;
        } catch (RuntimeException notText) {      // JsonOff.NotFound among them
            return null;
        }
    }

    /** KV v2 nests the data one level deeper than everything else does. */
    private int extract(SecretScope answer, MemorySegment out) {
        if (JsonOff.present(answer.segment(), answer.length(), "data", "data", field)) {
            return JsonOff.string(answer.segment(), answer.length(), out, "data", "data", field);
        }
        return JsonOff.string(answer.segment(), answer.length(), out, "data", field);
    }

    /** The request, with the token written in from native memory. */
    private SecretFetch.Response fetch(MemorySegment into) throws IOException {
        return send("GET", "/v1/" + path, null, into);
    }

    /** Any request to Vault: the token from native memory, a body that is no secret. */
    private SecretFetch.Response send(String method, String requestPath, String body,
            MemorySegment into) throws IOException {
        try (SecretScope vaultToken = SecretScope.fromProvider(token)) {
            Map<String, String> headers = namespace == null || namespace.isEmpty()
                    ? Map.of()
                    : Map.of("X-Vault-Namespace", namespace);
            return SecretFetch.send(host, port, verify, timeoutMillis, method, requestPath,
                    headers,
                    List.of(new SecretFetch.SecretHeader("X-Vault-Token",
                            vaultToken.segment(), vaultToken.length())),
                    body, into);
        }
    }

    /**
     * Gives the lease back: Vault drops the database user now, not at the
     * end of its lease. Best effort - a Vault that cannot be reached lets the
     * lease run out by itself.
     */
    private void revoke() {
        if (leaseId == null) {
            return;
        }
        try (Arena arena = Arena.ofConfined();
             SecretScope answer = SecretScope.in(arena, 16 * 1024)) {
            send("PUT", "/v1/sys/leases/revoke", "{\"lease_id\":\"" + jsonText(leaseId)
                    + "\"}", answer.segment());
        } catch (IOException | RuntimeException unreachable) {
            // the lease ends on its own
        } finally {
            leaseId = null;
        }
    }

    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        closed = true;
        try {
            revoke();
            if (cached != null) {
                cached.close();
                cached = null;
            }
            if (previousCredential != null) {
                previousCredential.close();
                previousCredential = null;
            }
        } finally {
            token.close();
        }
    }
}
