package space.seclume.http;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.sql.SQLException;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.X509TrustManager;

import space.seclume.internal.TrustChoice;
import space.seclume.secret.SecretProviders;

/**
 * An {@code SSLSocketFactory} for HTTP clients that were not written for
 * seclume - OkHttp (and with it the Kubernetes clients), {@code
 * HttpsURLConnection} (and with it JGit), anything that takes a socket factory
 * - whose sockets write secrets into requests from native memory.
 *
 * <pre>
 * SeclumeSslSocketFactory tls = SeclumeSslSocketFactory.of("");          // or "tlsRootCert=/etc/ca.pem"
 * String token = SeclumeSslSocketFactory.placeholder("provider=file&amp;path=/run/secrets/token",
 *         java.util.List.of("api.example.com:443"));
 *
 * OkHttpClient client = new OkHttpClient.Builder()
 *         .sslSocketFactory(tls, tls.trustManager())
 *         .hostnameVerifier(tls.hostnameVerifier())
 *         .build();
 * // ... request.header("Authorization", "Bearer " + token)
 * </pre>
 *
 * <p>The client holds the placeholder and builds its requests with it: as a
 * bearer token, an API key header, or the password of a Basic login. The
 * sockets are seclume's TLS 1.3, checking the server's certificate themselves
 * (the JVM's trust, or {@code tlsRootCert}/{@code tlsPin}), and write the
 * secret where the placeholder is - see {@link CredentialSocket}. HTTP/1.1,
 * without ALPN; or HTTP/2 for a factory from {@link #http2()}.
 */
public final class SeclumeSslSocketFactory extends SSLSocketFactory {

    private final TrustChoice.Choice trust;
    private final int connectTimeout;
    private final boolean http2;

    private SeclumeSslSocketFactory(TrustChoice.Choice trust, int connectTimeout, boolean http2) {
        this.trust = trust;
        this.connectTimeout = connectTimeout;
        this.http2 = http2;
    }

    /**
     * The same factory for HTTP/2 clients - the gRPC OkHttp transport: its
     * sockets offer and require {@code h2}, and write the secrets into header
     * blocks (see {@link Http2Requests}) instead of HTTP/1.1 heads.
     */
    public SeclumeSslSocketFactory http2() {
        return new SeclumeSslSocketFactory(trust, connectTimeout, true);
    }

    /** A factory with {@code tlsRootCert}, {@code tlsPin} and {@code connectTimeout} from {@code options}. */
    public static SeclumeSslSocketFactory of(String options) {
        Map<String, String> parsed = parse(options);
        String rootCert = parsed.remove(TrustChoice.ROOT_CERT);
        String pin = parsed.remove(TrustChoice.PIN);
        int connectTimeout;
        try {
            connectTimeout = Integer.parseInt(parsed.getOrDefault("connectTimeout", "10000"));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("connectTimeout is not a number of milliseconds: '"
                    + parsed.get("connectTimeout") + "'", e);
        }
        return new SeclumeSslSocketFactory(trust(rootCert, pin), connectTimeout, false);
    }

    /** Whom to trust: the JVM's store (null), or {@code tlsRootCert} / {@code tlsPin}. */
    static TrustChoice.Choice trust(String rootCert, String pin) {
        if (rootCert == null && pin == null) {
            return null;
        }
        Properties named = new Properties();
        if (rootCert != null) {
            named.setProperty(TrustChoice.ROOT_CERT, rootCert);
        }
        if (pin != null) {
            named.setProperty(TrustChoice.PIN, pin);
        }
        try {
            return TrustChoice.of(null, named);
        } catch (SQLException e) {
            throw new IllegalArgumentException(e.getMessage(), e);
        }
    }

    /**
     * A placeholder for the secret named by {@code spec} - the secret
     * provider's options - to give the HTTP client instead of the secret.
     * Read each time a request carries it, so a rotated token is picked up.
     *
     * <p>Its secret goes to one server: the host and port of the first
     * request it is written into. Sent anywhere else - a submodule's host, a
     * redirect's, a URL someone else chose - it goes as the placeholder, and
     * that server refuses it. For a secret that several servers take, see
     * {@link #placeholder(String, Collection)}.
     *
     * <p><b>Make it once and keep it.</b> A placeholder stays registered -
     * it may still be in a client's hands - until {@link #forget(String)}
     * takes it back; one made per request grows the registry without end.
     *
     * @deprecated The first request could target an unintended server. Use
     *             {@link #placeholder(String, Collection)} with an explicit server list.
     */
    @Deprecated(since = "0.18.0")
    public static String placeholder(String spec) {
        return placeholder(spec, java.util.List.of());
    }

    /**
     * A placeholder whose secret goes to {@code servers} only - each
     * {@code host:port}, an IPv6 address in brackets - such as the nodes of a
     * cluster. Empty is {@link #placeholder(String)}: the first server it is
     * written for.
     */
    public static String placeholder(String spec, Collection<String> servers) {
        Map<String, String> options = parse(spec);
        if (!options.containsKey("provider")) {
            throw new IllegalArgumentException("no secret named: give the secret provider's "
                    + "options, e.g. provider=file&path=/run/secrets/token");
        }
        if (!options.containsKey("max-length") && !options.containsKey("maxLength")) {
            options.put("max-length", "16384");           // a JWT - a Kubernetes token - is kilobytes
        }
        return CredentialPlaceholders.register(SecretProviders.of(options), servers);
    }

    /**
     * Takes back a placeholder this class handed out: a request that still
     * carries it is refused from then on, and its secret provider is closed.
     * For a client that is done - a short-lived job, a test - not for each
     * request.
     *
     * @return whether it was one handed out here and not yet taken back
     */
    public static boolean forget(String placeholder) {
        return CredentialPlaceholders.forget(placeholder);
    }

    /** For clients that ask: accepts the hostnames seclume's TLS already checked. */
    public HostnameVerifier hostnameVerifier() {
        return (host, session) -> CredentialSocket.ours(session)
                || space.seclume.internal.SeclumeSslEngine.checked(session);
    }

    /**
     * For clients that insist on one (OkHttp): never consulted for seclume's
     * sockets, which check the certificate themselves, and refusing anything
     * else.
     */
    public X509TrustManager trustManager() {
        return new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType)
                    throws CertificateException {
                throw new CertificateException("seclume's sockets check certificates "
                        + "themselves; nothing is trusted through this manager");
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType)
                    throws CertificateException {
                throw new CertificateException("seclume's sockets check certificates "
                        + "themselves; nothing is trusted through this manager");
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
    }

    @Override
    public Socket createSocket(Socket plain, String host, int port, boolean autoClose)
            throws IOException {
        return CredentialSocket.over(plain, host, port, trust, http2);
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
        // TCP only: seclume's TLS runs over it before a byte is written - see over().
        Socket plain = new Socket(); // nosemgrep: java.lang.security.audit.crypto.unencrypted-socket.unencrypted-socket
        plain.connect(new InetSocketAddress(host, port), connectTimeout);
        // This socket is ours, so the handshake's time limit is too: with none,
        // a server that took the connection and said nothing held the handshake
        // for good. connectTimeout bounds each of its reads; the socket is handed
        // out as a new one is, without a read timeout, for the caller to set.
        try {
            plain.setSoTimeout(Math.max(0, connectTimeout));
        } catch (IOException | RuntimeException e) {
            plain.close();
            throw e;
        }
        Socket tls = CredentialSocket.over(plain, host, port, trust, http2);
        tls.setSoTimeout(0);
        return tls;
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localHost, int localPort)
            throws IOException {
        return createSocket(host, port);
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        return createSocket(new java.net.InetSocketAddress(host, port).getHostString(), port);
    }

    @Override
    public Socket createSocket(InetAddress address, int port, InetAddress localAddress,
                               int localPort) throws IOException {
        return createSocket(new java.net.InetSocketAddress(address, port).getHostString(), port);
    }

    @Override
    public String[] getDefaultCipherSuites() {
        return new String[] {"TLS_AES_128_GCM_SHA256"};
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return getDefaultCipherSuites();
    }

    static Map<String, String> parse(String options) {
        Map<String, String> parsed = new LinkedHashMap<>();
        if (options == null || options.isBlank()) {
            return parsed;
        }
        for (String pair : (options.startsWith("?") ? options.substring(1) : options)
                .split("&")) {
            int equals = pair.indexOf('=');
            if (equals > 0) {
                parsed.put(URLDecoder.decode(pair.substring(0, equals), StandardCharsets.UTF_8),
                        URLDecoder.decode(pair.substring(equals + 1), StandardCharsets.UTF_8));
            }
        }
        return parsed;
    }
}
