package space.seclume.admission;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.X509ExtendedKeyManager;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import space.seclume.keys.SeclumeKeys;

/**
 * The webhook: {@code POST /mutate} takes an {@code AdmissionReview} for a
 * pod and answers with the patch {@link Injection} makes of its annotations;
 * {@code GET /healthz} says it is up.
 *
 * <pre>
 * java -jar seclume-admission.jar --tls-cert /tls/tls.crt --tls-key /tls/tls.key \
 *     --sidecar-image registry.example/seclume-heapcheck:0.14.0
 * </pre>
 *
 * <p>It never refuses a pod: a request it cannot read or a pod it cannot
 * change is let through, with a warning that the API server passes on to
 * whoever applied it. Its TLS key is read into native memory by
 * seclume-keys and never onto the heap; a renewed key and certificate
 * (cert-manager) are taken up from the next handshake on.
 */
public final class AdmissionServer implements AutoCloseable {

    private static final System.Logger LOG = System.getLogger(AdmissionServer.class.getName());
    /**
     * Beyond any pod - the API server stores none larger than 1.5 MiB, and a
     * review of one is tens of KiB; a request larger than this is not read.
     */
    static final int LARGEST = 2 << 20;

    /**
     * What the webhook takes on at once, so that no request - from any pod
     * that can reach the service, unauthenticated - can run it out of heap
     * and stop it for every review until it restarts.
     *
     * @param largest   the largest request body read
     * @param buffered  the bytes all bodies being read may hold together
     * @param parses    how many reviews are read and answered at once; each
     *                  takes at most {@link Json#MOST_VALUES} values of heap
     * @param parseWait how long a review waits for its turn before it is
     *                  refused with 503
     */
    record Limits(int largest, int buffered, int parses, Duration parseWait) {

        Limits {
            if (largest < 1 || buffered < 1 || parses < 1 || parseWait.isNegative()) {
                throw new IllegalArgumentException("limits must be positive");
            }
        }

        /** Sized to a heap of {@code maxMemory} bytes. */
        static Limits forHeap(long maxMemory) {
            int buffered = Math.clamp(maxMemory / 8, LARGEST, 32 << 20);
            int parses = Math.clamp(maxMemory / (48 << 20), 1, 4);
            return new Limits(LARGEST, buffered, parses, Duration.ofSeconds(2));
        }
    }

    /** How long a request may take to arrive, head and body, and its answer to leave. */
    static final int SLOWEST_REQUEST_SECONDS = 10;

    static {
        // The JDK's server has no limit by default on how long a request may
        // take: a connection that opens and says nothing holds its thread
        // until the client goes. Read once, when the server's classes load -
        // which is after this. A value the operator set wins.
        limit("sun.net.httpserver.maxReqTime");
        limit("sun.net.httpserver.maxRspTime");
    }

    private static void limit(String property) {
        if (System.getProperty(property) == null) {
            System.setProperty(property, Integer.toString(SLOWEST_REQUEST_SECONDS));
        }
    }

    private final HttpsServer server;
    private final ExecutorService executor;

    private AdmissionServer(HttpsServer server, ExecutorService executor) {
        this.server = server;
        this.executor = executor;
    }

    /** Serves on {@code address} with {@code tls} until closed. */
    public static AdmissionServer start(InetSocketAddress address, SSLContext tls,
            Injection.Settings settings) throws IOException {
        return start(address, tls, settings, Limits.forHeap(Runtime.getRuntime().maxMemory()));
    }

    /** The same, with {@code limits} of its own. */
    static AdmissionServer start(InetSocketAddress address, SSLContext tls,
            Injection.Settings settings, Limits limits) throws IOException {
        HttpsServer server = HttpsServer.create(address, 64);
        server.setHttpsConfigurator(new HttpsConfigurator(tls));
        Semaphore buffered = new Semaphore(limits.buffered());
        Semaphore parses = new Semaphore(limits.parses());
        server.createContext("/mutate",
                exchange -> mutate(exchange, settings, limits, buffered, parses));
        server.createContext("/healthz", exchange -> answer(exchange, 200, "text/plain", "ok\n"));
        // A virtual thread per exchange: a connection that is slow, or says
        // nothing at all, holds its own and nobody else's. With eight threads,
        // eight such connections - from any pod that can reach the service -
        // left no thread for the API server, whose call then timed out after
        // five seconds; and with failurePolicy Ignore the pod was admitted
        // without what the webhook adds.
        ExecutorService executor = Executors.newThreadPerTaskExecutor(
                Thread.ofVirtual().name("seclume-admission-", 0).factory());
        server.setExecutor(executor);
        server.start();
        return new AdmissionServer(server, executor);
    }

    /** The port it listens on. */
    public int port() {
        return server.getAddress().getPort();
    }

    @Override
    public void close() {
        server.stop(1);
        executor.shutdownNow();
    }

    private static void mutate(HttpExchange exchange, Injection.Settings settings,
            Limits limits, Semaphore buffered, Semaphore parses) throws IOException {
        Body body = new Body(buffered);
        try (exchange; body) {
            if (!"POST".equals(exchange.getRequestMethod())) {
                answer(exchange, 405, "text/plain", "POST an AdmissionReview\n");
                return;
            }
            String declared = exchange.getRequestHeaders().getFirst("Content-Length");
            if (declared != null && tooLong(declared.strip(), limits.largest())) {
                answer(exchange, 413, "text/plain", "an AdmissionReview of more than "
                        + limits.largest() + " bytes is not read\n");
                return;
            }
            try (InputStream in = exchange.getRequestBody()) {
                switch (body.read(in, limits.largest())) {
                    case TOO_LARGE -> {
                        answer(exchange, 413, "text/plain", "an AdmissionReview of more than "
                                + limits.largest() + " bytes is not read\n");
                        return;
                    }
                    case BUSY -> {
                        answer(exchange, 503, "text/plain", "too much is being read at once\n");
                        return;
                    }
                    case READ -> {
                        // on
                    }
                }
            }
            boolean turn;
            try {
                turn = parses.tryAcquire(limits.parseWait().toMillis(), TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            if (!turn) {
                answer(exchange, 503, "text/plain", "too many reviews at once\n");
                return;
            }
            int status = 200;
            String type = "application/json";
            String answer;
            try {
                answer = review(body.text(), settings);
            } catch (CharacterCodingException e) {
                status = 400;
                type = "text/plain";
                answer = "the request is not UTF-8\n";
            } catch (IllegalArgumentException e) {
                status = 400;
                type = "text/plain";
                answer = e.getMessage() + "\n";
            } finally {
                parses.release();
                body.close();
            }
            answer(exchange, status, type, answer);
        }
    }

    private static boolean tooLong(String declared, int largest) {
        try {
            return Long.parseLong(declared) > largest;
        } catch (NumberFormatException notANumber) {
            return false;                         // the server itself refuses it
        }
    }

    /**
     * A request body as it is read, its bytes counted against what all
     * requests may hold together - a slow sender holds only what it sent.
     */
    private static final class Body implements AutoCloseable {

        enum Outcome { READ, TOO_LARGE, BUSY }

        private final Semaphore buffered;
        private byte[] bytes = new byte[0];
        private int size;
        private int held;

        Body(Semaphore buffered) {
            this.buffered = buffered;
        }

        Outcome read(InputStream in, int largest) throws IOException {
            byte[] chunk = new byte[8192];
            while (true) {
                int n = in.read(chunk);
                if (n < 0) {
                    return Outcome.READ;
                }
                if (size + n > largest) {
                    return Outcome.TOO_LARGE;
                }
                if (size + n > bytes.length) {
                    int capacity = (int) Math.min(largest,
                            Math.max(size + n, Math.max(65_536L, 2L * bytes.length)));
                    // The new array is held next to the old one while copied.
                    if (!buffered.tryAcquire(capacity)) {
                        return Outcome.BUSY;
                    }
                    bytes = java.util.Arrays.copyOf(bytes, capacity);
                    buffered.release(held);
                    held = capacity;
                }
                System.arraycopy(chunk, 0, bytes, size, n);
                size += n;
            }
        }

        String text() throws CharacterCodingException {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes, 0, size)).toString();
        }

        @Override
        public void close() {
            bytes = null;
            buffered.release(held);
            held = 0;
        }
    }

    private static void answer(HttpExchange exchange, int status, String type, String text)
            throws IOException {
        ByteBuffer bytes = StandardCharsets.UTF_8.encode(text);
        exchange.getResponseHeaders().set("Content-Type", type);
        exchange.sendResponseHeaders(status, bytes.remaining());
        try (OutputStream out = exchange.getResponseBody()) {
            Channels.newChannel(out).write(bytes);
        }
    }

    /**
     * The answer to one {@code AdmissionReview}: always allowed, with the
     * patch for a pod that asks for one.
     *
     * @throws IllegalArgumentException when {@code body} is no AdmissionReview
     */
    static String review(String body, Injection.Settings settings) {
        Map<String, Object> review = Json.asObject(Json.parse(body));
        Map<String, Object> request = Json.asObject(review.get("request"));
        String uid = Json.asString(request.get("uid"));
        if (uid == null) {
            throw new IllegalArgumentException("an AdmissionReview without a request uid");
        }
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("uid", uid);
        response.put("allowed", Boolean.TRUE);
        Map<String, Object> pod = Json.asObject(request.get("object"));
        String kind = Json.asString(Json.asObject(request.get("kind")).get("kind"));
        if ("Pod".equals(kind) && !pod.isEmpty()) {
            String who = describe(request, pod);
            try {
                Injection.Result result = Injection.mutate(pod,
                        Json.asString(request.get("namespace")), settings);
                if (!result.patch().isEmpty()) {
                    response.put("patchType", "JSONPatch");
                    // seclume-allow: the patch holds the pod's structure and the webhook's own values, never a value of the pod's
                    response.put("patch", java.util.Base64.getEncoder().encodeToString(
                            utf8(Json.write(result.patch()))));
                    LOG.log(System.Logger.Level.INFO, "seclume: " + who + ": injected "
                            + String.join(", ", result.injected()));
                }
                if (!result.warnings().isEmpty()) {
                    // The warnings quote the pod's annotations and names, which
                    // its author wrote: a line break in one forged a log line.
                    List<Object> shown = new ArrayList<>();
                    for (String warning : result.warnings()) {
                        String printable = space.seclume.internal.ServerText.printable(warning);
                        shown.add(printable);
                        LOG.log(System.Logger.Level.WARNING, who + ": " + printable);
                    }
                    response.put("warnings", shown);
                }
            } catch (RuntimeException e) {
                // Never in the pod's way: let it through as it is, and say so.
                String warning = space.seclume.internal.ServerText.printable(
                        "seclume: the pod was not changed - " + e.getClass().getSimpleName()
                        + (e.getMessage() == null ? "" : ": " + e.getMessage()));
                response.put("warnings", List.of(warning));
                LOG.log(System.Logger.Level.WARNING, who + ": " + warning);
            }
        }
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put("apiVersion", review.getOrDefault("apiVersion", "admission.k8s.io/v1"));
        answer.put("kind", "AdmissionReview");
        answer.put("response", response);
        return Json.write(answer);
    }

    /** Exactly the UTF-8 bytes of {@code text} - an encoder's array may be longer. */
    static byte[] utf8(String text) {
        ByteBuffer encoded = StandardCharsets.UTF_8.encode(text);
        byte[] bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        return bytes;
    }

    private static String describe(Map<String, Object> request, Map<String, Object> pod) {
        Map<String, Object> metadata = Json.asObject(pod.get("metadata"));
        String name = Json.asString(metadata.get("name"));
        if (name == null) {
            String generated = Json.asString(metadata.get("generateName"));
            name = generated == null ? "(unnamed)" : generated + "*";
        }
        String namespace = Json.asString(request.get("namespace"));
        // The name is the pod author's, read before the API server validated it.
        return space.seclume.internal.ServerText.printable(
                "pod " + (namespace == null ? "" : namespace + "/") + name);
    }

    /** The command line; see {@link #usage()}. */
    public static void main(String[] arguments) throws Exception {
        Map<String, String> options = new LinkedHashMap<>();
        List<String> flags = List.of("--native-sidecar");
        for (int i = 0; i < arguments.length; i++) {
            String argument = arguments[i];
            if (flags.contains(argument)) {
                options.put(argument, "true");
            } else if (argument.startsWith("--") && i + 1 < arguments.length
                    && OPTIONS.contains(argument)) {
                options.put(argument, arguments[++i]);
            } else {
                System.err.println("unknown option or missing value: " + argument);
                System.err.println(usage());
                System.exit(2);
            }
        }
        if (!options.containsKey("--tls-cert") || !options.containsKey("--tls-key")
                || !options.containsKey("--sidecar-image")) {
            System.err.println(usage());
            System.exit(2);
        }
        Injection.Settings defaults = Injection.Settings.of(options.get("--sidecar-image"));
        Injection.Settings settings = new Injection.Settings(defaults.sidecarImage(),
                options.getOrDefault("--heapcheck-jar", defaults.heapcheckJar()),
                Duration.ofSeconds(number(options, "--interval-seconds",
                        (int) defaults.interval().toSeconds())),
                options.containsKey("--native-sidecar"),
                options.getOrDefault("--sidecar-memory", defaults.sidecarMemory()),
                options.get("--dump-size-limit"),
                options.getOrDefault("--spiffe-csi-driver", defaults.spiffeCsiDriver()),
                options.get("--spiffe-host-path"),
                options.getOrDefault("--spiffe-mount-path", defaults.spiffeMountPath()),
                options.getOrDefault("--spiffe-socket", defaults.spiffeSocket()),
                namespaces(options.get("--spiffe-namespaces")));
        // The key file is the operator's argument, so its provider is built here:
        // provider=file from a URL is for where the JVM allows it, and the
        // webhook did not start with that guard in place (found in CI).
        X509ExtendedKeyManager keys = SeclumeKeys.keyManager(Path.of(options.get("--tls-cert")),
                new space.seclume.secret.FileSecretProvider(Path.of(options.get("--tls-key")),
                        16_384), Duration.ofMinutes(1));
        SSLContext tls;
        try {
            tls = SSLContext.getInstance("TLSv1.3");    // the API server speaks it
            tls.init(new KeyManager[] {keys}, null, null);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("the webhook's TLS context could not be made", e);
        }
        int port = number(options, "--port", 8443);
        AdmissionServer server = start(new InetSocketAddress(port), tls, settings);
        LOG.log(System.Logger.Level.INFO, "seclume: admission webhook on port " + server.port()
                + ", sidecar image " + settings.sidecarImage());
        Runtime.getRuntime().addShutdownHook(new Thread(server::close));
        Thread.currentThread().join();
    }

    private static java.util.Set<String> namespaces(String list) {
        java.util.Set<String> namespaces = new java.util.LinkedHashSet<>();
        if (list != null) {
            for (String one : list.split(",")) {
                if (!one.isBlank()) {
                    namespaces.add(one.trim());
                }
            }
        }
        return namespaces;
    }

    private static int number(Map<String, String> options, String name, int fallback) {
        String value = options.get(name);
        if (value == null) {
            return fallback;
        }
        try {
            int number = Integer.parseInt(value.strip());
            if (number >= 0) {
                return number;
            }
        } catch (NumberFormatException notANumber) {
            // said below
        }
        System.err.println(name + " " + value + ": a whole number, not negative");
        System.exit(2);
        return fallback;
    }

    private static final List<String> OPTIONS = List.of("--port", "--tls-cert", "--tls-key",
            "--sidecar-image", "--heapcheck-jar", "--interval-seconds", "--sidecar-memory",
            "--dump-size-limit", "--spiffe-csi-driver", "--spiffe-host-path",
            "--spiffe-mount-path", "--spiffe-socket", "--spiffe-namespaces");

    static String usage() {
        return """
                usage: java -jar seclume-admission.jar --tls-cert <chain.pem> --tls-key <key.pem>
                                                       --sidecar-image <image> [options]

                  --port              where it listens (8443)
                  --tls-cert          the serving certificate chain, PEM; with --tls-key
                                      looked at every minute and taken up when renewed
                  --sidecar-image     the image of the dump-redacting sidecar: Java 25 and
                                      seclume-heapcheck.jar
                  --heapcheck-jar     where the jar is in that image
                                      (/opt/seclume/seclume-heapcheck.jar)
                  --interval-seconds  how often the sidecar looks at the folder (10)
                  --native-sidecar    the sidecar as a native one (an init container with
                                      restartPolicy Always, Kubernetes 1.29+)
                  --sidecar-memory    the sidecar's memory request and limit (256Mi)
                  --dump-size-limit   the dump folder's sizeLimit (none)
                  --spiffe-csi-driver the Workload API volume's CSI driver (csi.spiffe.io)
                  --spiffe-host-path  a host directory with the socket instead
                  --spiffe-namespaces the namespaces that get it (required with it)
                  --spiffe-mount-path where it is mounted (/spiffe-workload-api)
                  --spiffe-socket     the socket's file name there (spire-agent.sock)

                pod annotations:
                  seclume.space/redact-dumps: "true"     dumps redacted where they lie
                  seclume.space/secret-volumes: a,b       volumes whose files are looked for
                  seclume.space/spiffe: "true"           the SPIFFE Workload API socket
                  seclume.space/containers: app           only these containers""";
    }
}
