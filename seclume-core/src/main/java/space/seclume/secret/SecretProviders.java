package space.seclume.secret;

import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Builds a {@link SecretProvider} from configuration.
 *
 * <p>The same place serves both ways into the library: the JDBC URL parameters
 * of the driver and the {@code application.properties} of the Spring starter.
 * That way a source is called the same everywhere, and there is exactly one
 * place where a name turns into a provider.
 *
 * <p>Recognised keys:
 *
 * <ul>
 *   <li>{@code provider} - {@code file}, {@code env-file}, {@code unix-socket},
 *       {@code process}, {@code dpapi}, {@code credential-manager}</li>
 *   <li>{@code path} - the file or socket</li>
 *   <li>{@code key} - the entry name for {@code env-file}</li>
 *   <li>{@code target} - the target name in the Credential Manager</li>
 *   <li>{@code entropy} - the second factor for DPAPI</li>
 *   <li>{@code command} - the command for {@code process}, space separated</li>
 *   <li>{@code max-length} - upper bound in bytes, 256 by default</li>
 * </ul>
 *
 * <p>A key named {@code password} or {@code secret} leads to an abort with an
 * explanation. That is not pedantry but the very point: a password in the
 * configuration is a {@code String} in the {@code Environment} and therefore in
 * the heap for the lifetime of the application.
 */
public final class SecretProviders {

    /** Default upper bound; no database password is longer than this. */
    public static final int DEFAULT_MAX_LENGTH = 256;

    private SecretProviders() {
    }

    /**
     * A provider from one line - {@code file:/run/secrets/db},
     * {@code env-file:/run/secrets/app.env?key=DB_PASSWORD},
     * {@code vault?address=https://vault:8200&path=secret/data/app&token-provider=file&token-path=...}.
     * The same spelling the JDBC URL and the Spring starter's {@code secret-uri} take.
     */
    public static SecretProvider fromUri(String uri) {
        return of(settingsOf(uri));
    }

    /**
     * The settings a one-line secret URI stands for: the provider before the
     * colon, its path after it (for {@code encrypted} the ciphertext file), the
     * rest as query options.
     */
    public static Map<String, String> settingsOf(String uri) {
        String text = uri.trim();
        int question = text.indexOf('?');
        String head = question < 0 ? text : text.substring(0, question);
        String query = question < 0 ? "" : text.substring(question + 1);
        int colon = head.indexOf(':');
        String provider = (colon < 0 ? head : head.substring(0, colon)).trim();
        String path = colon < 0 ? "" : head.substring(colon + 1).trim();
        if (provider.isEmpty()) {
            throw new IllegalArgumentException("a secret URI starts with its provider, as in "
                    + "file:/run/secrets/db");
        }
        Map<String, String> settings = new java.util.LinkedHashMap<>();
        settings.put("provider", provider);
        if (!path.isEmpty()) {
            // For "encrypted" the leading path is the ciphertext, almost always a file.
            if ("encrypted".equalsIgnoreCase(provider)) {
                settings.put("cipher-provider", "file");
                settings.put("cipher-path", path);
            } else {
                settings.put("path", path);
            }
        }
        for (String pair : query.split("&")) {
            if (pair.isBlank()) {
                continue;
            }
            int equals = pair.indexOf('=');
            if (equals < 0) {
                // Not quoted, nor is a provider nobody knows: where the secret itself was put into
                // the place of its URI, that is what stands there.
                throw new IllegalArgumentException("a setting of the secret URI has no value - "
                        + "write name=value");
            }
            settings.put(pair.substring(0, equals).trim(), pair.substring(equals + 1).trim());
        }
        return settings;
    }

    /**
     * provider=process starts a program. Settings come from JDBC URLs and
     * Properties, which some applications take from their users - so a
     * command is run only where the JVM was started to allow it.
     */
    static boolean processAllowed() {
        return Boolean.getBoolean("seclume.secret.process.allowed");
    }

    private static SecretProvider refuseProcess() {
        throw new IllegalArgumentException("provider=process runs a program and is refused "
                + "unless the JVM is started with -Dseclume.secret.process.allowed=true");
    }

    /**
     * The system property naming the providers with local resources a URL or
     * Properties may choose: {@code -Dseclume.secret.providers=file,env-file}.
     */
    public static final String PROVIDERS_PROPERTY = "seclume.secret.providers";

    /**
     * The providers that read something of this machine - a file, a socket, a
     * program, the operating system's credential store - by their main name.
     * Settings come from JDBC URLs and Properties, which some applications
     * take from configuration others can change: whoever writes the URL also
     * picks the host the secret goes to, and would have the machine read any
     * file it can and send it there as the password. So these are chosen from
     * settings only where the JVM was started to allow them; a provider built
     * in code is the application's own decision and not affected.
     */
    static final Map<String, String> LOCAL = Map.ofEntries(
            Map.entry("file", "file"), Map.entry("env-file", "env-file"),
            Map.entry("envfile", "env-file"), Map.entry("unix-socket", "unix-socket"),
            Map.entry("unixsocket", "unix-socket"), Map.entry("process", "process"),
            Map.entry("dpapi", "dpapi"), Map.entry("credential-manager", "credential-manager"),
            Map.entry("credentialmanager", "credential-manager"),
            Map.entry("libsecret", "libsecret"), Map.entry("secret-service", "libsecret"),
            Map.entry("keychain", "keychain"), Map.entry("shamir", "shamir"),
            Map.entry("spiffe-jwt", "spiffe-jwt"), Map.entry("spiffejwt", "spiffe-jwt"),
            // The machine's identity is a resource of the machine too: its
            // metadata service hands a token to whatever asks, and a URL that
            // named it chose where that token went - as the password to its own
            // host, for a resource or audience of its choosing.
            Map.entry("azure-managed-identity", "azure-managed-identity"),
            Map.entry("azuremanagedidentity", "azure-managed-identity"),
            Map.entry("gcp-metadata", "gcp-metadata"), Map.entry("gcpmetadata", "gcp-metadata"),
            Map.entry("aws-instance", "aws-instance"), Map.entry("aws-container", "aws-container"),
            Map.entry("aws-web-identity", "aws-web-identity"),
            Map.entry("aws-webidentity", "aws-web-identity"));

    /** The identities among {@link #LOCAL}: they are used, not read, and say so. */
    private static final java.util.Set<String> IDENTITIES = java.util.Set.of(
            "azure-managed-identity", "gcp-metadata", "aws-instance", "aws-container",
            "aws-web-identity");

    /**
     * Whether {@code kind} may be chosen from settings, given the property's
     * value: a provider with no local resource always; one with, when the
     * comma-separated {@code allowed} names it (by its main name or an alias).
     */
    static boolean chosenFromSettings(String kind, String allowed) {
        String main = LOCAL.get(kind);
        if (main == null) {
            return true;
        }
        if (allowed == null || allowed.isBlank()) {
            return false;
        }
        for (String one : allowed.split(",")) {
            String name = one.strip().toLowerCase(Locale.ROOT);
            if (main.equals(LOCAL.getOrDefault(name, name))) {
                return true;
            }
        }
        return false;
    }

    /**
     * Refuses {@code kind} - a provider or an identity of this machine - unless
     * the JVM was started to allow it from settings. For the other classes of
     * this package that read such a thing from settings of their own.
     */
    static void requireChosenFromSettings(String kind) {
        checkChosenFromSettings(kind);
    }

    /**
     * Refuses something of this process's or machine's own that settings asked for and that is no
     * provider - a login with the process's Kerberos ticket ({@code kerberos}) or Windows
     * session ({@code nts}), the workload's SPIFFE certificate ({@code spiffe-x509}), one of the
     * Windows store ({@code windows-store}) - unless {@value #PROVIDERS_PROPERTY} names it. The
     * reason is the providers': whoever writes the URL also picks the host.
     *
     * @param name what the property has to name
     * @param what what it does, as the beginning of the message
     * @throws IllegalArgumentException if it does not
     */
    public static void requireAllowed(String name, String what) {
        String allowed = System.getProperty(PROVIDERS_PROPERTY);
        if (allowed != null) {
            for (String one : allowed.split(",")) {
                if (name.equals(one.strip().toLowerCase(Locale.ROOT))) {
                    return;
                }
            }
        }
        throw new IllegalArgumentException(what + ", and is chosen from a URL or Properties only "
                + "where the JVM allows it: start it with -D" + PROVIDERS_PROPERTY + "=" + name
                + " (a comma-separated list), or set it up in code. Whoever writes a URL also "
                + "picks the host it goes to");
    }

    private static void checkChosenFromSettings(String kind) {
        if (chosenFromSettings(kind, System.getProperty(PROVIDERS_PROPERTY))) {
            return;
        }
        if ("process".equals(LOCAL.get(kind)) && processAllowed()) {
            return;                             // its own switch, from before this list
        }
        String main = LOCAL.get(kind);
        if (IDENTITIES.contains(main)) {
            throw new IllegalArgumentException(main + " uses this machine's identity, and is "
                    + "chosen from a URL or Properties only where the JVM allows it: start it with "
                    + "-D" + PROVIDERS_PROPERTY + "=" + main + " (a comma-separated list), or "
                    + "build the provider in code. Whoever writes a URL also picks the host the "
                    + "token goes to");
        }
        if (main.equals("process")) {
            throw new IllegalArgumentException("provider=process runs a program and is chosen "
                    + "from a URL or Properties only where the JVM is started to allow it: "
                    + "-Dseclume.secret.process.allowed=true (or -D" + PROVIDERS_PROPERTY
                    + "=process), or build the provider in code");
        }
        throw new IllegalArgumentException("provider=" + kind + " reads " + (main.equals("file")
                || main.equals("env-file") || main.equals("shamir") ? "a file" : "something")
                + " of this machine, and is chosen from a URL or Properties only where the JVM "
                + "allows it: start it with -D" + PROVIDERS_PROPERTY + "=" + main
                + " (a comma-separated list), or build the provider in code. Whoever writes a "
                + "URL also picks the host the secret goes to");
    }

    public static SecretProvider of(Map<String, String> settings) {
        space.seclume.internal.TrustChoice.Choice trust =
                space.seclume.internal.TrustChoice.ofSecrets(settings);
        SecretProvider provider = named(settings);
        try {
            space.seclume.internal.UrlOptions.refuseUnknown(settings);
        } catch (IllegalArgumentException unknown) {
            provider.close(); // mutation-equivalent: read from by nobody yet, none has something to give back
            throw unknown;
        }
        return trust == null || NoSecretProvider.isNone(provider) ? provider
                : new TrustingSecretProvider(provider, trust);
    }

    private static SecretProvider named(Map<String, String> settings) {
        rejectInlineSecrets(settings);
        String kind = value(settings, "provider");
        if (kind != null) {
            checkChosenFromSettings(kind.toLowerCase(Locale.ROOT));
        }
        if (kind == null) {
            throw new IllegalArgumentException(
                    "no secret provider configured - set 'provider' to one of "
                    + "file, env-file, unix-socket, process, dpapi, credential-manager, "
                    + "libsecret, keychain, "
                    + "rds-iam, encrypted, vault, vault-transit, kms-decrypt, shamir, "
                    + "aws-secrets-manager, azure-key-vault, gcp-secret-manager, "
                    + "azure-managed-identity, "
                    + "gcp-metadata, or none for a "
                    + "login by client certificate alone");
        }
        int maxLength = maxLength(settings);
        return switch (kind.toLowerCase(Locale.ROOT)) {
            case "file" -> new FileSecretProvider(path(settings, "file"), maxLength);
            case "env-file", "envfile" -> new EnvFileSecretProvider(path(settings, "env-file"),
                    required(settings, "key", "env-file"), maxLength);
            case "unix-socket", "unixsocket" -> new UnixSocketSecretProvider(
                    path(settings, "unix-socket"), value(settings, "request"), maxLength,
                    SpiffeWorkloadApi.timeoutMillis("timeout-millis",
                            value(settings, "timeout-millis"),
                            UnixSocketSecretProvider.DEFAULT_TIMEOUT_MILLIS));
            case "process" -> processAllowed() ? new ProcessSecretProvider(
                    List.of(required(settings, "command", "process").split("\\s+")), maxLength)
                    : refuseProcess();
            case "dpapi" -> new DpapiSecretProvider(path(settings, "dpapi"),
                    value(settings, "entropy"), maxLength);
            case "credential-manager", "credentialmanager" -> new CredentialManagerSecretProvider(
                    required(settings, "target", "credential-manager"), maxLength);
            // The desktop keyrings: the Secret Service on Linux, the Keychain on macOS.
            case "libsecret", "secret-service" -> new LibsecretSecretProvider(
                    nested(settings, "attribute."), maxLength);
            case "keychain" -> new KeychainSecretProvider(
                    required(settings, "service", "keychain"), value(settings, "account"),
                    maxLength);
            // The password is built, not stored: an AWS RDS IAM token, signed
            // here so that the short-lived credential never becomes a String.
            // The AWS key itself comes from one of the sources above, named in
            // "key-provider" (with an optional "session-token-provider"), or
            // from the workload's role via credentials=instance|container|web-identity.
            case "rds-iam", "rdsiam" -> {
                requireConnectionTarget(settings);
                AwsInstanceRole role = AwsInstanceRole.of(settings);
                yield role != null
                        ? new RdsIamSecretProvider(role,
                                required(settings, "region", "rds-iam"),
                                required(settings, "host", "rds-iam"),
                                Integer.parseInt(required(settings, "port", "rds-iam")),
                                dbUser(settings))
                        : new RdsIamSecretProvider(
                                of(nested(settings, "key-")),
                                nested(settings, "session-token-").isEmpty() ? null
                                        : of(nested(settings, "session-token-")),
                                required(settings, "access-key-id", "rds-iam"),
                                required(settings, "region", "rds-iam"),
                                required(settings, "host", "rds-iam"),
                                Integer.parseInt(required(settings, "port", "rds-iam")),
                                dbUser(settings));
            }
            // Stored encrypted, decrypted straight into the target segment. Two
            // inner sources rather than one, and they should not be the same
            // place: "cipher-" says where the ciphertext is, "key-" where the
            // key is. Both are Base64.
            case "encrypted" -> new EncryptedSecretProvider(
                    of(nested(settings, "cipher-")),
                    of(nested(settings, "key-")),
                    value(settings, "aad"));
            // HashiCorp Vault over HTTPS, with the answer parsed in native
            // memory. "token-" says where the Vault token comes from - it is
            // a secret too and gets a provider of its own, not a property.
            // Or "auth-method" says how to log in for one - see vaultToken.
            case "vault" -> new VaultSecretProvider(
                    required(settings, "address", "vault"),
                    required(settings, "path", "vault"),
                    settings.getOrDefault("field", "password"),
                    vaultToken(settings),
                    value(settings, "namespace"),
                    !"false".equalsIgnoreCase(settings.getOrDefault("verify", "true")),
                    Integer.parseInt(settings.getOrDefault("timeout-millis", "10000")),
                    maxLength);
            // A secret Vault's transit engine encrypted - a field encryption data
            // key, typically - decrypted there on every read. The ciphertext is
            // no secret and stands in the configuration; the token as for vault.
            case "vault-transit", "vaulttransit" -> new VaultTransitSecretProvider(settings,
                    maxLength);
            // The same for the clouds' key management services: AWS KMS, Cloud KMS,
            // Key Vault's unwrapKey - kms= names the service as for signing keys.
            case "kms-decrypt", "kmsdecrypt" -> KmsDecryptSecretProvider.of(settings, maxLength);
            // k of n shares, each from a provider of its own: share.1.*, share.2.*, ...
            case "shamir" -> new ShamirSecretProvider(shamirShares(settings),
                    intValue(settings, "threshold", 0));
            // The three cloud vaults. All of them build on the same two
            // pieces - SecretFetch for the HTTPS, JsonOff for the answer - so
            // that no SDK ever hands out a String. "token-" says where the
            // bearer token comes from; for AWS it is "key-", because a
            // signature is made rather than a token presented.
            case "aws-secrets-manager", "awssecretsmanager" -> {
                AwsInstanceRole role = AwsInstanceRole.of(settings);
                yield role != null
                        ? new AwsSecretsManagerSecretProvider(role,
                                required(settings, "region", "aws-secrets-manager"),
                                required(settings, "secret-id", "aws-secrets-manager"),
                                value(settings, "field"), maxLength)
                        : new AwsSecretsManagerSecretProvider(
                                of(nested(settings, "key-")),
                                // Optional, and only for temporary credentials.
                                // It is signed as well as sent, which is why it
                                // is a provider rather than a setting: a value
                                // written here would be a String in the
                                // configuration, which is the one thing this
                                // library refuses everywhere else.
                                nested(settings, "session-token-").isEmpty() ? null
                                        : of(nested(settings, "session-token-")),
                                required(settings, "access-key-id", "aws-secrets-manager"),
                                required(settings, "region", "aws-secrets-manager"),
                                required(settings, "secret-id", "aws-secrets-manager"),
                                value(settings, "field"),
                                maxLength);
            }
            case "azure-key-vault", "azurekeyvault" -> new AzureKeyVaultSecretProvider(
                    required(settings, "vault-uri", "azure-key-vault"),
                    required(settings, "name", "azure-key-vault"),
                    value(settings, "version"),
                    of(nested(settings, "token-")),
                    maxLength);
            case "gcp-secret-manager", "gcpsecretmanager" -> new GcpSecretManagerSecretProvider(
                    required(settings, "project", "gcp-secret-manager"),
                    required(settings, "name", "gcp-secret-manager"),
                    value(settings, "version"),
                    of(nested(settings, "token-")),
                    maxLength);
            // Workload identity: no stored credential at all. Tokens are a
            // couple of kilobytes, far past a password's default bound.
            case "azure-managed-identity", "azuremanagedidentity" ->
                    new AzureManagedIdentitySecretProvider(
                            required(settings, "resource", "azure-managed-identity"),
                            value(settings, "client-id"),
                            tokenLength(settings));
            case "gcp-metadata", "gcpmetadata" -> new GcpMetadataSecretProvider(
                    value(settings, "account"),
                    value(settings, "scopes"),
                    value(settings, "audience"),
                    tokenLength(settings));
            // A JWT-SVID from the SPIFFE Workload API: a bearer token for an
            // audience, through native memory from the agent's socket.
            case "spiffe-jwt", "spiffejwt" -> {
                String socket = value(settings, "socket");
                List<String> audiences = new java.util.ArrayList<>();
                for (String audience : required(settings, "audience", "spiffe-jwt").split(",")) {
                    if (!audience.isBlank()) {
                        audiences.add(audience.trim());
                    }
                }
                yield new SpiffeJwtSecretProvider(new SpiffeWorkloadApi(
                        socket == null ? null : SpiffeWorkloadApi.socketOf(socket),
                        SpiffeWorkloadApi.timeoutMillis("timeout-millis",
                                value(settings, "timeout-millis"), 10_000)),
                        audiences, value(settings, "spiffe-id"), tokenLength(settings));
            }
            // No password: the client certificate is the login - see
            // NoSecretProvider for why this is a word and not an absence.
            case "none" -> NoSecretProvider.FROM_SETTINGS;
            default -> throw new IllegalArgumentException(
                    "unknown secret provider - known are file, env-file, "
                    + "unix-socket, process, dpapi, credential-manager, libsecret, keychain, "
                    + "rds-iam, encrypted, shamir, "
                    + "vault, vault-transit, kms-decrypt, aws-secrets-manager, azure-key-vault, "
                    + "gcp-secret-manager, azure-managed-identity, gcp-metadata, spiffe-jwt, "
                    + "none");
        };
    }

    /**
     * Where the Vault provider's token comes from.
     *
     * <p>{@code auth-method=token}, the default: from the provider the
     * {@code token-} settings name. {@code kubernetes}, {@code jwt} or
     * {@code approle}: from a {@link VaultLogin}, at {@code auth-mount}
     * (the method's name by default), as {@code auth-role}
     * ({@code auth-role-id} for AppRole). The JWT comes from the
     * {@code jwt-} settings - for Kubernetes the pod's service-account token
     * when they are left out - and AppRole's secret id from the
     * {@code secret-id-} settings. {@code aws} signs with the {@code aws-}
     * settings' credentials; {@code gcp} and {@code azure} ask the machine's
     * metadata service.
     *
     * <p>Public for the other Vault clients - seclume-keys' PKI certificates -
     * so that they log in exactly as the provider does, from the same settings.
     */
    public static SecretProvider vaultToken(Map<String, String> settings) {
        String method = value(settings, "auth-method");
        boolean tokenSettings = !nested(settings, "token-").isEmpty();
        if (method == null || method.isBlank() || "token".equalsIgnoreCase(method.trim())) {
            return of(nested(settings, "token-"));
        }
        VaultLogin.Method login = VaultLogin.Method.of(method);
        if (tokenSettings) {
            throw new IllegalArgumentException("the Vault provider has auth-method=" + method
                    + " and token- settings: the token comes from the login, so the token- "
                    + "settings would be ignored. Remove one of the two");
        }
        String address = required(settings, "address", "vault");
        String mount = value(settings, "auth-mount");
        String namespace = value(settings, "namespace");
        boolean verify = !"false".equalsIgnoreCase(settings.getOrDefault("verify", "true"));
        int timeout = Integer.parseInt(settings.getOrDefault("timeout-millis", "10000"));
        switch (login) {
            case AWS -> {
                // Prefixed, so that the Vault's own settings - verify=false for
                // a development server, say - do not reach the AWS side.
                Map<String, String> aws = nested(settings, "aws-");
                AwsInstanceRole workload = AwsInstanceRole.of(aws);
                if (workload != null) {
                    return VaultLogin.aws(address, mount, value(settings, "auth-role"), workload,
                            value(aws, "sts-endpoint"), value(aws, "sts-region"),
                            value(aws, "iam-server-id"), namespace, verify, timeout);
                }
                if (nested(aws, "key-").isEmpty()) {
                    throw new IllegalArgumentException("an AWS login needs credentials: "
                            + "aws-credentials=instance, container or web-identity, or "
                            + "aws-access-key-id with aws-key-provider and its settings");
                }
                return VaultLogin.aws(address, mount, value(settings, "auth-role"),
                        required(aws, "access-key-id", "vault with auth-method=aws"),
                        of(nested(aws, "key-")),
                        // An STS session token runs to well over a kilobyte.
                        nested(aws, "session-token-").isEmpty() ? null
                                : of(sized(nested(aws, "session-token-"))),
                        value(aws, "sts-endpoint"), value(aws, "sts-region"),
                        value(aws, "iam-server-id"), namespace, verify, timeout);
            }
            case GCP -> {
                checkChosenFromSettings("gcp-metadata");
                return VaultLogin.gcp(address, mount,
                        required(settings, "auth-role", "vault with auth-method=gcp"),
                        value(settings, "gcp-account"), value(settings, "gcp-audience"),
                        namespace, verify, timeout);
            }
            case AZURE -> {
                checkChosenFromSettings("azure-managed-identity");
                return VaultLogin.azure(address, mount,
                        required(settings, "auth-role", "vault with auth-method=azure"),
                        value(settings, "azure-resource"), value(settings, "azure-client-id"),
                        value(settings, "azure-subscription-id"),
                        value(settings, "azure-resource-group"),
                        value(settings, "azure-vm-name"), value(settings, "azure-vmss-name"),
                        namespace, verify, timeout);
            }
            default -> {
                // kubernetes, jwt, approle: below
            }
        }
        Map<String, String> credentialSettings;
        String role;
        switch (login) {
            case APPROLE -> {
                credentialSettings = nested(settings, "secret-id-");
                if (credentialSettings.isEmpty()) {
                    throw new IllegalArgumentException("an AppRole login needs the secret id's "
                            + "source: secret-id-provider=file and secret-id-path=...");
                }
                role = required(settings, "auth-role-id", "vault with auth-method=approle");
            }
            case KUBERNETES -> {
                credentialSettings = nested(settings, "jwt-");
                if (credentialSettings.isEmpty()) {
                    credentialSettings = Map.of("provider", "file",
                            "path", VaultLogin.KUBERNETES_TOKEN);
                }
                role = required(settings, "auth-role", "vault with auth-method=kubernetes");
            }
            default -> {
                credentialSettings = nested(settings, "jwt-");
                if (credentialSettings.isEmpty()) {
                    throw new IllegalArgumentException("a JWT login needs the token's source: "
                            + "jwt-provider=file and jwt-path=...");
                }
                role = value(settings, "auth-role");
            }
        }
        return new VaultLogin(address, login, mount, role, of(sized(credentialSettings)),
                namespace, verify, timeout);
    }

    /**
     * The bearer token under {@code token-} - a cloud's access token for its
     * key service, say - sized for a token, which is far longer than a password.
     */
    static SecretProvider bearerToken(Map<String, String> settings, String needs) {
        Map<String, String> token = nested(settings, "token-");
        if (token.isEmpty()) {
            throw new IllegalArgumentException(needs + " needs a bearer token: token-provider "
                    + "and its settings, for example token-provider=gcp-metadata or "
                    + "token-provider=azure-managed-identity&token-resource=...");
        }
        return of(sized(token));
    }

    /** A token's source: far longer than a password, which the default bound would refuse. */
    private static Map<String, String> sized(Map<String, String> settings) {
        Map<String, String> sized = space.seclume.internal.UrlOptions.copy(settings);
        if (value(sized, "max-length") == null) {
            sized.put("max-length", "16384");
        }
        return sized;
    }

    /** The shares of provider=shamir, share.1.* to share.255.*, gaps allowed. */
    private static List<SecretProvider> shamirShares(Map<String, String> settings) {
        List<SecretProvider> shares = new java.util.ArrayList<>();
        for (int i = 1; i <= space.seclume.crypto.Shamir.MAX_SHARES; i++) {
            Map<String, String> share = nested(settings, "share." + i + ".");
            if (!share.isEmpty()) {
                shares.add(of(share));
            }
        }
        return shares;
    }

    private static int intValue(Map<String, String> settings, String key, int fallback) {
        String text = value(settings, key);
        if (text == null || text.isBlank()) {
            return fallback;
        }
        try {
            return Integer.parseInt(text.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("'" + key + "' is a number, not '" + text + "'", e);
        }
    }

    /**
     * The settings of the inner provider, by prefix.
     *
     * <p>{@code key-provider=file} and {@code key-path=...} configure where the
     * AWS secret key comes from, without a second configuration block and
     * without the two sets of settings getting in each other's way.
     */
    static Map<String, String> nested(Map<String, String> settings, String prefix) {
        Map<String, String> inner = space.seclume.internal.UrlOptions.nested(settings, prefix);
        String kind = value(inner, "provider");
        if (kind != null && kind.replace("-", "").equalsIgnoreCase("rdsiam")
                && !Boolean.getBoolean(RDS_IAM_OTHER_HOST_PROPERTY)) {
            // A Vault's token, a share, a key: none of them is an RDS database's password, and
            // that is what this would send there.
            throw new IllegalArgumentException(prefix + "provider=" + kind + " would send an RDS "
                    + "login token, the password of a database, to something that is none. "
                    + "Name another provider under " + prefix + ", or start the JVM with -D"
                    + RDS_IAM_OTHER_HOST_PROPERTY + "=true");
        }
        return inner;
    }

    /**
     * Rejects inline credentials even for logins that do not construct a provider.
     * @param settings the URL options and connection properties
     * @throws IllegalArgumentException if a credential is present
     */
    public static void rejectInlineSecrets(Map<String, String> settings) {
        for (String key : settings.keySet()) {
            String forbidden = key.replace("-", "").toLowerCase(Locale.ROOT);
            if (List.of("password", "secret", "value").contains(forbidden)) {
                throw new IllegalArgumentException(
                        "'" + forbidden + "' is not a seclume setting. A password in the "
                        + "configuration is a String in the environment and stays in the heap "
                        + "for the lifetime of the application - which is exactly what this "
                        + "library exists to prevent. Configure where the secret comes from "
                        + "instead: provider=file and path=/run/secrets/db-password.");
            }
        }
    }

    /**
     * The bound for an access token, unless the configuration names one.
     *
     * <p>A Microsoft Entra token is around two kilobytes and a Google one
     * smaller; the password default of 256 would refuse either on the first
     * connection.
     */
    private static int tokenLength(Map<String, String> settings) {
        return value(settings, "max-length") == null && value(settings, "maxLength") == null
                ? 8192 : maxLength(settings);
    }

    private static int maxLength(Map<String, String> settings) {
        String value = value(settings, "max-length");
        if (value == null) {
            value = value(settings, "maxLength");
        }
        if (value == null) {
            return DEFAULT_MAX_LENGTH;
        }
        try {
            int parsed = Integer.parseInt(value.trim());
            if (parsed <= 0) {
                throw new NumberFormatException(value);
            }
            return parsed;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("max-length must be a positive number: " + value);
        }
    }

    private static Path path(Map<String, String> settings, String kind) {
        return Path.of(required(settings, "path", kind));
    }

    /** The system property that lets an RDS token be made for another host than the one connected to. */
    public static final String RDS_IAM_OTHER_HOST_PROPERTY = "seclume.secret.rds-iam.other-host.allowed";

    /** Where a driver says it connects to - set by the driver, never taken from the URL. */
    public static final String CONNECTION_HOST = "connection-host";
    /** The port of that - see {@link #CONNECTION_HOST}. */
    public static final String CONNECTION_PORT = "connection-port";
    /** Whether the driver could send a login outside the first endpoint's scope. */
    public static final String OTHER_TARGETS = "connection-other-targets";

    /**
     * An RDS token is a password for one host and port, and the host it is
     * sent to is the one the connection goes to. A URL naming another
     * {@code host} had the machine make a token for that database - the real
     * one - and send it to the URL's host. Refused where a driver said where
     * it connects, unless the JVM allows it: a tunnel or a proxy in front of
     * RDS is a reason, and one decided where the application starts.
     */
    private static void requireConnectionTarget(Map<String, String> settings) {
        String connected = settings.get(CONNECTION_HOST);
        if (connected == null || Boolean.getBoolean(RDS_IAM_OTHER_HOST_PROPERTY)) {
            return;                             // built in code, or allowed at start-up
        }
        String host = value(settings, "host");
        String port = value(settings, "port");
        String connectedPort = settings.get(CONNECTION_PORT);
        boolean sameHost = host == null || host.trim().equalsIgnoreCase(connected.trim());
        boolean samePort = port == null || connectedPort == null
                || port.trim().equals(connectedPort.trim());
        if (!sameHost || !samePort || Boolean.parseBoolean(settings.get(OTHER_TARGETS))) {
            throw new IllegalArgumentException("rds-iam would make a token for " + host + ":"
                    + port + " and send it to " + connected + ":" + connectedPort + ", where "
                    + "the connection or its failover route may differ. A token is a password for its host; through a tunnel "
                    + "or a proxy, start the JVM with -D" + RDS_IAM_OTHER_HOST_PROPERTY + "=true");
        }
    }

    /**
     * {@code db-user} when given explicitly (for example when the token is
     * signed for another name than the URL's), otherwise the connection's
     * {@code user} - so a JDBC URL does not have to name the database user
     * twice.
     */
    private static String dbUser(Map<String, String> settings) {
        String explicit = value(settings, "db-user");
        if (explicit != null && !explicit.isBlank()) {
            return explicit;
        }
        String fallback = value(settings, "user");
        if (fallback != null && !fallback.isBlank()) {
            return fallback;
        }
        return required(settings, "db-user", "rds-iam");
    }

    private static String required(Map<String, String> settings, String key, String kind) {
        String value = value(settings, key);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(
                    "the secret provider '" + kind + "' needs '" + key + "'");
        }
        return value;
    }

    private static String value(Map<String, String> settings, String key) {
        String direct = settings.get(key);
        if (direct != null) {
            return direct;
        }
        // Lower case with hyphens is the spelling in application.properties;
        // camelCase the one in a JDBC URL.
        for (Map.Entry<String, String> entry : settings.entrySet()) {
            if (entry.getKey().replace("-", "").equalsIgnoreCase(key.replace("-", ""))) {
                space.seclume.internal.UrlOptions.asked(settings, entry.getKey());
                return entry.getValue();
            }
        }
        return null;
    }
}
