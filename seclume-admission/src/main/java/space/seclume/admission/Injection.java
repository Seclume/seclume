package space.seclume.admission;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What the webhook does to a pod: a JSON patch from the pod's annotations.
 *
 * <ul>
 * <li>{@value #REDACT}{@code : "true"} - an {@code emptyDir} at {@value #DUMPS}
 *     in the pod's containers, the JVM told to write its
 *     {@code OutOfMemoryError} dump there, and a sidecar running
 *     {@code seclume-heapcheck --watch} on it: every finished heap dump and
 *     Flight Recorder recording is redacted where it lies and the original
 *     deleted. {@value #SECRET_VOLUMES} names pod volumes - a mounted
 *     Kubernetes secret - whose files the sidecar looks for as well. A dump
 *     is readable by its owner only, so the sidecar runs as the user of the
 *     containers with the folder: unless the pod names that user
 *     ({@code runAsUser}, the container's or the pod's) and they all share
 *     it, nothing is injected and a warning says why. A dump the sidecar
 *     cannot make clean is deleted.</li>
 * <li>{@value #SPIFFE}{@code : "true"} - the SPIFFE Workload API socket
 *     (the SPIFFE CSI driver's volume, or a host directory) mounted read-only,
 *     and {@code SPIFFE_ENDPOINT_SOCKET} pointing at it, which seclume-keys'
 *     {@code spiffe=} bundles read.</li>
 * <li>{@value #CONTAINERS} limits both to the containers named; all of the
 *     pod's containers otherwise.</li>
 * </ul>
 *
 * <p>Nothing the pod sets is replaced: the options go to
 * {@code JDK_JAVA_OPTIONS}, which the {@code java} launcher reads (JDK 9 and
 * later) - not to {@code JAVA_TOOL_OPTIONS}, which images set in their
 * {@code ENV}, unseen by the webhook, and which an {@code env} entry would
 * replace. An image that sets {@code JDK_JAVA_OPTIONS} itself loses it the
 * same way; a JVM not started by that launcher gets no options, and writes
 * no dump there. A container that sets {@code JDK_JAVA_OPTIONS} gets a
 * warning instead. So does a container with {@code envFrom}: a ConfigMap or
 * Secret may set either variable there, unseen by the webhook, and an
 * {@code env} entry would win over it. The patch never repeats a value of
 * the pod's - an environment variable may hold a password - and applying it
 * twice changes nothing: what is injected is recorded in {@value #INJECTED}
 * and found again by its names.
 */
final class Injection {

    static final String PREFIX = "seclume.space/";
    static final String REDACT = PREFIX + "redact-dumps";
    static final String SECRET_VOLUMES = PREFIX + "secret-volumes";
    static final String SPIFFE = PREFIX + "spiffe";
    static final String CONTAINERS = PREFIX + "containers";
    static final String INJECTED = PREFIX + "injected";

    static final String DUMPS_VOLUME = "seclume-dumps";
    static final String DUMPS = "/seclume/dumps";
    static final String SIDECAR = "seclume-redact-dumps";
    static final String SECRETS = "/seclume/secrets/";
    static final String SPIFFE_VOLUME = "seclume-spiffe";
    static final String JVM_OPTIONS = "-XX:+HeapDumpOnOutOfMemoryError -XX:HeapDumpPath=" + DUMPS;

    /**
     * More containers than any pod has, and more names than an annotation has use for. Each one
     * costs a patch or a warning of hundreds of bytes: a review of 270 KB, from whoever can reach
     * the webhook, took all of the heap the chart gives it, and one of 370 KB half a minute.
     */
    static final int MOST = 256;

    /**
     * How the webhook injects.
     *
     * @param sidecarImage    the image the sidecar runs, with Java 25 and the heapcheck jar
     * @param heapcheckJar    where the jar is in that image
     * @param interval        how often the sidecar looks at the folder
     * @param nativeSidecar   whether the sidecar is a native one - an init container that
     *                        keeps running ({@code restartPolicy: Always}, Kubernetes 1.29+),
     *                        which does not keep a Job's pod from completing
     * @param sidecarMemory   the sidecar's memory request and limit, {@code 256Mi}
     * @param dumpSizeLimit   the folder's {@code sizeLimit}, or {@code null} for none
     * @param spiffeCsiDriver the CSI driver of the Workload API volume, {@code csi.spiffe.io}
     * @param spiffeHostPath  a host directory with the socket instead of the CSI driver, or
     *                        {@code null}
     * @param spiffeMountPath where the socket's directory is mounted
     * @param spiffeSocket    the socket's file name in it
     * @param spiffeNamespaces the namespaces whose pods get the host directory; required
     *                        with {@code spiffeHostPath}
     */
    record Settings(String sidecarImage, String heapcheckJar, Duration interval,
            boolean nativeSidecar, String sidecarMemory, String dumpSizeLimit,
            String spiffeCsiDriver, String spiffeHostPath, String spiffeMountPath,
            String spiffeSocket, Set<String> spiffeNamespaces) {

        /** Without a host directory, and so without namespaces to name. */
        Settings(String sidecarImage, String heapcheckJar, Duration interval,
                boolean nativeSidecar, String sidecarMemory, String dumpSizeLimit,
                String spiffeCsiDriver, String spiffeHostPath, String spiffeMountPath,
                String spiffeSocket) {
            this(sidecarImage, heapcheckJar, interval, nativeSidecar, sidecarMemory,
                    dumpSizeLimit, spiffeCsiDriver, spiffeHostPath, spiffeMountPath,
                    spiffeSocket, Set.of());
        }

        Settings {
            spiffeNamespaces = spiffeNamespaces == null ? Set.of() : Set.copyOf(spiffeNamespaces);
            if (spiffeHostPath != null && spiffeNamespaces.isEmpty()) {
                // A hostPath volume is a host directory in the pod: added to any
                // pod that asks by annotation, in any namespace, it went where
                // Pod Security does not stop it - a privileged namespace.
                throw new IllegalArgumentException("--spiffe-host-path mounts a host directory: "
                        + "name the namespaces whose pods may have it with --spiffe-namespaces");
            }
            if (sidecarImage == null || sidecarImage.isBlank()) {
                throw new IllegalArgumentException("the sidecar needs an image: one with "
                        + "Java 25 and seclume-heapcheck.jar");
            }
            if (interval.isNegative() || interval.toSeconds() < 1) {
                throw new IllegalArgumentException("the sidecar looks at the folder every "
                        + "second at most, not every " + interval);
            }
        }

        /** The defaults, with the sidecar's image. */
        static Settings of(String sidecarImage) {
            return new Settings(sidecarImage, "/opt/seclume/seclume-heapcheck.jar",
                    Duration.ofSeconds(10), false, "256Mi", null, "csi.spiffe.io", null,
                    "/spiffe-workload-api", "spire-agent.sock");
        }
    }

    /**
     * The outcome for one pod.
     *
     * @param patch    JSON patch operations, empty when there is nothing to do
     * @param warnings what was asked for and not done, for the API server to pass on
     * @param injected what was done: {@code redact-dumps}, {@code spiffe}
     */
    record Result(List<Map<String, Object>> patch, List<String> warnings, List<String> injected) {
    }

    private Injection() {
    }

    /** The patch for {@code pod}, a pod as the API server sends it. */
    static Result mutate(Map<String, Object> pod, Settings settings) {
        return mutate(pod, Json.asString(Json.asObject(pod.get("metadata")).get("namespace")),
                settings);
    }

    /**
     * The same, for a pod of {@code namespace} - the admission request's: a
     * pod being created often has none of its own yet.
     */
    static Result mutate(Map<String, Object> pod, String namespace, Settings settings) {
        Map<String, Object> metadata = Json.asObject(pod.get("metadata"));
        Map<String, Object> annotations = Json.asObject(metadata.get("annotations"));
        boolean dumps = yes(annotations.get(REDACT));
        boolean spiffe = yes(annotations.get(SPIFFE));
        Patch patch = new Patch(Json.asObject(pod.get("spec")));
        if (!dumps && !spiffe) {
            return new Result(List.of(), List.of(), List.of());
        }
        if (patch.containers.size() > MOST || more(annotations.get(CONTAINERS))
                || more(annotations.get(SECRET_VOLUMES))) {
            return new Result(List.of(), List.of("seclume: the pod is not changed - it has more "
                    + "than " + MOST + " containers, or names more in an annotation"), List.of());
        }
        List<Integer> targets = patch.targets(Json.asString(annotations.get(CONTAINERS)));
        List<String> injected = new ArrayList<>();
        if (dumps && patch.redactDumps(targets, Json.asString(annotations.get(SECRET_VOLUMES)),
                settings)) {
            injected.add("redact-dumps");
        }
        if (spiffe && settings.spiffeHostPath() != null
                && (namespace == null || !settings.spiffeNamespaces().contains(namespace))) {
            patch.warnings.add("seclume: namespace " + namespace + " is not among "
                    + "--spiffe-namespaces, so the Workload API's host directory is not mounted");
        } else if (spiffe && patch.spiffe(targets, settings)) {
            injected.add("spiffe");
        }
        if (!injected.isEmpty()) {
            Set<String> all = new LinkedHashSet<>();
            String before = Json.asString(annotations.get(INJECTED));
            if (before != null) {
                for (String part : before.split(",")) {
                    if (!part.isBlank()) {
                        all.add(part.strip());
                    }
                }
            }
            all.addAll(injected);
            patch.add(INJECTED_PATH, String.join(",", all), annotations.containsKey(INJECTED));
        }
        return new Result(List.copyOf(patch.ops), List.copyOf(patch.warnings),
                List.copyOf(injected));
    }

    /** Whether an annotation lists more than {@value #MOST} names - counted, not cut apart. */
    private static boolean more(Object annotation) {
        int names = 1;
        if (annotation instanceof String list) {
            for (int at = list.indexOf(','); at >= 0 && names <= MOST;
                    at = list.indexOf(',', at + 1)) {
                names++;
            }
        }
        return names > MOST;
    }

    private static final String INJECTED_PATH = "/metadata/annotations/" + pointer(INJECTED);

    private static boolean yes(Object value) {
        return value instanceof String s && s.strip().equalsIgnoreCase("true");
    }

    /** A JSON pointer's escaping of one name. */
    static String pointer(String name) {
        return name.replace("~", "~0").replace("/", "~1");
    }

    /** The operations, and what the pod has at each point they are added. */
    private static final class Patch {

        final List<Map<String, Object>> ops = new ArrayList<>();
        final List<String> warnings = new ArrayList<>();
        private final Map<String, Object> spec;
        private final List<Object> containers;
        private final Set<String> volumeNames = new LinkedHashSet<>();
        private boolean volumes;
        private boolean initContainers;
        private final Map<Integer, Boolean> env = new LinkedHashMap<>();
        private final Map<Integer, Boolean> mounts = new LinkedHashMap<>();

        Patch(Map<String, Object> spec) {
            this.spec = spec;
            this.containers = Json.asArray(spec.get("containers"));
            this.volumes = spec.get("volumes") instanceof List<?>;
            this.initContainers = spec.get("initContainers") instanceof List<?>;
            for (Object volume : Json.asArray(spec.get("volumes"))) {
                String name = Json.asString(Json.asObject(volume).get("name"));
                if (name != null) {
                    volumeNames.add(name);
                }
            }
        }

        void add(String path, Object value, boolean replace) {
            Map<String, Object> op = new LinkedHashMap<>();
            op.put("op", replace ? "replace" : "add");
            op.put("path", path);
            op.put("value", value);
            ops.add(op);
        }

        private Map<String, Object> container(int index) {
            return Json.asObject(containers.get(index));
        }

        private String name(int index) {
            return String.valueOf(container(index).get("name"));
        }

        /** The containers named in the annotation, or all of them. */
        List<Integer> targets(String named) {
            List<Integer> all = new ArrayList<>();
            for (int i = 0; i < containers.size(); i++) {
                all.add(i);
            }
            if (named == null || named.isBlank()) {
                return all;
            }
            List<Integer> chosen = new ArrayList<>();
            for (String name : named.split(",")) {
                String wanted = name.strip();
                int found = -1;
                for (int i : all) {
                    if (wanted.equals(name(i))) {
                        found = i;
                    }
                }
                if (found < 0) {
                    warnings.add("seclume: " + CONTAINERS + " names " + wanted
                            + ", which is not a container of this pod");
                } else if (!chosen.contains(found)) {
                    chosen.add(found);
                }
            }
            return chosen;
        }

        private boolean hasContainer(String name) {
            for (String list : List.of("containers", "initContainers")) {
                for (Object container : Json.asArray(spec.get(list))) {
                    if (name.equals(Json.asObject(container).get("name"))) {
                        return true;
                    }
                }
            }
            return false;
        }

        private void volume(Map<String, Object> volume) {
            if (volumes) {
                add("/spec/volumes/-", volume, false);
            } else {
                add("/spec/volumes", new ArrayList<>(List.of(volume)), false);
                volumes = true;
            }
            volumeNames.add(String.valueOf(volume.get("name")));
        }

        private boolean mountedAt(int index, String path) {
            for (Object mount : Json.asArray(container(index).get("volumeMounts"))) {
                if (path.equals(Json.asObject(mount).get("mountPath"))) {
                    return true;
                }
            }
            return false;
        }

        private void mount(int index, Map<String, Object> mount) {
            boolean exists = mounts.computeIfAbsent(index,
                    i -> container(i).get("volumeMounts") instanceof List<?>);
            if (exists) {
                add("/spec/containers/" + index + "/volumeMounts/-", mount, false);
            } else {
                add("/spec/containers/" + index + "/volumeMounts",
                        new ArrayList<>(List.of(mount)), false);
                mounts.put(index, true);
            }
        }

        private boolean hasEnv(int index, String name) {
            for (Object variable : Json.asArray(container(index).get("env"))) {
                if (name.equals(Json.asObject(variable).get("name"))) {
                    return true;
                }
            }
            return false;
        }

        /**
         * Whether the container takes variables from a ConfigMap or Secret,
         * which the webhook cannot see and an {@code env} entry overrides.
         */
        private boolean hasEnvFrom(int index) {
            return !Json.asArray(container(index).get("envFrom")).isEmpty();
        }

        private void env(int index, String name, String value) {
            Map<String, Object> variable = new LinkedHashMap<>();
            variable.put("name", name);
            variable.put("value", value);
            boolean exists = env.computeIfAbsent(index,
                    i -> container(i).get("env") instanceof List<?>);
            if (exists) {
                add("/spec/containers/" + index + "/env/-", variable, false);
            } else {
                add("/spec/containers/" + index + "/env", new ArrayList<>(List.of(variable)),
                        false);
                env.put(index, true);
            }
        }

        /**
         * The value of {@code id} - {@code runAsUser}, {@code runAsGroup} -
         * the container runs with: its own securityContext's, else the pod's,
         * else {@code null} (the image decides).
         */
        private Object effective(int index, String id) {
            Object own = Json.asObject(container(index).get("securityContext")).get(id);
            if (own instanceof Json.Number) {
                return own;
            }
            Object pod = Json.asObject(spec.get("securityContext")).get(id);
            return pod instanceof Json.Number ? pod : null;
        }

        /** The {@code id} all {@code containers} share, or {@code null}. */
        private Object shared(List<Integer> containers, String id) {
            Object shared = null;
            for (int index : containers) {
                Object value = effective(index, id);
                if (value == null || shared != null && !shared.equals(value)) {
                    return null;
                }
                shared = value;
            }
            return shared;
        }

        /**
         * The user all {@code containers} run as, or {@code null} with a
         * warning when the pod does not say, or they differ.
         */
        private Object user(List<Integer> containers) {
            if (containers.isEmpty()) {
                warnings.add("seclume: no container gets the dump folder, so dumps are not "
                        + "redacted");
                return null;
            }
            Object user = null;
            int first = -1;
            for (int index : containers) {
                Object value = effective(index, "runAsUser");
                if (value == null) {
                    warnings.add("seclume: container " + name(index) + " sets no runAsUser, "
                            + "nor does the pod, so the sidecar cannot be made its user and "
                            + "could not read its dumps - dumps are not turned on. Set "
                            + "runAsUser in its securityContext or the pod's");
                    return null;
                }
                if (user == null) {
                    user = value;
                    first = index;
                } else if (!user.equals(value)) {
                    warnings.add("seclume: containers " + name(first) + " and " + name(index)
                            + " run as different users (runAsUser), and the sidecar can read "
                            + "the dumps of one user only - dumps are not turned on. Name the "
                            + "containers of one user in " + CONTAINERS);
                    return null;
                }
            }
            return user;
        }

        boolean redactDumps(List<Integer> targets, String secretVolumes, Settings settings) {
            if (volumeNames.contains(DUMPS_VOLUME) || hasContainer(SIDECAR)) {
                return false;                     // there already
            }
            List<Integer> folder = new ArrayList<>();
            for (int index : targets) {
                if (mountedAt(index, DUMPS)) {
                    warnings.add("seclume: container " + name(index) + " has something at "
                            + DUMPS + " already, so its dumps are not redacted");
                } else {
                    folder.add(index);
                }
            }
            // HotSpot writes a dump readable by its owner only, and the
            // sidecar holds no capability to read past that: it must be the
            // user every container with the folder runs as. Unless the pod
            // says which user that is, the image decides, and a sidecar of
            // another user would leave every dump on the node unredacted - a
            // dump that only exists because the options were added here.
            Object user = user(folder);
            if (user == null) {
                return false;
            }
            Map<String, Object> emptyDir = new LinkedHashMap<>();
            if (settings.dumpSizeLimit() != null) {
                emptyDir.put("sizeLimit", settings.dumpSizeLimit());
            }
            Map<String, Object> volume = new LinkedHashMap<>();
            volume.put("name", DUMPS_VOLUME);
            volume.put("emptyDir", emptyDir);
            volume(volume);
            for (int index : folder) {
                mount(index, mountOf(DUMPS_VOLUME, DUMPS, false));
                if (hasEnvFrom(index)) {
                    warnings.add("seclume: container " + name(index) + " takes variables from "
                            + "envFrom, which may set JAVA_TOOL_OPTIONS or JDK_JAVA_OPTIONS - "
                            + "and a variable added here would replace it. Add " + JVM_OPTIONS
                            + " to one of them, or its dumps go elsewhere");
                } else if (!hasEnv(index, "JDK_JAVA_OPTIONS")) {
                    // Not JAVA_TOOL_OPTIONS: images set that one (an agent, the
                    // heap's size) where the webhook cannot see it, and a
                    // variable of the pod's would replace it.
                    env(index, "JDK_JAVA_OPTIONS", JVM_OPTIONS);
                } else {
                    warnings.add("seclume: container " + name(index) + " sets JDK_JAVA_OPTIONS "
                            + "- add " + JVM_OPTIONS + " to it, or its dumps go elsewhere");
                }
            }

            // A dump the sidecar cannot make clean is deleted rather than kept:
            // it would hold every secret the application had.
            List<Object> command = new ArrayList<>(List.of("java", "-XX:+UseSerialGC",
                    "-XX:-UsePerfData", "-XX:MaxRAMPercentage=75",
                    "--enable-native-access=ALL-UNNAMED", "-jar", settings.heapcheckJar(),
                    "--watch", DUMPS, "--interval", settings.interval().toSeconds() + "s",
                    "--discover", "--delete-unredactable"));
            List<Object> sidecarMounts = new ArrayList<>(List.of(
                    mountOf(DUMPS_VOLUME, DUMPS, false)));
            if (secretVolumes != null) {
                // Each name once: a repeated one became a second mount at the
                // same path, and Kubernetes refused the patched pod - after the
                // webhook, where failurePolicy Ignore no longer helps.
                Set<String> named = new LinkedHashSet<>();
                for (String part : secretVolumes.split(",")) {
                    named.add(part.strip());
                }
                for (String name : named) {
                    if (name.isEmpty()) {
                        continue;
                    }
                    if (!volumeNames.contains(name) || name.startsWith("seclume-")) {
                        warnings.add("seclume: " + SECRET_VOLUMES + " names " + name
                                + ", which is not a volume of this pod");
                        continue;
                    }
                    sidecarMounts.add(mountOf(name, SECRETS + name, true));
                    command.add("--secret-dir");
                    command.add(SECRETS + name);
                }
            }
            Map<String, Object> sidecar = new LinkedHashMap<>();
            sidecar.put("name", SIDECAR);
            sidecar.put("image", settings.sidecarImage());
            sidecar.put("command", command);
            sidecar.put("volumeMounts", sidecarMounts);
            sidecar.put("resources", Map.of(
                    "requests", Map.of("memory", settings.sidecarMemory(), "cpu", "10m"),
                    "limits", Map.of("memory", settings.sidecarMemory())));
            // The dumps are the application's, written readable by their owner
            // only: the sidecar is that user, and can do nothing else.
            Map<String, Object> context = new LinkedHashMap<>();
            context.put("runAsUser", user);
            Object group = shared(folder, "runAsGroup");
            if (group != null) {
                context.put("runAsGroup", group);
            }
            if (!new Json.Number("0").equals(user)) {
                context.put("runAsNonRoot", Boolean.TRUE);
            }
            context.put("allowPrivilegeEscalation", Boolean.FALSE);
            context.put("readOnlyRootFilesystem", Boolean.TRUE);
            context.put("capabilities", Map.of("drop", List.of("ALL")));
            // Pod Security admission judges the pod after this webhook, and its
            // restricted level wants a profile on every container: the pod's
            // own, if it has one, or the runtime's default - never none.
            Object podProfile = Json.asObject(Json.asObject(spec.get("securityContext"))
                    .get("seccompProfile")).get("type");
            if (!(podProfile instanceof String type) || type.equals("Unconfined")) {
                context.put("seccompProfile", Map.of("type", "RuntimeDefault"));
            }
            sidecar.put("securityContext", context);
            if (settings.nativeSidecar()) {
                sidecar.put("restartPolicy", "Always");
                if (initContainers) {
                    add("/spec/initContainers/-", sidecar, false);
                } else {
                    add("/spec/initContainers", new ArrayList<>(List.of(sidecar)), false);
                    initContainers = true;
                }
            } else {
                add("/spec/containers/-", sidecar, false);
            }
            return true;
        }

        boolean spiffe(List<Integer> targets, Settings settings) {
            if (volumeNames.contains(SPIFFE_VOLUME)) {
                return false;
            }
            Map<String, Object> volume = new LinkedHashMap<>();
            volume.put("name", SPIFFE_VOLUME);
            if (settings.spiffeHostPath() != null) {
                volume.put("hostPath", Map.of("path", settings.spiffeHostPath(),
                        "type", "Directory"));
            } else {
                volume.put("csi", Map.of("driver", settings.spiffeCsiDriver(),
                        "readOnly", Boolean.TRUE));
            }
            volume(volume);
            String socket = "unix://" + settings.spiffeMountPath() + "/" + settings.spiffeSocket();
            for (int index : targets) {
                if (mountedAt(index, settings.spiffeMountPath())) {
                    warnings.add("seclume: container " + name(index) + " has something at "
                            + settings.spiffeMountPath() + " already, so the Workload API "
                            + "socket is not mounted there");
                    continue;
                }
                mount(index, mountOf(SPIFFE_VOLUME, settings.spiffeMountPath(), true));
                if (hasEnvFrom(index)) {
                    if (!hasEnv(index, "SPIFFE_ENDPOINT_SOCKET")) {
                        warnings.add("seclume: container " + name(index) + " takes variables "
                                + "from envFrom, which may set SPIFFE_ENDPOINT_SOCKET; it is not "
                                + "set here - set it to " + socket + " if nothing else does");
                    }
                } else if (!hasEnv(index, "SPIFFE_ENDPOINT_SOCKET")) {
                    env(index, "SPIFFE_ENDPOINT_SOCKET", socket);
                }
            }
            return true;
        }

        private static Map<String, Object> mountOf(String volume, String path,
                boolean readOnly) {
            Map<String, Object> mount = new LinkedHashMap<>();
            mount.put("name", volume);
            mount.put("mountPath", path);
            if (readOnly) {
                mount.put("readOnly", Boolean.TRUE);
            }
            return mount;
        }
    }
}
