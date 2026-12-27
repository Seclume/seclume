package space.seclume.admission;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * The patch a pod gets, applied as the API server applies it, and what comes
 * out: the folder, the JVM options, the sidecar, the socket - and nothing of
 * the pod's own replaced or repeated.
 */
class InjectionTest {

    private static final Injection.Settings SETTINGS =
            Injection.Settings.of("registry.example/seclume-heapcheck:1");

    private static Map<String, Object> pod(String json) {
        return Json.asObject(Json.parse(json));
    }

    private static Map<String, Object> applied(Map<String, Object> pod,
            Injection.Result result) {
        return Json.asObject(Patches.apply(pod, result.patch()));
    }

    private static Map<String, Object> container(Map<String, Object> pod, String name) {
        for (String list : List.of("containers", "initContainers")) {
            for (Object c : Json.asArray(Json.asObject(pod.get("spec")).get(list))) {
                if (name.equals(Json.asObject(c).get("name"))) {
                    return Json.asObject(c);
                }
            }
        }
        return null;
    }

    private static String env(Map<String, Object> container, String name) {
        for (Object e : Json.asArray(container.get("env"))) {
            if (name.equals(Json.asObject(e).get("name"))) {
                return Json.asString(Json.asObject(e).get("value"));
            }
        }
        return null;
    }

    private static List<Object> volumes(Map<String, Object> pod) {
        return Json.asArray(Json.asObject(pod.get("spec")).get("volumes"));
    }

    private static String annotation(Map<String, Object> pod, String name) {
        return Json.asString(Json.asObject(Json.asObject(pod.get("metadata"))
                .get("annotations")).get(name));
    }

    @Test
    void aPodThatAsksForNothingGetsNothing() {
        Map<String, Object> pod = pod("""
                {"metadata":{"name":"p","annotations":{"seclume.space/redact-dumps":"no"}},
                 "spec":{"containers":[{"name":"app","image":"app"}]}}""");
        Injection.Result result = Injection.mutate(pod, SETTINGS);
        assertEquals(List.of(), result.patch());
        assertEquals(List.of(), Injection.mutate(pod("{\"spec\":{}}"), SETTINGS).patch());
    }

    @Test
    void dumpsGoToAFolderTheSidecarRedacts() {
        Map<String, Object> pod = pod("""
                {"metadata":{"name":"p","annotations":{"seclume.space/redact-dumps":"true",
                  "seclume.space/secret-volumes":"db, nowhere"}},
                 "spec":{"containers":[{"name":"app","image":"app",
                   "securityContext":{"runAsUser":1000,"runAsGroup":1000}}],
                   "volumes":[{"name":"db","secret":{"secretName":"db"}}]}}""");
        Injection.Result result = Injection.mutate(pod, SETTINGS);
        Map<String, Object> after = applied(pod, result);

        assertEquals(List.of("redact-dumps"), result.injected());
        Map<String, Object> app = container(after, "app");
        assertEquals(Injection.JVM_OPTIONS, env(app, "JDK_JAVA_OPTIONS"));
        assertTrue(Json.write(app.get("volumeMounts")).contains("\"mountPath\":\"/seclume/dumps\""));
        assertEquals(2, volumes(after).size());
        assertTrue(Json.write(volumes(after)).contains("{\"name\":\"seclume-dumps\",\"emptyDir\":{}}"));

        Map<String, Object> sidecar = container(after, Injection.SIDECAR);
        assertEquals("registry.example/seclume-heapcheck:1", sidecar.get("image"));
        List<Object> command = Json.asArray(sidecar.get("command"));
        assertEquals(List.of("--watch", "/seclume/dumps", "--interval", "10s", "--discover",
                "--delete-unredactable",
                "--secret-dir", "/seclume/secrets/db"),
                command.subList(command.indexOf("--watch"), command.size()));
        String mounts = Json.write(sidecar.get("volumeMounts"));
        assertTrue(mounts.contains("{\"name\":\"db\",\"mountPath\":\"/seclume/secrets/db\","
                + "\"readOnly\":true}"), mounts);
        Map<String, Object> context = Json.asObject(sidecar.get("securityContext"));
        assertEquals(new Json.Number("1000"), context.get("runAsUser"),
                "the sidecar is not the application's user, and cannot read its dumps");
        assertEquals(Boolean.TRUE, context.get("readOnlyRootFilesystem"));
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("nowhere")),
                result.warnings().toString());
        assertEquals("redact-dumps", annotation(after, Injection.INJECTED));
    }

    /** A volume named twice is mounted once: two mounts at one path make the pod invalid. */
    @Test
    void aSecretVolumeNamedTwiceIsMountedOnce() {
        Map<String, Object> pod = pod("""
                {"metadata":{"name":"p","annotations":{"seclume.space/redact-dumps":"true",
                  "seclume.space/secret-volumes":"db, db,db "}},
                 "spec":{"containers":[{"name":"app","image":"app",
                   "securityContext":{"runAsUser":1000}}],
                   "volumes":[{"name":"db","secret":{"secretName":"db"}}]}}""");
        Map<String, Object> after = applied(pod, Injection.mutate(pod, SETTINGS));
        Map<String, Object> sidecar = container(after, Injection.SIDECAR);
        List<Object> command = Json.asArray(sidecar.get("command"));
        assertEquals(1, command.stream().filter("--secret-dir"::equals).count(), command.toString());
        String mounts = Json.write(sidecar.get("volumeMounts"));
        assertEquals(mounts.indexOf("/seclume/secrets/db"), mounts.lastIndexOf("/seclume/secrets/db"),
                mounts);
    }

    @Test
    void theJvmOptionsOfThePodAreNeitherReplacedNorRepeated() {
        Map<String, Object> pod = pod("""
                {"metadata":{"annotations":{"seclume.space/redact-dumps":"true"}},
                 "spec":{"securityContext":{"runAsUser":1000},"containers":[
                   {"name":"a","env":[{"name":"JAVA_TOOL_OPTIONS","value":"-Ddb.password=hunter2-in-env"}]},
                   {"name":"b","env":[{"name":"JAVA_TOOL_OPTIONS","value":"-Dx=1"},
                                      {"name":"JDK_JAVA_OPTIONS","value":"-Dy=2"}]}]}}""");
        Injection.Result result = Injection.mutate(pod, SETTINGS);
        Map<String, Object> after = applied(pod, result);

        assertFalse(Json.write(result.patch()).contains("hunter2-in-env"),
                "the patch repeats a value of the pod's");
        Map<String, Object> a = container(after, "a");
        assertEquals("-Ddb.password=hunter2-in-env", env(a, "JAVA_TOOL_OPTIONS"));
        assertEquals(Injection.JVM_OPTIONS, env(a, "JDK_JAVA_OPTIONS"));
        Map<String, Object> b = container(after, "b");
        assertEquals("-Dx=1", env(b, "JAVA_TOOL_OPTIONS"));
        assertEquals("-Dy=2", env(b, "JDK_JAVA_OPTIONS"));
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("container b")),
                result.warnings().toString());
    }

    /**
     * {@code envFrom} may set JAVA_TOOL_OPTIONS from a ConfigMap, and an
     * {@code env} entry wins over it: the webhook would have replaced the
     * application's options with its own. It adds no variable then, and says
     * what to add.
     */
    @Test
    void aContainerWithEnvFromKeepsWhatItTakesFromThere() {
        Map<String, Object> pod = pod("""
                {"metadata":{"annotations":{"seclume.space/redact-dumps":"true",
                  "seclume.space/spiffe":"true"}},
                 "spec":{"securityContext":{"runAsUser":1000},"containers":[
                   {"name":"a","envFrom":[{"configMapRef":{"name":"jvm"}}]},
                   {"name":"b","envFrom":[],"env":[{"name":"X","value":"1"}]},
                   {"name":"c","envFrom":[{"secretRef":{"name":"s"}}],
                    "env":[{"name":"SPIFFE_ENDPOINT_SOCKET","value":"unix:///mine.sock"}]}]}}""");
        Injection.Result result = Injection.mutate(pod, SETTINGS);
        Map<String, Object> after = applied(pod, result);

        Map<String, Object> a = container(after, "a");
        assertNull(a.get("env"), Json.write(a));
        assertTrue(Json.write(a.get("volumeMounts")).contains("/seclume/dumps"),
                "the folder is mounted all the same");
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("container a")
                && w.contains("envFrom") && w.contains(Injection.JVM_OPTIONS)),
                result.warnings().toString());
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("container a")
                && w.contains("SPIFFE_ENDPOINT_SOCKET")), result.warnings().toString());

        // An empty envFrom takes nothing.
        Map<String, Object> b = container(after, "b");
        assertEquals(Injection.JVM_OPTIONS, env(b, "JDK_JAVA_OPTIONS"));
        assertEquals("1", env(b, "X"));
        assertTrue(env(b, "SPIFFE_ENDPOINT_SOCKET").startsWith("unix://"));

        // The container's own socket stays, with no warning about it.
        Map<String, Object> c = container(after, "c");
        assertEquals("unix:///mine.sock", env(c, "SPIFFE_ENDPOINT_SOCKET"));
        assertNull(env(c, "JDK_JAVA_OPTIONS"));
        assertFalse(result.warnings().stream().anyMatch(w -> w.contains("container c")
                && w.contains("SPIFFE_ENDPOINT_SOCKET")), result.warnings().toString());
    }

    @Test
    void onlyTheContainersNamedAreChanged() {
        Map<String, Object> pod = pod("""
                {"metadata":{"annotations":{"seclume.space/redact-dumps":"TRUE",
                  "seclume.space/containers":"app, ghost"}},
                 "spec":{"containers":[{"name":"proxy"},
                   {"name":"app","securityContext":{"runAsUser":1000}}]}}""");
        Injection.Result result = Injection.mutate(pod, SETTINGS);
        Map<String, Object> after = applied(pod, result);
        assertNull(container(after, "proxy").get("env"));
        assertEquals(Injection.JVM_OPTIONS, env(container(after, "app"), "JDK_JAVA_OPTIONS"));
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("ghost")));
    }

    @Test
    void aSecondPassChangesNothing() {
        Map<String, Object> pod = pod("""
                {"metadata":{"annotations":{"seclume.space/redact-dumps":"true",
                  "seclume.space/spiffe":"true"}},
                 "spec":{"securityContext":{"runAsUser":1000},"containers":[{"name":"app"}]}}""");
        Injection.Result first = Injection.mutate(pod, SETTINGS);
        Map<String, Object> after = applied(pod, first);
        assertEquals(List.of("redact-dumps", "spiffe"), first.injected());
        assertEquals("redact-dumps,spiffe", annotation(after, Injection.INJECTED));
        Injection.Result second = Injection.mutate(after, SETTINGS);
        assertEquals(List.of(), second.patch(), "the pod was changed twice");
    }

    @Test
    void aNativeSidecarIsAnInitContainerThatKeepsRunning() {
        Injection.Settings settings = new Injection.Settings("img", "/x.jar",
                Duration.ofSeconds(2), true, "128Mi", "1Gi", "csi.spiffe.io", null,
                "/spiffe-workload-api", "spire-agent.sock");
        Map<String, Object> pod = pod("""
                {"metadata":{"annotations":{"seclume.space/redact-dumps":"true"}},
                 "spec":{"securityContext":{"runAsUser":1000},
                   "initContainers":[{"name":"migrate"}],"containers":[{"name":"app"}]}}""");
        Map<String, Object> after = applied(pod, Injection.mutate(pod, settings));
        List<Object> init = Json.asArray(Json.asObject(after.get("spec")).get("initContainers"));
        assertEquals(2, init.size());
        Map<String, Object> sidecar = container(after, Injection.SIDECAR);
        assertEquals("Always", sidecar.get("restartPolicy"));
        assertTrue(Json.asArray(sidecar.get("command")).containsAll(List.of("/x.jar", "2s")));
        assertTrue(Json.write(volumes(after)).contains("\"sizeLimit\":\"1Gi\""));
        assertEquals(1, Json.asArray(Json.asObject(after.get("spec")).get("containers")).size());
    }

    @Test
    void theWorkloadApiSocketIsMountedAndNamed() {
        Map<String, Object> pod = pod("""
                {"metadata":{"annotations":{"seclume.space/spiffe":"true",
                  "seclume.space/injected":"other"}},
                 "spec":{"containers":[{"name":"a"},
                   {"name":"b","env":[{"name":"SPIFFE_ENDPOINT_SOCKET","value":"unix:///own.sock"}]}]}}""");
        Injection.Result result = Injection.mutate(pod, SETTINGS);
        Map<String, Object> after = applied(pod, result);
        assertTrue(Json.write(volumes(after)).contains(
                "{\"name\":\"seclume-spiffe\",\"csi\":"), Json.write(volumes(after)));
        assertEquals("unix:///spiffe-workload-api/spire-agent.sock",
                env(container(after, "a"), "SPIFFE_ENDPOINT_SOCKET"));
        assertEquals("unix:///own.sock", env(container(after, "b"), "SPIFFE_ENDPOINT_SOCKET"));
        assertTrue(Json.write(container(after, "b").get("volumeMounts")).contains(
                "\"readOnly\":true"));
        assertEquals("other,spiffe", annotation(after, Injection.INJECTED));

        Injection.Settings host = new Injection.Settings("img", "/x.jar", Duration.ofSeconds(10),
                false, "256Mi", null, "csi.spiffe.io", "/run/spire/sockets", "/spire",
                "agent.sock", java.util.Set.of("payments"));
        Map<String, Object> hostPath = applied(pod, Injection.mutate(pod, "payments", host));
        assertTrue(Json.write(volumes(hostPath)).contains("/run/spire/sockets"));
        assertEquals("unix:///spire/agent.sock",
                env(container(hostPath, "a"), "SPIFFE_ENDPOINT_SOCKET"));

        // A host directory only in the namespaces named: elsewhere a warning, no volume.
        Injection.Result elsewhere = Injection.mutate(pod, "tenant-b", host);
        assertTrue(!Json.write(elsewhere.patch()).contains("/run/spire/sockets"),
                Json.write(elsewhere.patch()));
        assertTrue(elsewhere.warnings().stream().anyMatch(w -> w.contains("--spiffe-namespaces")),
                elsewhere.warnings().toString());
        assertTrue(Injection.mutate(pod, null, host).warnings().stream()
                .anyMatch(w -> w.contains("--spiffe-namespaces")));
    }

    /**
     * HotSpot writes a dump readable by its owner only, so the sidecar must
     * be the application's user. When the pod does not say which user that
     * is - the image's {@code USER} decides - the sidecar could not read the
     * dump, which would stay on the node unredacted: dumps are not turned on.
     */
    @Test
    void dumpsAreNotTurnedOnWhenTheApplicationsUserIsUnknown() {
        Map<String, Object> pod = pod("""
                {"metadata":{"annotations":{"seclume.space/redact-dumps":"true"}},
                 "spec":{"containers":[{"name":"app","image":"app"}]}}""");
        Injection.Result result = Injection.mutate(pod, SETTINGS);
        String patch = Json.write(result.patch());
        assertFalse(patch.contains("HeapDumpOnOutOfMemoryError"), patch);
        assertFalse(patch.contains(Injection.SIDECAR), patch);
        assertFalse(patch.contains(Injection.DUMPS_VOLUME), patch);
        assertEquals(List.of(), result.injected());
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("runAsUser")),
                result.warnings().toString());
    }

    @Test
    void theApplicationsUserMayComeFromThePod() {
        Map<String, Object> pod = pod("""
                {"metadata":{"annotations":{"seclume.space/redact-dumps":"true"}},
                 "spec":{"securityContext":{"runAsUser":2000,"runAsGroup":3000},
                   "containers":[{"name":"a"},
                     {"name":"b","securityContext":{"runAsUser":2000}}]}}""");
        Injection.Result result = Injection.mutate(pod, SETTINGS);
        Map<String, Object> after = applied(pod, result);
        assertEquals(List.of("redact-dumps"), result.injected());
        Map<String, Object> context = Json.asObject(container(after, Injection.SIDECAR)
                .get("securityContext"));
        assertEquals(new Json.Number("2000"), context.get("runAsUser"));
        assertEquals(new Json.Number("3000"), context.get("runAsGroup"));
        assertEquals(Boolean.TRUE, context.get("runAsNonRoot"));
    }

    @Test
    void dumpsAreNotTurnedOnForContainersOfDifferentUsers() {
        Map<String, Object> pod = pod("""
                {"metadata":{"annotations":{"seclume.space/redact-dumps":"true"}},
                 "spec":{"securityContext":{"runAsUser":1000},
                   "containers":[{"name":"a"},
                     {"name":"b","securityContext":{"runAsUser":1001}}]}}""");
        Injection.Result result = Injection.mutate(pod, SETTINGS);
        String patch = Json.write(result.patch());
        assertFalse(patch.contains("HeapDumpOnOutOfMemoryError"), patch);
        assertEquals(List.of(), result.injected());
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("runAsUser")
                && w.contains(Injection.CONTAINERS)), result.warnings().toString());

        // Naming one of them is enough.
        Map<String, Object> one = pod("""
                {"metadata":{"annotations":{"seclume.space/redact-dumps":"true",
                  "seclume.space/containers":"b"}},
                 "spec":{"securityContext":{"runAsUser":1000},
                   "containers":[{"name":"a"},
                     {"name":"b","securityContext":{"runAsUser":1001}}]}}""");
        Map<String, Object> after = applied(one, Injection.mutate(one, SETTINGS));
        assertEquals(new Json.Number("1001"), Json.asObject(container(after, Injection.SIDECAR)
                .get("securityContext")).get("runAsUser"));
    }

    /**
     * Pod Security {@code restricted} judges the pod after this webhook: a
     * sidecar without a seccomp profile got a pod refused that was admitted
     * without the webhook - its application set the profile per container.
     */
    @Test
    void theSidecarHasASeccompProfile() {
        Map<String, Object> pod = pod("""
                {"metadata":{"annotations":{"seclume.space/redact-dumps":"true"}},
                 "spec":{"containers":[{"name":"app","securityContext":{"runAsUser":1000,
                   "seccompProfile":{"type":"RuntimeDefault"}}}]}}""");
        Map<String, Object> after = applied(pod, Injection.mutate(pod, SETTINGS));
        Map<String, Object> context = Json.asObject(container(after, Injection.SIDECAR)
                .get("securityContext"));
        assertEquals(Map.of("type", "RuntimeDefault"), context.get("seccompProfile"));

        // A profile of the pod's own - stricter, perhaps - is the sidecar's too.
        Map<String, Object> own = pod("""
                {"metadata":{"annotations":{"seclume.space/redact-dumps":"true"}},
                 "spec":{"securityContext":{"runAsUser":1000,"seccompProfile":
                   {"type":"Localhost","localhostProfile":"profiles/java.json"}},
                   "containers":[{"name":"app"}]}}""");
        Map<String, Object> inherited = applied(own, Injection.mutate(own, SETTINGS));
        assertNull(Json.asObject(container(inherited, Injection.SIDECAR)
                .get("securityContext")).get("seccompProfile"));

        // Never weaker than the runtime's default.
        Map<String, Object> unconfined = pod("""
                {"metadata":{"annotations":{"seclume.space/redact-dumps":"true"}},
                 "spec":{"securityContext":{"runAsUser":1000,"seccompProfile":
                   {"type":"Unconfined"}},"containers":[{"name":"app"}]}}""");
        Map<String, Object> confined = applied(unconfined, Injection.mutate(unconfined, SETTINGS));
        assertEquals(Map.of("type", "RuntimeDefault"), Json.asObject(container(confined,
                Injection.SIDECAR).get("securityContext")).get("seccompProfile"));
    }

    /**
     * An image's {@code ENV JAVA_TOOL_OPTIONS} - an agent, the heap's size -
     * is out of the webhook's sight, and an {@code env} entry of the same
     * name replaced it: the options go where images rarely set anything.
     */
    @Test
    void theOptionsDoNotReplaceWhatTheImageMaySet() {
        Map<String, Object> pod = pod("""
                {"metadata":{"annotations":{"seclume.space/redact-dumps":"true"}},
                 "spec":{"securityContext":{"runAsUser":1000},"containers":[{"name":"a"},
                   {"name":"b","env":[{"name":"JDK_JAVA_OPTIONS","value":"-Dmine=1"}]}]}}""");
        Injection.Result result = Injection.mutate(pod, SETTINGS);
        Map<String, Object> after = applied(pod, result);
        Map<String, Object> a = container(after, "a");
        assertNull(env(a, "JAVA_TOOL_OPTIONS"), Json.write(a));
        assertEquals(Injection.JVM_OPTIONS, env(a, "JDK_JAVA_OPTIONS"));
        Map<String, Object> b = container(after, "b");
        assertNull(env(b, "JAVA_TOOL_OPTIONS"), Json.write(b));
        assertEquals("-Dmine=1", env(b, "JDK_JAVA_OPTIONS"));
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("container b")
                && w.contains("JDK_JAVA_OPTIONS") && w.contains(Injection.JVM_OPTIONS)),
                result.warnings().toString());
    }

    /** A dump the sidecar cannot make clean is deleted, not kept with its secrets. */
    @Test
    void aDumpTheSidecarCannotRedactIsDeleted() {
        Map<String, Object> pod = pod("""
                {"metadata":{"annotations":{"seclume.space/redact-dumps":"true"}},
                 "spec":{"containers":[{"name":"app","securityContext":{"runAsUser":1000}}]}}""");
        Map<String, Object> after = applied(pod, Injection.mutate(pod, SETTINGS));
        assertTrue(Json.asArray(container(after, Injection.SIDECAR).get("command"))
                .contains("--delete-unredactable"));
    }

    @Test
    void settingsThatCannotWorkAreRefused() {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> Injection.Settings.of(" "));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> new Injection.Settings("img", "/x.jar", Duration.ZERO, false, "1Mi",
                        null, "d", null, "/m", "s"));
        // A host directory with no namespaces named would go to any pod that asks.
        IllegalArgumentException host = org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class, () -> new Injection.Settings("img", "/x.jar",
                        Duration.ofSeconds(10), false, "1Mi", null, "d", "/run/spire", "/m", "s"));
        assertTrue(host.getMessage().contains("--spiffe-namespaces"), host.getMessage());
    }

    /** A pod that asks for both, with {@code containers} of them, and two annotations' values. */
    private static Injection.Result of(int containers, String named, String secretVolumes) {
        StringBuilder all = new StringBuilder();
        for (int i = 0; i < containers; i++) {
            all.append(i == 0 ? "" : ",").append("{\"name\":\"c").append(i).append("\"}");
        }
        Map<String, Object> annotations = new java.util.LinkedHashMap<>();
        annotations.put(Injection.REDACT, "true");
        annotations.put(Injection.SPIFFE, "true");
        annotations.put(Injection.CONTAINERS, named);
        annotations.put(Injection.SECRET_VOLUMES, secretVolumes);
        return Injection.mutate(Map.of("metadata", Map.of("annotations", annotations), "spec",
                pod("{\"securityContext\":{\"runAsUser\":1},\"containers\":[" + all + "]}")),
                SETTINGS);
    }

    private static String names(int count) {
        return "c0" + ",c0".repeat(count - 1);
    }

    /**
     * Each container is a patch, and each name that is not there a warning, of hundreds of bytes: a
     * review of a few hundred KB took the webhook's whole heap or half a minute of its time, and
     * while it did the pods of others went in without what they had asked for.
     */
    @Test
    void whatNoPodHasIsNotLookedAt() {
        int most = Injection.MOST;
        assertEquals(List.of("redact-dumps", "spiffe"), of(most, null, null).injected());
        assertEquals(List.of("redact-dumps", "spiffe"),
                of(1, names(most), names(most)).injected());
        for (Injection.Result much : List.of(of(most + 1, null, null), of(1, names(most + 1), null),
                of(1, null, names(most + 1)))) {
            assertEquals(List.of(), much.patch());
            assertEquals(List.of(), much.injected());
            assertEquals(1, much.warnings().size(), "one warning, whatever the size");
            assertTrue(much.warnings().get(0).contains("is not changed"), much.warnings().get(0));
        }
    }
}
