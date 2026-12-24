package space.seclume.verify;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code --policy}, {@code --quantum} and {@code --cbom-diff} on the CBOM
 * fixtures in {@code src/test/resources/cbom}, which the GitHub Action's CI
 * job uses as well: {@code release-1.json} (post-quantum TLS, a KMS data key)
 * and {@code release-2.json} (the hybrid lost, an RSA-2048 key added, a data
 * key from a file).
 */
class PolicyTest {

    @TempDir
    Path directory;

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private PrintStream out() {
        return new PrintStream(out, true, StandardCharsets.UTF_8);
    }

    private PrintStream err() {
        return new PrintStream(err, true, StandardCharsets.UTF_8);
    }

    private static String fixture(String name) {
        return Path.of("src/test/resources/cbom", name).toString();
    }

    private String printed() {
        return out.toString(StandardCharsets.UTF_8);
    }

    private static List<space.seclume.inventory.CryptoInventory.Asset> noConnection(String url) {
        throw new AssertionError("no connection expected for a file: " + url);
    }

    @Test
    void theFirstReleaseMeetsAStrictPolicyTheSecondDoesNot() throws Exception {
        Path policy = Files.writeString(directory.resolve("policy.properties"), """
                rsa.min-bits=3072
                tls.require-hybrid=true
                data-key.require-kms=true
                quantum=warn
                """);
        assertEquals(0, Policy.policy(List.of(policy.toString(), fixture("release-1.json")), out(), err(),
                PolicyTest::noConnection), err.toString(StandardCharsets.UTF_8));
        out.reset();
        assertEquals(1, Policy.policy(List.of(policy.toString(), fixture("release-2.json")), out(), err(),
                PolicyTest::noConnection));
        String report = printed();
        assertTrue(report.contains("`tls.require-hybrid`"), report);
        assertTrue(report.contains("`rsa.min-bits`"), report);
        assertTrue(report.contains("`data-key.require-kms`"), report);
        out.reset();
        assertEquals(1, Policy.policy(List.of(policy.toString(), fixture("release-2.json"), "--json"),
                out(), err(), PolicyTest::noConnection));
        assertTrue(printed().startsWith("{\"fails\": true"), printed());
    }

    @Test
    void theQuantumReportOfEachRelease() {
        assertEquals(0, Policy.quantum(List.of(fixture("release-1.json")), out(), err(),
                PolicyTest::noConnection));
        assertTrue(printed().contains("## Post-quantum readiness"), printed());
        out.reset();
        assertEquals(0, Policy.quantum(List.of(fixture("release-2.json"), "--json"), out(), err(),
                PolicyTest::noConnection));
        assertTrue(printed().contains("\"priority\": \"high\""), printed());
    }

    @Test
    void theSecondReleaseIsAStepBackTheReverseIsNot() {
        assertEquals(1, Policy.diff(List.of(fixture("release-1.json"), fixture("release-2.json")),
                out(), err()));
        assertTrue(printed().contains("**back**"), printed());
        out.reset();
        assertEquals(0, Policy.diff(List.of(fixture("release-2.json"), fixture("release-1.json")),
                out(), err()));
        out.reset();
        assertEquals(0, Policy.diff(List.of(fixture("release-1.json"), fixture("release-1.json")),
                out(), err()));
        assertTrue(printed().contains("No change."));
    }

    @Test
    void aJdbcUrlIsConnectedToAFileIsRead() {
        boolean[] connected = {false};
        assertEquals(2, Policy.quantum(List.of("jdbc:seclume:postgresql://db/app"), out(), err(), url -> {
            connected[0] = true;
            return List.of();
        }));
        assertTrue(connected[0]);
    }

    /** An inventory of nothing met every policy, and was a hundred percent quantum-safe. */
    @Test
    void anEmptyInventoryPassesNothing() throws Exception {
        Path policy = Files.writeString(directory.resolve("empty.properties"), "tls.min-version=1.3\n");
        Path cbom = Files.writeString(directory.resolve("empty.json"),
                "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[]}");
        assertEquals(2, Policy.policy(List.of(policy.toString(), cbom.toString()), out(), err(),
                PolicyTest::noConnection));
        assertEquals(2, Policy.quantum(List.of(cbom.toString()), out(), err(),
                PolicyTest::noConnection));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("nothing was checked"));
    }

    /** A CBOM past the limit is refused by its size, before a byte of it is read. */
    @Test
    void aCbomBeyondTheLimitIsNotRead() throws Exception {
        Path huge = directory.resolve("huge.json");
        try (java.nio.channels.FileChannel file = java.nio.channels.FileChannel.open(huge,
                java.nio.file.StandardOpenOption.CREATE_NEW, java.nio.file.StandardOpenOption.WRITE,
                java.nio.file.StandardOpenOption.SPARSE)) {
            file.position(Policy.MAX_CBOM_BYTES);
            file.write(java.nio.ByteBuffer.wrap(new byte[] {'}'}));
        }
        assertEquals(2, Policy.quantum(List.of(huge.toString()), out(), err(),
                PolicyTest::noConnection));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("nothing was read"),
                err.toString(StandardCharsets.UTF_8));
    }

    /** Nothing was looked at, so nothing broke a rule - and that was reported as a pass. */
    @Test
    void aServerNobodyReachedMeetsNoPolicy() throws Exception {
        Path policy = directory.resolve("reach.properties");
        Files.writeString(policy, "tls.min-version=1.3\n");
        for (String url : List.of("jdbc:nobody:here", "jdbc:seclume:postgresql://127.0.0.1:1/x"
                + "?provider=file&path=/nowhere&connectTimeout=1")) {
            assertEquals(2, Policy.policy(List.of(policy.toString(), url), out(), err(),
                    Policy::connect), url);
            assertEquals(2, Policy.quantum(List.of(url), out(), err(), Policy::connect), url);
        }
    }

    @Test
    void wrongCallsAndUnreadableInputAreTwo() throws Exception {
        assertEquals(2, Policy.policy(List.of("only-one"), out(), err(), PolicyTest::noConnection));
        assertEquals(2, Policy.policy(List.of(directory.resolve("absent").toString(),
                fixture("release-1.json")), out(), err(), PolicyTest::noConnection));
        Path bad = Files.writeString(directory.resolve("bad.properties"), "rsa.min-bits=lots\n");
        assertEquals(2, Policy.policy(List.of(bad.toString(), fixture("release-1.json")), out(), err(),
                PolicyTest::noConnection));
        Path notCbom = Files.writeString(directory.resolve("x.json"), "{\"bomFormat\": \"SPDX\"}");
        assertEquals(2, Policy.quantum(List.of(notCbom.toString()), out(), err(), PolicyTest::noConnection));
        assertEquals(2, Policy.diff(List.of(fixture("release-1.json")), out(), err()));
        assertEquals(2, Policy.diff(List.of(fixture("release-1.json"), notCbom.toString()), out(), err()));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("cannot be read as a CBOM"));
    }
}
