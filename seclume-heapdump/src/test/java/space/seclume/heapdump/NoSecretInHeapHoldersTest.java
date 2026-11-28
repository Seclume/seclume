package space.seclume.heapdump;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import space.seclume.tck.ChildJvm;
import space.seclume.tck.NoSecretInHeap;

/**
 * seclume-tck's {@code NoSecretInHeap} with this module on the classpath, as
 * an application's tests would have it: a finding names the class and the
 * field that hold the secret, and discovery finds a credential nobody named -
 * without the report ever carrying its value.
 *
 * <p>Each case runs in a child JVM: a secret this test held would be in its
 * own heap. The probes make their secrets from random bytes, so that no
 * literal sits in a constant pool.
 */
class NoSecretInHeapHoldersTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String ALPHANUMERIC =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    /** The secret named in a file: the failure says which field holds it. */
    @Test
    void aFindingNamesTheFieldThatHoldsIt(@TempDir Path directory) throws Exception {
        Path secret = directory.resolve("db-password");
        byte[] text = new byte[32]; // seclume-allow: random letters on their way to a file
        for (int i = 0; i < text.length; i++) {
            text[i] = (byte) ALPHANUMERIC.charAt(RANDOM.nextInt(ALPHANUMERIC.length()));
        }
        Files.write(secret, text);
        ChildJvm.Result result = ChildJvm.run(FieldProbe.class, List.of(secret.toString()), 300);
        assertEquals(1, result.exitCode(), result.output());
        assertTrue(result.output().contains("the secret from db-password"), result.output());
        assertTrue(result.output().contains("held by")
                && result.output().contains("FieldProbe.configuredPassword"),
                "the holder is not named: " + result.output());
        assertFalse(result.output().contains("seclume-heapdump on the test classpath"),
                "the hint for a classpath without this module, with it: " + result.output());
    }

    /**
     * A token nobody named: discovery finds its kind and holder, and the
     * report - which goes to a build log - does not carry it.
     */
    @Test
    void discoveryFindsAnUnnamedTokenAndSaysNothingOfIt(@TempDir Path directory)
            throws Exception {
        Path written = directory.resolve("token-the-probe-made");
        ChildJvm.Result result = ChildJvm.run(TokenProbe.class, List.of(written.toString()), 300);
        assertEquals(1, result.exitCode(), result.output());
        assertTrue(result.output().contains("credentials of a known shape"), result.output());
        assertTrue(result.output().contains("github-token"), result.output());
        assertTrue(result.output().contains("TokenProbe.apiToken"),
                "the holder is not named: " + result.output());
        // Compared as bytes read from the probe's file: as a String here, it
        // would be just one more copy, and this JVM is not the one examined.
        byte[] token = Files.readAllBytes(written); // seclume-allow: compared with the output, nothing else
        assertFalse(result.output().contains(new String(token, StandardCharsets.US_ASCII)),
                "the report carries the token it found");
    }

    /** Reads its secret into a field, as a configuration class does, and checks. */
    public static final class FieldProbe {

        static String configuredPassword;

        public static void main(String[] arguments) throws Exception {
            configuredPassword = Files.readString(Path.of(arguments[0])); // seclume-allow: this probe leaks on purpose
            try {
                NoSecretInHeap.assertAbsent(Path.of(arguments[0]));
            } catch (AssertionError found) {
                System.out.println(found.getMessage());
                System.exit(1);
            }
            System.out.println(configuredPassword.isEmpty() ? "never" : "not found");
            System.exit(0);
        }
    }

    /** Holds a GitHub-shaped token in a field, writes it where the test can compare, and checks. */
    public static final class TokenProbe {

        static String apiToken;

        public static void main(String[] arguments) throws Exception {
            StringBuilder token = new StringBuilder("ghp_"); // seclume-allow: a made-up token, on purpose
            for (int i = 0; i < 36; i++) {
                token.append(ALPHANUMERIC.charAt(RANDOM.nextInt(ALPHANUMERIC.length())));
            }
            apiToken = token.toString();
            Files.writeString(Path.of(arguments[0]), apiToken);
            try {
                NoSecretInHeap.assertNoKnownCredentials();
            } catch (AssertionError found) {
                System.out.println(found.getMessage());
                System.exit(1);
            }
            System.out.println(apiToken.isEmpty() ? "never" : "not found");
            System.exit(0);
        }
    }
}
