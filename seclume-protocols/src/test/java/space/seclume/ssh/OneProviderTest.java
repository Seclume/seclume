package space.seclume.ssh;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.common.NamedFactory;
import org.apache.sshd.common.NamedResource;
import org.apache.sshd.common.signature.BuiltinSignatures;
import org.apache.sshd.common.signature.Signature;
import org.apache.sshd.common.util.security.SecurityProviderChoice;
import org.apache.sshd.common.util.security.SecurityUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import space.seclume.crypto.OpenSslSigningKey;
import space.seclume.tck.ChildJvm;

/**
 * SSHD asks one provider by its name for every signature once it has one it prefers, as it does
 * with Bouncy Castle on the class path. No such provider takes a key that is in OpenSSL.
 */
class OneProviderTest {

    @TempDir
    Path directory;

    @Test
    void aKeyInOpenSslSignsBesideAProviderThatSshdPrefers() throws Exception {
        assumeTrue(OpenSslSigningKey.available(), "OpenSSL 3 on 64-bit Linux");
        KeyFiles rsa = KeyFiles.make(directory.resolve("rsa"), "rsa:2048");
        KeyFiles ec = KeyFiles.make(directory.resolve("ec"), "ec:P-384");
        for (String[] one : new String[][] {
            {"SunRsaSign", rsa.spec(), "rsa-sha2-256", "SHA256withRSA"},
            {"SunRsaSign", rsa.spec(), "rsa-sha2-512", "SHA512withRSA"},
            {"SunEC", ec.spec(), "ecdsa-sha2-nistp384", "SHA384withECDSA"}}) {
            // What SSHD has chosen holds for the whole JVM.
            ChildJvm.Result result = ChildJvm.run(Preferring.class, List.of(one), 60);
            assertEquals(0, result.exitCode(), result.output());
        }
    }

    /** {@code <provider> <key> <algorithm> <its name in the JCA>}: signs with SSHD's own signature, and with ours. */
    static final class Preferring {

        public static void main(String[] args) throws Exception {
            // Kept by SSHD for each algorithm from the first time it is asked for.
            SecurityUtils.setDefaultProviderChoice(
                    SecurityProviderChoice.toSecurityProviderChoice(args[0]));
            SecurityUtils.getSignature(args[3]);
            SecurityUtils.setDefaultProviderChoice(SecurityProviderChoice.EMPTY);
            KeyPair key = SeclumeSsh.keyPair(args[1]);
            SshClient client = SshClient.setUpDefaultClient();
            List<String> names = NamedResource.getNameList(client.getSignatureFactories());
            Signature own = NamedFactory.create(client.getSignatureFactories(), args[2]);
            try {
                own.initSigner(null, key.getPrivate());
                throw new AssertionError(args[0] + " takes the key: this shows nothing");
            } catch (InvalidKeyException asBouncyCastleSays) {
                // which was the end of every login
            }
            SeclumeSsh.withIdentity(client, args[1]);
            if (!names.equals(NamedResource.getNameList(client.getSignatureFactories()))) {
                throw new AssertionError(names + " became "
                        + NamedResource.getNameList(client.getSignatureFactories()));
            }
            byte[] text = "signed".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            Signature signing = NamedFactory.create(client.getSignatureFactories(), args[2]);
            signing.initSigner(null, key.getPrivate());
            signing.update(null, text);
            byte[] signature = signing.sign(null);
            for (Signature verifying : List.of(own,
                    NamedFactory.create(client.getSignatureFactories(), args[2]))) {
                verifying.initVerifier(null, key.getPublic());
                verifying.update(null, text);
                if (!verifying.verify(null, signature)) {
                    throw new AssertionError("does not verify with " + verifying);
                }
            }
            System.exit(0);
        }
    }

    /** What an application has put there itself is its own, and so is what these keys never use. */
    @Test
    void onlySshdsOwnSignaturesAreReplaced() {
        NamedFactory<Signature> application = new NamedFactory<>() {
            @Override
            public String getName() {
                return "rsa-sha2-256";
            }

            @Override
            public Signature create() {
                throw new AssertionError("nobody signs here");
            }
        };
        List<NamedFactory<Signature>> before = new ArrayList<>(List.of(application,
                BuiltinSignatures.rsaSHA512, BuiltinSignatures.nistp521, BuiltinSignatures.rsa));
        SshClient client = SshClient.setUpDefaultClient();
        client.setSignatureFactories(before);
        OpenSslSignatures.use(client);
        List<NamedFactory<Signature>> after = client.getSignatureFactories();
        assertEquals(NamedResource.getNameList(before), NamedResource.getNameList(after));
        assertSame(application, after.get(0));
        assertSame(BuiltinSignatures.rsa, after.get(3));
        assertTrue(after.get(1) != before.get(1) && after.get(2) != before.get(2));
        OpenSslSignatures.use(client);
        assertSame(after, client.getSignatureFactories(), "once is enough");
    }
}
