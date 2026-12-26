package space.seclume.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Date;

import org.junit.jupiter.api.Test;

/**
 * {@code tlsRootCert=aws-rds}: Amazon RDS's global CA bundle ships with the
 * library, so an RDS connection can be verified without downloading it or
 * touching the JVM's trust store.
 */
class AwsRdsBundleTest {

    @Test
    void theBundleIsEveryRegionsCa() throws Exception {
        KeyStore store = TrustChoice.store("aws-rds");
        int count = 0;
        int valid = 0;
        Date now = new Date();
        for (String alias : Collections.list(store.aliases())) {
            X509Certificate certificate = (X509Certificate) store.getCertificate(alias);
            count++;
            assertTrue(certificate.getBasicConstraints() >= 0,
                    "not a CA: " + certificate.getSubjectX500Principal());
            assertTrue(certificate.getSubjectX500Principal().getName().contains("Amazon"),
                    certificate.getSubjectX500Principal().getName());
            if (!now.before(certificate.getNotBefore()) && !now.after(certificate.getNotAfter())) {
                valid++;
            }
        }
        // 108 of RDS's own bundle (25.09.2026) and the four Amazon Trust Services
        // roots (26.09.2026): an Aurora express cluster's relay and RDS Proxy
        // present certificates from those, and the bundle refused them.
        assertEquals(112, count, "108 RDS CAs and four Amazon roots");
        assertTrue(valid > 100, "only " + valid + " of " + count + " are valid today - the "
                + "bundle wants refreshing from truststore.pki.rds.amazonaws.com");
    }

    /** Parsed once - it was, for every connection - and again when the file is another one. */
    @Test
    void aCaIsReadOnceAndAgainWhenItsFileIsReplaced(@org.junit.jupiter.api.io.TempDir
            java.nio.file.Path directory) throws Exception {
        assertSame(trust("aws-rds"), trust("aws-rds"));

        org.junit.jupiter.api.Assumptions.assumeTrue(
                space.seclume.tls.TestCertificates.available(), "no keytool in this JDK");
        try (space.seclume.tls.TestCertificates one = space.seclume.tls.TestCertificates.generate();
             space.seclume.tls.TestCertificates two =
                     space.seclume.tls.TestCertificates.generate()) {
            java.nio.file.Path file = directory.resolve("ca.pem");
            java.nio.file.Files.writeString(file, one.caPem());
            assertNotSame(trust(file.toString()), trust(file.toString()),
                    "written a moment ago: it may be written again within its time stamp");
            written(file, 60);
            space.seclume.tls.CertificateTrust kept = trust(file.toString());
            assertSame(kept, trust(file.toString()));
            assertSame(kept, trust(file.toString()));

            written(file, 30);
            space.seclume.tls.CertificateTrust touched = trust(file.toString());
            assertNotSame(kept, touched, "another time");

            java.nio.file.attribute.FileTime time =
                    java.nio.file.Files.getLastModifiedTime(file);
            java.nio.file.Files.writeString(file, two.caPem() + "\n\n");
            java.nio.file.Files.setLastModifiedTime(file, time);
            assertNotSame(touched, trust(file.toString()), "another size");

            space.seclume.tls.CertificateTrust sized = trust(file.toString());
            Object key = java.nio.file.Files.readAttributes(file,
                    java.nio.file.attribute.BasicFileAttributes.class).fileKey();
            if (key != null) {                          // null on Windows
                java.nio.file.Path next = directory.resolve("next.pem");
                java.nio.file.Files.copy(file, next);
                java.nio.file.Files.setLastModifiedTime(next, time);
                java.nio.file.Files.move(next, file,
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                assertNotSame(sized, trust(file.toString()), "another file by the same name");
            }

            java.nio.file.Files.delete(file);
            assertThrows(java.io.IOException.class, () -> trust(file.toString()),
                    "gone, and still trusted");
        }
    }

    /** A choice for the secret managers ends with the read it was made for, and nests. */
    @Test
    void aChoiceHoldsForItsReadAlone() throws Exception {
        TrustChoice.Choice one = new TrustChoice.Choice("/one.pem", null);
        TrustChoice.Choice two = new TrustChoice.Choice("/two.pem", null);
        assertNull(TrustChoice.forSecrets());
        TrustChoice.forSecrets(one, () -> {
            assertSame(one, TrustChoice.forSecrets());
            TrustChoice.forSecrets(two, () -> assertChosen(two));
            TrustChoice.forSecrets(null, () -> assertChosen(one));
            return assertChosen(one);
        });
        assertNull(TrustChoice.forSecrets());
        TrustChoice.Choice pinned = new TrustChoice.Choice("/db.pem", new byte[32]);
        TrustChoice.during(pinned, () -> {
            assertEquals(new TrustChoice.Choice("/db.pem", null), TrustChoice.forSecrets());
            return TrustChoice.forSecrets(two, () -> assertChosen(two));
        });
        assertNull(TrustChoice.forSecrets());
        assertNull(TrustChoice.current());
    }

    private static Object assertChosen(TrustChoice.Choice choice) {
        assertSame(choice, TrustChoice.forSecrets());
        return choice;
    }

    private static void written(java.nio.file.Path file, long secondsAgo)
            throws java.io.IOException {
        java.nio.file.Files.setLastModifiedTime(file, java.nio.file.attribute.FileTime.from(
                java.time.Instant.now().minusSeconds(secondsAgo)));
    }

    private static space.seclume.tls.CertificateTrust trust(String path)
            throws java.io.IOException {
        return TrustChoice.during(new TrustChoice.Choice(path, null),
                TrustChoice::certificateTrust);
    }

    @Test
    void aNameThatIsNeitherABundleNorAFileIsRefused() {
        assertThrows(java.io.IOException.class, () -> TrustChoice.store("aws-rds-typo"));
    }
}
