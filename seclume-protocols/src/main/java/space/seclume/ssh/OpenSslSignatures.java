package space.seclume.ssh;

import java.security.GeneralSecurityException;
import java.security.Key;
import java.util.ArrayList;
import java.util.List;

import org.apache.sshd.common.NamedFactory;
import org.apache.sshd.common.session.SessionContext;
import org.apache.sshd.common.signature.BuiltinSignatures;
import org.apache.sshd.common.signature.Signature;
import org.apache.sshd.common.signature.SignatureECDSA;
import org.apache.sshd.common.signature.SignatureFactoriesManager;
import org.apache.sshd.common.signature.SignatureFactory;
import org.apache.sshd.common.signature.SignatureRSASHA256;
import org.apache.sshd.common.signature.SignatureRSASHA512;

import space.seclume.keys.OpenSslPrivateKey;

/**
 * SSHD's own signatures, but for a key in OpenSSL the JCA is asked without a provider's name.
 *
 * <p>SSHD takes Bouncy Castle by itself where it finds it on the class path, and asks that one
 * provider for each signature. It wants the private key's encoding, which this key does not give,
 * so every login failed - for the want of a library that some other dependency brought along.
 * Asked without a name, the JCA goes on to the provider that takes the key. Other keys, and the
 * server's, are signed and verified as before.
 */
final class OpenSslSignatures {

    private OpenSslSignatures() {
    }

    /** Puts them in the place of SSHD's, whose names and order stay; an application's own stay too. */
    static void use(SignatureFactoriesManager manager) {
        List<NamedFactory<Signature>> all = manager.getSignatureFactories();
        if (all == null) {
            return;
        }
        List<NamedFactory<Signature>> replaced = new ArrayList<>(all.size());
        boolean any = false;
        for (NamedFactory<Signature> one : all) {
            boolean ours = one instanceof BuiltinSignatures builtin && of(builtin.create()) != null;
            replaced.add(ours ? new Factory((BuiltinSignatures) one) : one);
            any |= ours;
        }
        if (any) {
            manager.setSignatureFactories(replaced);
        }
    }

    private record Factory(BuiltinSignatures builtin) implements SignatureFactory {

        @Override
        public String getName() {
            return builtin.getName();
        }

        @Override
        public boolean isSupported() {
            return builtin.isSupported();
        }

        @Override
        public Signature create() {
            return of(builtin.create());
        }
    }

    /** The same signature for these keys, or null for one that they are never used with. */
    private static Signature of(Signature builtin) {
        if (builtin.getClass() == SignatureRSASHA256.class) {
            return new SignatureRSASHA256() {
                @Override
                protected java.security.Signature doInitSignature(SessionContext session,
                        String algorithm, Key key, boolean signing) throws GeneralSecurityException {
                    return takes(key) ? java.security.Signature.getInstance(algorithm)
                            : super.doInitSignature(session, algorithm, key, signing);
                }
            };
        }
        if (builtin.getClass() == SignatureRSASHA512.class) {
            return new SignatureRSASHA512() {
                @Override
                protected java.security.Signature doInitSignature(SessionContext session,
                        String algorithm, Key key, boolean signing) throws GeneralSecurityException {
                    return takes(key) ? java.security.Signature.getInstance(algorithm)
                            : super.doInitSignature(session, algorithm, key, signing);
                }
            };
        }
        return builtin instanceof SignatureECDSA ecdsa ? new Ecdsa(ecdsa) : null;
    }

    private static final class Ecdsa extends SignatureECDSA {

        Ecdsa(SignatureECDSA of) {
            super(of.getAlgorithm(), of.getSshAlgorithmName(of.getAlgorithm()));
        }

        @Override
        protected java.security.Signature doInitSignature(SessionContext session,
                String algorithm, Key key, boolean signing) throws GeneralSecurityException {
            return takes(key) ? java.security.Signature.getInstance(algorithm)
                    : super.doInitSignature(session, algorithm, key, signing);
        }
    }

    private static boolean takes(Key key) {
        return key instanceof OpenSslPrivateKey;
    }
}
