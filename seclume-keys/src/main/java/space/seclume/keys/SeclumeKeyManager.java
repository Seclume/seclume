package space.seclume.keys;

import java.net.Socket;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.security.auth.x500.X500Principal;

/**
 * One certificate chain and its key in OpenSSL: what a TLS server presents,
 * or a client asked for its certificate.
 *
 * <p>JSSE asks for the key by type - {@code RSA}, {@code RSASSA-PSS} (an RSA
 * key signing with PSS, which TLS 1.3 always does), {@code EC} - and gets the
 * one alias when the type fits; a client's certificate only where the server
 * names no authorities or one of the chain's.
 */
final class SeclumeKeyManager extends X509ExtendedKeyManager {

    static final String ALIAS = "seclume";

    private final X509Certificate[] chain;
    private final OpenSslPrivateKey key;

    SeclumeKeyManager(X509Certificate[] chain, OpenSslPrivateKey key) {
        this.chain = chain.clone();
        this.key = key;
    }

    private boolean fits(String keyType) {
        if (keyType == null) {
            return false;
        }
        return switch (key.getAlgorithm()) {
            case "RSA" -> keyType.equals("RSA") || keyType.equals("RSASSA-PSS");
            case "EC" -> keyType.equals("EC");
            case "EdDSA" -> keyType.equals("EdDSA") || keyType.equals("Ed25519");
            default -> false;
        };
    }

    /**
     * Whether a server that names the authorities it takes certificates of would take this one:
     * a certificate of the chain is issued by one of them, or it names none. Sent all the same,
     * the certificate told every other server the context is used for who this client is - and
     * one that lets clients without a certificate in refused the connection for a wrong one.
     */
    private boolean issuedByOneOf(Principal[] issuers) {
        if (issuers == null || issuers.length == 0) {
            return true;
        }
        for (Principal issuer : issuers) {
            X500Principal named = issuer instanceof X500Principal x500 ? x500
                    : new X500Principal(issuer.getName());
            for (X509Certificate certificate : chain) {
                if (certificate.getIssuerX500Principal().equals(named)) {
                    return true;
                }
            }
        }
        return false;
    }

    private String choose(String[] keyTypes, Principal[] issuers) {
        if (keyTypes != null && issuedByOneOf(issuers)) {
            for (String keyType : keyTypes) {
                if (fits(keyType)) {
                    return ALIAS;
                }
            }
        }
        return null;
    }

    @Override
    public String[] getClientAliases(String keyType, Principal[] issuers) {
        return fits(keyType) && issuedByOneOf(issuers) ? new String[] {ALIAS} : null;
    }

    @Override
    public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
        return choose(keyType, issuers);
    }

    @Override
    public String chooseEngineClientAlias(String[] keyType, Principal[] issuers,
                                          SSLEngine engine) {
        return choose(keyType, issuers);
    }

    @Override
    public String[] getServerAliases(String keyType, Principal[] issuers) {
        return fits(keyType) ? new String[] {ALIAS} : null;
    }

    @Override
    public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
        return fits(keyType) ? ALIAS : null;
    }

    @Override
    public String chooseEngineServerAlias(String keyType, Principal[] issuers,
                                          SSLEngine engine) {
        return fits(keyType) ? ALIAS : null;
    }

    @Override
    public X509Certificate[] getCertificateChain(String alias) {
        return ALIAS.equals(alias) ? chain.clone() : null;
    }

    @Override
    public PrivateKey getPrivateKey(String alias) {
        return ALIAS.equals(alias) ? key : null;
    }
}
