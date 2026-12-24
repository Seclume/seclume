package space.seclume.secret;

import java.lang.foreign.MemorySegment;
import java.time.Instant;

import space.seclume.internal.ProviderFront;
import space.seclume.internal.TrustChoice;

/**
 * A provider whose settings say whom its secret manager is checked against - see
 * {@link TrustChoice#ofSecrets}. Around the provider and not in each of them, so that it
 * holds for whatever they ask on the way: the login for a token, the token's own source, a
 * renewed lease.
 */
final class TrustingSecretProvider
        implements SecretProvider, ExpiringCredentials, DynamicUser, ProviderFront {

    private final SecretProvider provider;
    private final TrustChoice.Choice trust;

    TrustingSecretProvider(SecretProvider provider, TrustChoice.Choice trust) {
        this.provider = provider;
        this.trust = trust;
    }

    @Override
    public int writeSecret(MemorySegment target) {
        return TrustChoice.forSecrets(trust, () -> provider.writeSecret(target));
    }

    @Override
    public int maxSecretLength() {
        return provider.maxSecretLength();
    }

    /** Null for a provider whose secret does not expire, as the interface has it. */
    @Override
    public Instant credentialsValidUntil() {
        return provider instanceof ExpiringCredentials expiring
                ? TrustChoice.forSecrets(trust, expiring::credentialsValidUntil) : null;
    }

    /** Null for a provider whose secret is a password alone. */
    @Override
    public String currentUser() {
        return provider instanceof DynamicUser dynamic
                ? TrustChoice.forSecrets(trust, dynamic::currentUser) : null;
    }

    /** Closing asks too: a token and a leased user are revoked. */
    @Override
    public void close() {
        TrustChoice.forSecrets(trust, () -> {
            provider.close();
            return null;
        });
    }

    @Override
    public SecretProvider behind() {
        return provider;
    }

    /** The provider's own: it says where the secret comes from. */
    @Override
    public String toString() {
        return provider.toString();
    }
}
