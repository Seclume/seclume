package space.seclume.internal;

import space.seclume.secret.SecretProvider;

/**
 * A provider that stands in front of the one that was configured. A policy, the access log
 * and the inventory ask what kind of source a secret comes from, and the answer is the one
 * behind it: a rule against passwords in files would not see a file otherwise.
 */
public interface ProviderFront {

    /** The provider that was configured. */
    SecretProvider behind();

    /** {@code provider}, or the one it stands in front of. */
    static SecretProvider behind(SecretProvider provider) {
        return provider instanceof ProviderFront front ? front.behind() : provider;
    }
}
