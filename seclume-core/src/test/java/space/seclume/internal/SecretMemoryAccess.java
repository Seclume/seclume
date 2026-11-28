package space.seclume.internal;

/** For tests in other packages: {@link SecretMemory}'s switch, which is package-private. */
public final class SecretMemoryAccess {

    private SecretMemoryAccess() {
    }

    /** No secret pages while {@code off}: a secret goes to locked pages, as where there are none. */
    public static void off(boolean off) {
        SecretMemory.offForTests = off;
    }
}
