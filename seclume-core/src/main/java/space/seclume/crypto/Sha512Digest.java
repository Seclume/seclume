package space.seclume.crypto;

import java.lang.foreign.MemorySegment;

/**
 * SHA-512 and SHA-384 (FIPS 180-4) off-heap.
 *
 * <p>Needed for Oracle's 12c verifier (PBKDF2 + SHA-512) and for
 * SCRAM-SHA-512 where servers offer it.
 *
 * <p>SHA-384 is the same function with different starting values and the
 * result cut to 48 bytes - which is why it lives here and not in a file of its
 * own. It is needed for TLS channel binding: the hash is chosen by the
 * certificate's signature algorithm, and a certificate signed with SHA-384 is
 * ordinary enough that refusing it would be a gap, while hashing it with
 * something else would be a silent wrong answer.
 */
sealed class Sha512Digest extends BlockDigest permits Sha384Digest {

    private static final long[] K = {
        0x428a2f98d728ae22L, 0x7137449123ef65cdL, 0xb5c0fbcfec4d3b2fL, 0xe9b5dba58189dbbcL,
        0x3956c25bf348b538L, 0x59f111f1b605d019L, 0x923f82a4af194f9bL, 0xab1c5ed5da6d8118L,
        0xd807aa98a3030242L, 0x12835b0145706fbeL, 0x243185be4ee4b28cL, 0x550c7dc3d5ffb4e2L,
        0x72be5d74f27b896fL, 0x80deb1fe3b1696b1L, 0x9bdc06a725c71235L, 0xc19bf174cf692694L,
        0xe49b69c19ef14ad2L, 0xefbe4786384f25e3L, 0x0fc19dc68b8cd5b5L, 0x240ca1cc77ac9c65L,
        0x2de92c6f592b0275L, 0x4a7484aa6ea6e483L, 0x5cb0a9dcbd41fbd4L, 0x76f988da831153b5L,
        0x983e5152ee66dfabL, 0xa831c66d2db43210L, 0xb00327c898fb213fL, 0xbf597fc7beef0ee4L,
        0xc6e00bf33da88fc2L, 0xd5a79147930aa725L, 0x06ca6351e003826fL, 0x142929670a0e6e70L,
        0x27b70a8546d22ffcL, 0x2e1b21385c26c926L, 0x4d2c6dfc5ac42aedL, 0x53380d139d95b3dfL,
        0x650a73548baf63deL, 0x766a0abb3c77b2a8L, 0x81c2c92e47edaee6L, 0x92722c851482353bL,
        0xa2bfe8a14cf10364L, 0xa81a664bbc423001L, 0xc24b8b70d0f89791L, 0xc76c51a30654be30L,
        0xd192e819d6ef5218L, 0xd69906245565a910L, 0xf40e35855771202aL, 0x106aa07032bbd1b8L,
        0x19a4c116b8d2d0c8L, 0x1e376c085141ab53L, 0x2748774cdf8eeb99L, 0x34b0bcb5e19b48a8L,
        0x391c0cb3c5c95a63L, 0x4ed8aa4ae3418acbL, 0x5b9cca4f7763e373L, 0x682e6ff3d6b2b8a3L,
        0x748f82ee5defb2fcL, 0x78a5636f43172f60L, 0x84c87814a1f0ab72L, 0x8cc702081a6439ecL,
        0x90befffa23631e28L, 0xa4506cebde82bde9L, 0xbef9a3f7b2c67915L, 0xc67178f2e372532bL,
        0xca273eceea26619cL, 0xd186b8c721c0c207L, 0xeada7dd6cde0eb1eL, 0xf57d4f7fee6ed178L,
        0x06f067aa72176fbaL, 0x0a637dc5a2c898a6L, 0x113f9804bef90daeL, 0x1b710b35131c471bL,
        0x28db77f523047d84L, 0x32caab7b40c72493L, 0x3c9ebe0a15c9bebcL, 0x431d67c49c100d4cL,
        0x4cc5d4becb3e42b6L, 0x597f299cfc657e2aL, 0x5fcb6fab3ad6faecL, 0x6c44198c4a475817L,
    };

    private static final long H_OFFSET = 0;
    private static final long W_OFFSET = 64;
    private static final long STATE_BYTES = W_OFFSET + 80 * 8L;

    Sha512Digest() {
        this(false);
    }

    /** With its buffers in secret pages when {@code secret} - see BlockDigest. */
    Sha512Digest(boolean secret) {
        super(128, 16, STATE_BYTES, secret);
    }

    @Override
    public int digestLength() {
        return 64;
    }

    private static final long[] IV = {
        0x6a09e667f3bcc908L, 0xbb67ae8584caa73bL, 0x3c6ef372fe94f82bL, 0xa54ff53a5f1d36f1L,
        0x510e527fade682d1L, 0x9b05688c2b3e6c1fL, 0x1f83d9abfb41bd6bL, 0x5be0cd19137e2179L,
    };

    /**
     * The starting values; SHA-384 differs only in these. Shared and only
     * read - public constants, and a new array on every digest was an
     * allocation in each PBKDF2 round.
     */
    long[] initialHash() {
        return IV;
    }

    @Override
    void initState() {
        long[] h = initialHash();
        for (int i = 0; i < 8; i++) {
            state.set(BE_LONG, H_OFFSET + i * 8L, h[i]);
        }
    }

    @Override
    void compress(MemorySegment data, long offset) {
        for (int i = 0; i < 16; i++) {
            state.set(NE_LONG, W_OFFSET + i * 8L, data.get(BE_LONG, offset + i * 8L));
        }
        for (int i = 16; i < 80; i++) {
            long w15 = state.get(NE_LONG, W_OFFSET + (i - 15) * 8L);
            long w2 = state.get(NE_LONG, W_OFFSET + (i - 2) * 8L);
            long s0 = Long.rotateRight(w15, 1) ^ Long.rotateRight(w15, 8) ^ (w15 >>> 7);
            long s1 = Long.rotateRight(w2, 19) ^ Long.rotateRight(w2, 61) ^ (w2 >>> 6);
            long w = state.get(NE_LONG, W_OFFSET + (i - 16) * 8L) + s0
                    + state.get(NE_LONG, W_OFFSET + (i - 7) * 8L) + s1;
            state.set(NE_LONG, W_OFFSET + i * 8L, w);
        }

        long a = state.get(BE_LONG, H_OFFSET);
        long b = state.get(BE_LONG, H_OFFSET + 8);
        long c = state.get(BE_LONG, H_OFFSET + 16);
        long d = state.get(BE_LONG, H_OFFSET + 24);
        long e = state.get(BE_LONG, H_OFFSET + 32);
        long f = state.get(BE_LONG, H_OFFSET + 40);
        long g = state.get(BE_LONG, H_OFFSET + 48);
        long h = state.get(BE_LONG, H_OFFSET + 56);

        for (int i = 0; i < 80; i++) {
            long s1 = Long.rotateRight(e, 14) ^ Long.rotateRight(e, 18) ^ Long.rotateRight(e, 41);
            long ch = (e & f) ^ (~e & g);
            long temp1 = h + s1 + ch + K[i] + state.get(NE_LONG, W_OFFSET + i * 8L);
            long s0 = Long.rotateRight(a, 28) ^ Long.rotateRight(a, 34) ^ Long.rotateRight(a, 39);
            long maj = (a & b) ^ (a & c) ^ (b & c);
            long temp2 = s0 + maj;
            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        add(H_OFFSET, a);
        add(H_OFFSET + 8, b);
        add(H_OFFSET + 16, c);
        add(H_OFFSET + 24, d);
        add(H_OFFSET + 32, e);
        add(H_OFFSET + 40, f);
        add(H_OFFSET + 48, g);
        add(H_OFFSET + 56, h);
    }

    private void add(long offset, long value) {
        state.set(BE_LONG, offset, state.get(BE_LONG, offset) + value);
    }

    @Override
    int chainLength() {
        return 64;
    }

    @Override
    void writeResult(MemorySegment out, long offset) {
        MemorySegment.copy(state, H_OFFSET, out, offset, digestLength());
    }
}
