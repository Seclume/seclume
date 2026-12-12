package space.seclume.crypto;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;

import space.seclume.internal.Platform;

/**
 * AES-GCM in the Linux kernel, through the crypto API's socket ({@code AF_ALG},
 * {@code "gcm(aes)"}): the key goes in once, with {@code setsockopt}, and the
 * key schedule made from it is the kernel's - no copy of it in memory seclume
 * does not own, as OpenSSL's context keeps one. The kernel runs AES-NI or its
 * own constant-time code.
 *
 * <p>Not more than that: what the key is made from stays in the process, in
 * the record layer's {@code SecretScope} - the traffic secret, under TLS 1.2 the
 * key itself - because a KeyUpdate and a hand-over need it. A reader of the
 * process's memory who gets past that scope finds the key there.
 *
 * <p>One operation socket per direction, keyed once; each record is one
 * {@code sendmsg} (the operation, the nonce, the additional data and the
 * text) and one {@code recvmsg} (the additional data again, then the result).
 * A tag that does not match is {@code EBADMSG}. Nothing of the key is kept
 * here, and the socket's file descriptor is all that is closed.
 *
 * <p>Where the kernel has no {@code algif_aead}, or a sandbox refuses the
 * socket, {@link #unavailable()} says why and {@link AesGcmCipher} takes
 * another.
 */
final class KernelAesGcm implements AesGcmCipher {

    private static final int AF_ALG = 38;
    private static final int SOCK_SEQPACKET = 5;
    private static final int SOCK_CLOEXEC = 0x80000;
    private static final int SOL_ALG = 279;
    private static final int ALG_SET_KEY = 1;
    private static final int ALG_SET_IV = 2;
    private static final int ALG_SET_OP = 3;
    private static final int ALG_SET_AEAD_ASSOCLEN = 4;
    private static final int ALG_SET_AEAD_AUTHSIZE = 5;
    private static final int ALG_OP_DECRYPT = 0;
    private static final int ALG_OP_ENCRYPT = 1;
    private static final int EINTR = 4;
    private static final int EBADMSG = 74;

    /** struct sockaddr_alg: family, type[14], feat, mask, name[64]. */
    private static final int SOCKADDR_ALG = 88;
    /** struct msghdr on 64-bit Linux. */
    private static final int MSGHDR = 56;
    /** Three control messages: the operation, the IV (length and 12 bytes), the AAD length. */
    private static final long OP_AT = 0;
    private static final long IV_AT = 24;
    private static final long ASSOC_AT = 56;
    private static final int CONTROL = 80;

    private static final StructLayout STATE = Linker.Option.captureStateLayout();
    private static final VarHandle ERRNO = STATE.varHandle(
            MemoryLayout.PathElement.groupElement("errno"));

    /** The kernel's answer, kept once it lasts. */
    private static final Answer KERNEL = new Answer();

    private final Arena arena = Arena.ofShared();
    private final MemorySegment state = arena.allocate(STATE);
    private final MemorySegment message = arena.allocate(MSGHDR, 8);
    private final MemorySegment vectors = arena.allocate(32, 8);
    private final MemorySegment control = arena.allocate(CONTROL, 8);
    /** Where the additional data, which the kernel writes back ahead of the result, goes. */
    private MemorySegment echo = arena.allocate(16);
    private int socket = -1;

    KernelAesGcm(MemorySegment key, long offset, int length) {
        if (!Platform.isLinux() || ADDRESS.byteSize() != 8) {
            throw new IllegalStateException("AF_ALG is wired for 64-bit Linux");
        }
        try {
            int transform = transform(state);
            try {
                check(Native.SETSOCKOPT.call(state, transform, SOL_ALG, ALG_SET_KEY,
                        key.asSlice(offset, length), length), "setting the key", state);
                check(Native.SETSOCKOPT.call(state, transform, SOL_ALG, ALG_SET_AEAD_AUTHSIZE,
                        MemorySegment.NULL, AesGcm.TAG), "setting the tag size", state);
                socket = check(Native.ACCEPT4.call(state, transform, MemorySegment.NULL,
                        MemorySegment.NULL, SOCK_CLOEXEC), "accept", state);
            } finally {
                // The operation socket holds the transform; its own descriptor can go.
                Native.CLOSE.call(state, transform);
            }
            header(OP_AT, ALG_SET_OP, 4);
            header(IV_AT, ALG_SET_IV, 4 + AesGcm.NONCE);
            control.set(JAVA_INT, IV_AT + 16, AesGcm.NONCE);
            header(ASSOC_AT, ALG_SET_AEAD_ASSOCLEN, 4);
        } catch (RuntimeException | Error failure) {
            close();
            throw failure;
        }
    }

    /**
     * Null where the kernel's AES-GCM can be had, else why not. A lasting answer - it is
     * there, or this kernel or its sandbox does not have it - is kept; a passing one, such
     * as no descriptor left at that moment, is asked again next time instead of refusing
     * every later connection.
     */
    static String unavailable() {
        return KERNEL.get(KernelAesGcm::probe);
    }

    /**
     * An answer kept once it lasts - apart from {@link #unavailable()} so that a test can ask
     * with a probe of its own: this process's answer is asked once and kept.
     */
    static final class Answer {
        private volatile String why;
        private volatile boolean kept;

        /** The kept answer, else {@code probe}'s - kept when it says it lasts. */
        String get(java.util.function.Supplier<String[]> probe) {
            if (!kept) {
                synchronized (this) {
                    if (!kept) {
                        String[] answer = probe.get();
                        why = answer[0];
                        kept = answer[1] != null;
                        return answer[0];
                    }
                }
            }
            return why;
        }
    }

    /** {why not or null, "lasting" or null} - asked again each time. */
    static String[] probe() {
        if (!Platform.isLinux()) {
            return new String[] {"AF_ALG is Linux's", "lasting"};
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment state = arena.allocate(STATE);
            int transform = transform(state);
            Native.CLOSE.call(state, transform);
            return new String[] {null, "lasting"};
        } catch (Refused refused) {
            return new String[] {refused.getMessage(), lasting(refused.errno) ? "lasting" : null};
        } catch (RuntimeException | LinkageError refused) {
            return new String[] {refused.getMessage(), "lasting"};
        }
    }

    /**
     * Whether a refusal will be the same next time: no AF_ALG or no gcm(aes) in this kernel
     * (EAFNOSUPPORT, EPROTONOSUPPORT, ENOENT), or a sandbox or security module that says no
     * (EPERM, EACCES). Anything else - EMFILE, ENFILE, ENOMEM, ENOBUFS - passes.
     */
    static boolean lasting(int errno) {
        return errno == 97 || errno == 93 || errno == 2 || errno == 1 || errno == 13;
    }

    /** The kernel said no, with its errno. */
    private static final class Refused extends IllegalStateException {
        private static final long serialVersionUID = 1L;
        private final int errno;

        Refused(String message, int errno) {
            super(message);
            this.errno = errno;
        }
    }

    /** A socket bound to "gcm(aes)", or an exception that says why not. */
    private static int transform(MemorySegment state) {
        int transform = Native.SOCKET.call(state, AF_ALG, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (transform < 0) { // mutation-equivalent: descriptor 0 is the JVM's standard input, never free for a socket
            int error = errno(state);
            throw new Refused("the kernel refused an AF_ALG socket (errno " + error
                    + (error == 97 ? ": no AF_ALG in this kernel"
                    : error == 1 || error == 13 ? ": refused by a sandbox or a "
                    + "security module" : "") + ")", error);
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment address = arena.allocate(SOCKADDR_ALG, 4);
            address.set(JAVA_SHORT, 0, (short) AF_ALG); // mutation-equivalent: Linux's alg_bind reads type, name, feat and mask, not the family - set as the ABI says
            address.asSlice(2, 14).copyFrom(ascii("aead"));
            address.asSlice(24, 64).copyFrom(ascii("gcm(aes)"));
            if (Native.BIND.call(state, transform, address, SOCKADDR_ALG) < 0) {
                int error = errno(state);
                Native.CLOSE.call(state, transform);
                throw new Refused("the kernel has no AEAD gcm(aes) for AF_ALG "
                        + "(errno " + error + (error == 2 ? ": algif_aead is not there" : "")
                        + ")", error);
            }
        }
        return transform;
    }

    private void header(long at, int type, int data) {
        control.set(JAVA_LONG, at, 16L + data);   // cmsg_len
        control.set(JAVA_INT, at + 8, SOL_ALG);   // cmsg_level
        control.set(JAVA_INT, at + 12, type);     // cmsg_type
    }

    @Override
    public synchronized void encrypt(MemorySegment nonce, long nonceOffset, MemorySegment aad,
                                     long aadOffset, long aadLength, MemorySegment in,
                                     long inOffset, long length, MemorySegment out,
                                     long outOffset) {
        checkOpen();
        send(ALG_OP_ENCRYPT, nonce, nonceOffset, aad.asSlice(aadOffset, aadLength),
                in.asSlice(inOffset, length));
        long got = receive(aadLength, out.asSlice(outOffset, length + AesGcm.TAG));
        if (got != aadLength + length + AesGcm.TAG) {
            throw new IllegalStateException("AF_ALG gave " + got + " bytes for a record of "
                    + length + (got < 0 ? " (errno " + -got + ")" : ""));
        }
    }

    @Override
    public synchronized boolean decrypt(MemorySegment nonce, long nonceOffset, MemorySegment aad,
                                        long aadOffset, long aadLength, MemorySegment in,
                                        long inOffset, long length, MemorySegment out,
                                        long outOffset) {
        checkOpen();
        send(ALG_OP_DECRYPT, nonce, nonceOffset, aad.asSlice(aadOffset, aadLength),
                in.asSlice(inOffset, length + AesGcm.TAG));
        long got = receive(aadLength, out.asSlice(outOffset, length));
        if (got == -EBADMSG) {
            if (length > 0) { // mutation-equivalent: filling an empty slice changes nothing
                out.asSlice(outOffset, length).fill((byte) 0);
            }
            return false;
        }
        if (got != aadLength + length) {
            throw new IllegalStateException("AF_ALG gave " + got + " bytes for a record of "
                    + length + (got < 0 ? " (errno " + -got + ")" : ""));
        }
        return true;
    }

    private void send(int operation, MemorySegment nonce, long nonceOffset, MemorySegment aad,
                      MemorySegment text) {
        control.set(JAVA_INT, OP_AT + 16, operation);
        MemorySegment.copy(nonce, nonceOffset, control, IV_AT + 20, AesGcm.NONCE);
        control.set(JAVA_INT, ASSOC_AT + 16, Math.toIntExact(aad.byteSize()));
        long sent = io(Native.SENDMSG, aad, text, true);
        if (sent != aad.byteSize() + text.byteSize()) {
            throw new IllegalStateException("AF_ALG took " + sent + " of "
                    + (aad.byteSize() + text.byteSize()) + " bytes"
                    + (sent < 0 ? " (errno " + -sent + ")" : ""));
        }
    }

    /**
     * The result after the additional data the kernel writes back first; -errno on failure.
     * An empty record without additional data - nothing to write back - still gets one byte
     * to receive into: the kernel works only while the reader has room left, and with none it
     * returns 0 at once, the tag never checked and the record left queued (CI, 12.12.2026). With
     * one byte it runs the operation once, checks the tag, writes nothing and says 0 or EBADMSG.
     */
    private long receive(long aadLength, MemorySegment into) {
        if (echo.byteSize() < Math.max(1, aadLength)) { // mutation-equivalent: a new buffer of the same size takes the same bytes
            echo = arena.allocate(Math.max(1, aadLength));
        }
        return io(Native.RECVMSG, echo.asSlice(0, aadLength == 0 && into.byteSize() == 0 ? 1
                : aadLength), into, false);
    }

    /** One sendmsg or recvmsg of two pieces; again where a signal broke in before anything moved. */
    private long io(Call call, MemorySegment first, MemorySegment second, boolean withControl) {
        vectors.set(ADDRESS, 0, first);
        vectors.set(JAVA_LONG, 8, first.byteSize());
        vectors.set(ADDRESS, 16, second);
        vectors.set(JAVA_LONG, 24, second.byteSize());
        message.fill((byte) 0);
        message.set(ADDRESS, 16, vectors);        // msg_iov
        message.set(JAVA_LONG, 24, 2);            // msg_iovlen
        if (withControl) {
            message.set(ADDRESS, 32, control);    // msg_control
            message.set(JAVA_LONG, 40, CONTROL);  // msg_controllen
        }
        while (true) {
            long done = call.message(state, socket, message);
            if (done >= 0) {
                return done;
            }
            int error = errno(state);
            if (error != EINTR) {
                return -error;
            }
        }
    }

    @Override
    public String implementation() {
        return "kernel";
    }

    /** Whether {@link #close()} let go of the native memory - for the tests. */
    boolean released() {
        return !arena.scope().isAlive();
    }

    private void checkOpen() {
        if (socket < 0) { // mutation-equivalent: descriptor 0 is the JVM's standard input, never a socket here
            throw new IllegalStateException("this AES-GCM key is closed - its socket was closed");
        }
    }

    /** Closes the socket, and with it the kernel's copy of the key. */
    @Override
    public synchronized void close() {
        if (socket >= 0) { // mutation-equivalent: descriptor 0 is the JVM's standard input, never a socket here
            int old = socket;
            socket = -1;
            Native.CLOSE.call(state, old);
        }
        if (arena.scope().isAlive()) {
            control.fill((byte) 0);
            echo.fill((byte) 0);
            arena.close();
        }
    }

    private static int check(int result, String what, MemorySegment state) {
        if (result < 0) {
            throw new IllegalStateException("AF_ALG AES-GCM failed " + what + " (errno "
                    + errno(state) + ")");
        }
        return result;
    }

    private static int errno(MemorySegment state) {
        return (int) ERRNO.get(state, 0L);
    }

    /** A constant name, not a secret: byte by byte, as no String's bytes are taken here. */
    private static MemorySegment ascii(String text) {
        byte[] bytes = new byte[text.length()];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) text.charAt(i);
        }
        return MemorySegment.ofArray(bytes);
    }

    /** sendmsg or recvmsg. */
    private interface Call {
        long message(MemorySegment state, int socket, MemorySegment message);
    }

    /** The libc calls, bound on first use: on Linux only. */
    private static final class Native {
        private static final Linker LINKER = Linker.nativeLinker();
        private static final SymbolLookup LIBC = LINKER.defaultLookup();
        private static final Linker.Option ERRNO_OPTION = Linker.Option.captureCallState("errno");

        // int socket(int domain, int type, int protocol);
        static final IntCall SOCKET = new IntCall(bind("socket",
                FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT)));
        // int bind(int fd, const struct sockaddr *addr, socklen_t len);
        static final IntCall BIND = new IntCall(bind("bind",
                FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT)));
        // int setsockopt(int fd, int level, int name, const void *value, socklen_t len);
        static final IntCall SETSOCKOPT = new IntCall(bind("setsockopt",
                FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT)));
        // int accept4(int fd, struct sockaddr *addr, socklen_t *len, int flags);
        static final IntCall ACCEPT4 = new IntCall(bind("accept4",
                FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, JAVA_INT)));
        // int close(int fd);
        static final IntCall CLOSE = new IntCall(bind("close",
                FunctionDescriptor.of(JAVA_INT, JAVA_INT)));
        // ssize_t sendmsg(int fd, const struct msghdr *message, int flags);
        static final Call SENDMSG = messageCall(bind("sendmsg",
                FunctionDescriptor.of(JAVA_LONG, JAVA_INT, ADDRESS, JAVA_INT)));
        // ssize_t recvmsg(int fd, struct msghdr *message, int flags);
        static final Call RECVMSG = messageCall(bind("recvmsg",
                FunctionDescriptor.of(JAVA_LONG, JAVA_INT, ADDRESS, JAVA_INT)));

        private static MethodHandle bind(String name, FunctionDescriptor descriptor) {
            return LINKER.downcallHandle(LIBC.find(name).orElseThrow(), descriptor, ERRNO_OPTION);
        }

        private static Call messageCall(MethodHandle handle) {
            return (state, socket, message) -> {
                try {
                    return (long) handle.invokeExact(state, socket, message, 0);
                } catch (Throwable t) {
                    throw new IllegalStateException("AF_ALG downcall failed", t);
                }
            };
        }
    }

    /** An int-returning call with errno captured; arguments as the descriptor has them. */
    private record IntCall(MethodHandle handle) {
        int call(Object... arguments) {
            try {
                return (int) handle.invokeWithArguments(arguments);
            } catch (RuntimeException | Error e) {
                throw e;
            } catch (Throwable t) {
                throw new IllegalStateException("AF_ALG downcall failed", t);
            }
        }
    }
}
