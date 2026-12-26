package space.seclume.internal;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;

/**
 * This process's memory, read as another process or root would read it: past the kernel's
 * tables, not through them. What is in secret pages is refused.
 *
 * <p>{@code process_vm_readv} on oneself and not {@code /proc/self/mem}: that file is root's
 * once the process has closed itself to others, which seclume does before its first secret.
 */
public final class OwnMemory {

    private static final StructLayout IOVEC = MemoryLayout.structLayout(
            ValueLayout.JAVA_LONG.withName("base"), ValueLayout.JAVA_LONG.withName("length"));
    private static final StructLayout ERRNO = Linker.Option.captureStateLayout();
    private static final VarHandle ERRNO_VALUE = ERRNO.varHandle(
            MemoryLayout.PathElement.groupElement("errno"));
    private static final int EFAULT = 14;
    private static final int SELF = (int) ProcessHandle.current().pid();
    private static final MethodHandle READV = Linker.nativeLinker().downcallHandle(
            Linker.nativeLinker().defaultLookup().find("process_vm_readv").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG),
            Linker.Option.captureCallState("errno"));

    private OwnMemory() {
    }

    /**
     * Copies what is at {@code address} into {@code into}.
     *
     * @return how many bytes: fewer where a page that cannot be read comes in between, and
     *         none where the first one cannot be
     */
    public static long read(long address, MemorySegment into) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment here = arena.allocate(IOVEC);
            here.set(ValueLayout.JAVA_LONG, 0, into.address());
            here.set(ValueLayout.JAVA_LONG, 8, into.byteSize());
            MemorySegment there = arena.allocate(IOVEC);
            there.set(ValueLayout.JAVA_LONG, 0, address);
            there.set(ValueLayout.JAVA_LONG, 8, into.byteSize());
            MemorySegment state = arena.allocate(ERRNO);
            long read = (long) READV.invokeExact(state, SELF, here, 1L, there, 1L, 0L);
            int errno = read < 0 ? (int) ERRNO_VALUE.get(state, 0L) : 0;
            if (errno != 0 && errno != EFAULT) {
                throw new IllegalStateException("process_vm_readv failed with errno " + errno);
            }
            return Math.max(read, 0);
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable e) {
            throw new IllegalStateException(e);
        }
    }
}
