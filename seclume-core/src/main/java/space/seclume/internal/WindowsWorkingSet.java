package space.seclume.internal;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;

/** VirtualLock diagnostics and an opt-in increase for this process only.
 * Serialized by MemoryLock's page monitor. Never initialized on Unix. */
final class WindowsWorkingSet {
    static final int QUOTA = 1453; // ERROR_WORKING_SET_QUOTA
    static final String PROPERTY = "seclume.mlock.windowsMinKiB";
    private static final MemoryLayout LAYOUT = Linker.Option.captureStateLayout();
    private static final long ERROR = LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("GetLastError"));
    private static final MemorySegment STATE = Arena.ofAuto().allocate(LAYOUT);
    private static boolean attempted;
    private static String detail = "";

    private WindowsWorkingSet() {
    }

    static int pin(MethodHandle lock, MemorySegment segment) throws Throwable {
        if ((int) lock.invokeExact(STATE, segment, segment.byteSize()) != 0) {
            return 0;
        }
        int error = STATE.get(JAVA_INT, ERROR);
        return error == 0 ? -1 : error; // a failed call without a code still failed
    }

    static String diagnostic(int error) {
        return " (VirtualLock error " + error + (error == QUOTA
                ? ", working set quota" + detail : "") + ")";
    }

    /** A quota refusal is the only reason to consider a change. Never lower
     * either limit, change enforcement flags or exceed the existing maximum. */
    static boolean raiseOnce() {
        if (attempted) {
            return false;
        }
        attempted = true;
        String setting = System.getProperty(PROPERTY);
        if (setting == null) {
            detail = ", see -D" + PROPERTY;
            return false;
        }
        try {
            long bytes = Math.multiplyExact(Long.parseLong(setting), 1024L);
            if (bytes <= 0) {
                detail = ", expected a positive " + PROPERTY;
                return false;
            }
            return raise(bytes);
        } catch (NumberFormatException | ArithmeticException invalid) {
            detail = ", invalid " + PROPERTY;
        } catch (Throwable unavailable) {
            detail = ", working set adjustment unavailable";
        }
        return false;
    }

    private static boolean raise(long requested) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            Linker linker = Linker.nativeLinker();
            SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32.dll", arena);
            Linker.Option capture = Linker.Option.captureCallState("GetLastError");
            MemorySegment process = (MemorySegment) linker.downcallHandle(
                    kernel.find("GetCurrentProcess").orElseThrow(),
                    FunctionDescriptor.of(ADDRESS)).invokeExact();
            MethodHandle get = linker.downcallHandle(kernel.find("GetProcessWorkingSetSizeEx").orElseThrow(),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS), capture);
            MemorySegment min = arena.allocate(JAVA_LONG);
            MemorySegment max = arena.allocate(JAVA_LONG);
            MemorySegment flags = arena.allocate(JAVA_INT);
            if ((int) get.invokeExact(STATE, process, min, max, flags) == 0) {
                detail = ", GetProcessWorkingSetSizeEx error " + STATE.get(JAVA_INT, ERROR);
                return false;
            }
            long upper = max.get(JAVA_LONG, 0);
            if (requested <= min.get(JAVA_LONG, 0) || requested >= upper) {
                detail = ", " + PROPERTY + " must be between the current minimum and maximum";
                return false;
            }
            MethodHandle set = linker.downcallHandle(kernel.find("SetProcessWorkingSetSizeEx").orElseThrow(),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, JAVA_LONG, JAVA_INT), capture);
            if ((int) set.invokeExact(STATE, process, requested, upper, flags.get(JAVA_INT, 0)) == 0) {
                detail = ", SetProcessWorkingSetSizeEx error " + STATE.get(JAVA_INT, ERROR);
                return false;
            }
            detail = ", minimum already raised to " + requested / 1024 + " KiB";
            return true;
        }
    }
}
