package space.seclume.build.pit;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What a class file names: every string in its constant pool (class and member
 * names, descriptors, signatures, annotation values, literals), every method
 * it calls as {@code owner.name}, and the calls whose last argument is not a
 * string constant pushed right before the call.
 *
 * <p>The constant pool is where everything a class refers to by name stands -
 * a class it uses, extends, implements, annotates with or names in a literal.
 * Reading it, not the code, is the conservative choice: a name that appears in
 * it counts as used, whether or not the code reaches it. The code is read for
 * two things only: whether {@code Class.forName("a.B")} gets its name as a
 * constant (then the pool holds it) or one made at run time, and which string
 * constants a call gets straight from the pool ({@code literalArguments}: the
 * constants pushed since the last instruction that is not a constant or part
 * of building an array of them).
 */
record ClassFile(Set<String> strings, Set<String> calls, Set<String> callsWithComputedArgument,
                 Map<String, Set<String>> literalArguments) {

    /** A class file the reader does not understand: nothing about it is trusted. */
    static final class Unreadable extends Exception {
        private static final long serialVersionUID = 1L;

        Unreadable(String message) {
            super(message);
        }
    }

    static ClassFile read(byte[] bytes) throws Unreadable {
        try {
            return new Reader(new DataInputStream(new ByteArrayInputStream(bytes))).read();
        } catch (IOException | RuntimeException e) {
            throw new Unreadable(e.toString());
        }
    }

    private static final class Reader {
        private final DataInputStream in;
        private int[] tags;
        private String[] utf8;
        private int[] classNameIndex;
        private int[] refClass;
        private int[] refNameAndType;
        private int[] natName;
        private final Set<String> calls = new HashSet<>();
        private final Set<String> computed = new HashSet<>();
        private final Map<String, Set<String>> literals = new HashMap<>();
        private int[] stringIndex;

        Reader(DataInputStream in) {
            this.in = in;
        }

        ClassFile read() throws IOException, Unreadable {
            if (in.readInt() != 0xCAFEBABE) {
                throw new Unreadable("no class file");
            }
            in.readUnsignedShort();                   // minor
            in.readUnsignedShort();                   // major
            constantPool();
            in.readUnsignedShort();                   // access
            in.readUnsignedShort();                   // this
            in.readUnsignedShort();                   // super
            int interfaces = in.readUnsignedShort();
            for (int i = 0; i < interfaces; i++) {
                in.readUnsignedShort();
            }
            members(false);                           // fields
            members(true);                            // methods
            Set<String> strings = new HashSet<>();
            for (String s : utf8) {
                if (s != null) {
                    strings.add(s);
                }
            }
            for (int i = 1; i < tags.length; i++) {
                if (tags[i] == 10 || tags[i] == 11) {
                    calls.add(call(i));
                }
            }
            Map<String, Set<String>> args = new HashMap<>();
            literals.forEach((k, v) -> args.put(k, Set.copyOf(v)));
            return new ClassFile(Set.copyOf(strings), Set.copyOf(calls), Set.copyOf(computed), Map.copyOf(args));
        }

        private void constantPool() throws IOException, Unreadable {
            int count = in.readUnsignedShort();
            tags = new int[count];
            utf8 = new String[count];
            classNameIndex = new int[count];
            refClass = new int[count];
            refNameAndType = new int[count];
            natName = new int[count];
            stringIndex = new int[count];
            for (int i = 1; i < count; i++) {
                int tag = in.readUnsignedByte();
                tags[i] = tag;
                switch (tag) {
                    case 1 -> utf8[i] = in.readUTF(); // modified UTF-8, as DataInput reads it
                    case 3, 4 -> in.readInt();
                    case 5, 6 -> {
                        in.readLong();
                        i++;                          // takes two slots
                    }
                    case 7 -> classNameIndex[i] = in.readUnsignedShort();
                    case 8 -> stringIndex[i] = in.readUnsignedShort();
                    case 16, 19, 20 -> in.readUnsignedShort();
                    case 9, 17, 18 -> {
                        in.readUnsignedShort();
                        in.readUnsignedShort();
                    }
                    case 10, 11 -> {
                        refClass[i] = in.readUnsignedShort();
                        refNameAndType[i] = in.readUnsignedShort();
                    }
                    case 12 -> {
                        natName[i] = in.readUnsignedShort();
                        in.readUnsignedShort();
                    }
                    case 15 -> {
                        in.readUnsignedByte();
                        in.readUnsignedShort();
                    }
                    default -> throw new Unreadable("constant pool tag " + tag);
                }
            }
        }

        private String call(int ref) throws Unreadable {
            String owner = utf8[classNameIndex[refClass[ref]]];
            String name = utf8[natName[refNameAndType[ref]]];
            if (owner == null || name == null) {
                throw new Unreadable("a method reference without a name");
            }
            return owner + "." + name;
        }

        private void members(boolean methods) throws IOException, Unreadable {
            int count = in.readUnsignedShort();
            for (int m = 0; m < count; m++) {
                in.readUnsignedShort();               // access
                in.readUnsignedShort();               // name
                in.readUnsignedShort();               // descriptor
                int attributes = in.readUnsignedShort();
                for (int a = 0; a < attributes; a++) {
                    String name = utf8[in.readUnsignedShort()];
                    int length = in.readInt();
                    byte[] body = in.readNBytes(length);
                    if (body.length != length) {
                        throw new Unreadable("an attribute cut short");
                    }
                    if (methods && "Code".equals(name)) {
                        code(body);
                    }
                }
            }
        }

        /** Walks the instructions; notes each call not right after a string constant. */
        private void code(byte[] attribute) throws Unreadable {
            if (attribute.length < 8) {
                throw new Unreadable("a Code attribute cut short");
            }
            int length = ((attribute[4] & 0xff) << 24) | ((attribute[5] & 0xff) << 16)
                    | ((attribute[6] & 0xff) << 8) | (attribute[7] & 0xff);
            int start = 8;
            if (length < 0 || start + length > attribute.length) {
                throw new Unreadable("code longer than its attribute");
            }
            boolean afterString = false;
            List<String> pushed = new ArrayList<>();
            for (int pc = 0; pc < length; ) {
                int op = attribute[start + pc] & 0xff;
                int size = size(attribute, start, pc, op);
                int constant = op == 0x12 ? attribute[start + pc + 1] & 0xff
                        : op == 0x13 ? u2(attribute, start + pc + 1) : -1;
                boolean isStringConstant = constant >= 0 && isString(constant);
                if (op == 0xb6 || op == 0xb7 || op == 0xb8 || op == 0xb9) {
                    int ref = u2(attribute, start + pc + 1);
                    if (ref <= 0 || ref >= tags.length || (tags[ref] != 10 && tags[ref] != 11)) {
                        throw new Unreadable("a call to no method");
                    }
                    String call = call(ref);
                    if (!afterString) {
                        computed.add(call);
                    }
                    if (!pushed.isEmpty()) {
                        literals.computeIfAbsent(call, k -> new HashSet<>()).addAll(pushed);
                    }
                    pushed.clear();
                } else if (isStringConstant) {
                    String value = utf8[stringIndex[constant]];
                    if (value == null) {
                        throw new Unreadable("a string constant without text");
                    }
                    pushed.add(value);
                } else if (!buildsAnArray(op)) {
                    pushed.clear();
                }
                afterString = isStringConstant;
                pc += size;
            }
        }

        /** iconst, bipush, sipush, anewarray, dup, aastore: what javac emits around varargs of constants. */
        private static boolean buildsAnArray(int op) {
            return (op >= 0x02 && op <= 0x08) || op == 0x10 || op == 0x11 || op == 0xbd || op == 0x59 || op == 0x53
                    || op == 0xbb;                     // new: before a constructor's own arguments
        }

        private boolean isString(int index) {
            return index > 0 && index < tags.length && tags[index] == 8;
        }

        private static int u2(byte[] b, int i) {
            return ((b[i] & 0xff) << 8) | (b[i + 1] & 0xff);
        }

        private static int s4(byte[] b, int i) {
            return ((b[i] & 0xff) << 24) | ((b[i + 1] & 0xff) << 16) | ((b[i + 2] & 0xff) << 8) | (b[i + 3] & 0xff);
        }

        /** The length of the instruction at {@code pc}, operands included. */
        private static int size(byte[] b, int start, int pc, int op) throws Unreadable {
            return switch (op) {
                case 0x10, 0x12, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3a, 0xa9, 0xbc -> 2;
                case 0x11, 0x13, 0x14, 0x84, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xbb, 0xbd, 0xc0, 0xc1,
                     0xc6, 0xc7 -> 3;
                case 0xc5 -> 4;
                case 0xb9, 0xba, 0xc8, 0xc9 -> 5;
                case 0xc4 -> (b[start + pc + 1] & 0xff) == 0x84 ? 6 : 4;
                case 0xaa -> {
                    int pad = 3 - (pc % 4);
                    int base = start + pc + 1 + pad;
                    int low = s4(b, base + 4);
                    int high = s4(b, base + 8);
                    yield 1 + pad + 12 + (high - low + 1) * 4;
                }
                case 0xab -> {
                    int pad = 3 - (pc % 4);
                    int base = start + pc + 1 + pad;
                    yield 1 + pad + 8 + s4(b, base + 4) * 8;
                }
                default -> {
                    if (op >= 0x99 && op <= 0xa8) {
                        yield 3;
                    }
                    if (op > 0xc9) {
                        throw new Unreadable("opcode " + op);
                    }
                    yield 1;
                }
            };
        }
    }
}
