package space.seclume.build.pit.fixture;

/** Both switch instructions, a long and a wide local, then a forName of a computed name. */
public final class Switches {
    public static Class<?> pick(int i, String s) throws ClassNotFoundException {
        long l0 = 0, l1 = 1, l2 = 2, l3 = 3, l4 = 4, l5 = 5, l6 = 6, l7 = 7, l8 = 8, l9 = 9;
        long[] spill = new long[200];
        int x = switch (i) {
            case 0 -> 10;
            case 1 -> 11;
            case 2 -> 12;
            case 3 -> 13;
            default -> 14;
        };
        int y = switch (i) {
            case 1 -> 1;
            case 1000 -> 2;
            case 100000 -> 3;
            default -> 4;
        };
        long sum = l0 + l1 + l2 + l3 + l4 + l5 + l6 + l7 + l8 + l9 + spill.length + x + y;
        return Class.forName(s + sum);
    }
}
