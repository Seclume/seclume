package space.seclume.build.pit.fixture;

/** Reaches Used by a call, and Nested by its own nesting. */
public final class Uses {
    public static int value() {
        return Used.one() + Nested.Inner.two();
    }

    /** Only reached through Uses. */
    public static final class Nested {
        /** Two levels down. */
        public static final class Inner {
            static int two() {
                return 2;
            }
        }
    }
}
