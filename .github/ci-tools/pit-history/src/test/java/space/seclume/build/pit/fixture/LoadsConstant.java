package space.seclume.build.pit.fixture;

/** Loads a class by a constant name: the pool holds it. */
public final class LoadsConstant {
    public static Class<?> load() throws ClassNotFoundException {
        return Class.forName("space.seclume.build.pit.fixture.Used");
    }
}
