package space.seclume.build.pit.fixture;

/** Loads a class whose name it is given: the closure cannot know which. */
public final class LoadsByName {
    public static Class<?> load(String name) throws ClassNotFoundException {
        return Class.forName(name);
    }
}
