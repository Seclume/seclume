package space.seclume.build.pit.fixture;

/** Literals that are words, one of them also a package's first part. */
public final class Words {
    public static String text() {
        return "written after the space";
    }

    public static String word() {
        return "space";
    }

    /** The name of a directory of the plugin, as a word. */
    public static String src() {
        return "src";
    }
}
