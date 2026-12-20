package space.seclume.build.pit;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;

import org.junit.jupiter.api.Test;

class ClassFileTest {

    @Test
    void theCallsAndNamesOfAClassAreRead() throws Exception {
        ClassFile f = ClassFile.read(bytes("fixture/Uses.class"));
        assertTrue(f.calls().contains("space/seclume/build/pit/fixture/Used.one"), f.calls().toString());
        assertTrue(f.strings().contains("space/seclume/build/pit/fixture/Uses$Nested"), f.strings().toString());
    }

    @Test
    void aForNameOfANameMadeAtRunTimeIsSeen() throws Exception {
        assertTrue(ClassFile.read(bytes("fixture/LoadsByName.class")).callsWithComputedArgument()
                .contains("java/lang/Class.forName"));
    }

    @Test
    void aForNameOfAConstantIsNot() throws Exception {
        ClassFile f = ClassFile.read(bytes("fixture/LoadsConstant.class"));
        assertTrue(f.calls().contains("java/lang/Class.forName"));
        assertTrue(!f.callsWithComputedArgument().contains("java/lang/Class.forName"), f.toString());
        assertTrue(f.strings().contains("space.seclume.build.pit.fixture.Used"));
    }

    @Test
    void codeWithSwitchesAndWideJumpsIsWalked() throws Exception {
        ClassFile f = ClassFile.read(bytes("fixture/Switches.class"));
        assertTrue(f.callsWithComputedArgument().contains("java/lang/Class.forName"), f.toString());
    }

    @Test
    void somethingElseIsUnreadable() {
        assertThrows(ClassFile.Unreadable.class, () -> ClassFile.read(new byte[] {1, 2, 3, 4}));
        assertThrows(ClassFile.Unreadable.class, () -> ClassFile.read(new byte[] {(byte) 0xCA, (byte) 0xFE}));
    }

    private static byte[] bytes(String path) throws IOException {
        try (InputStream in = ClassFileTest.class.getResourceAsStream(path)) {
            return in.readAllBytes();
        }
    }
}
