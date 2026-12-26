package space.seclume.redis;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import space.seclume.internal.SeclumeSslEngine;

/**
 * An answer that comes in parts is put together in a buffer of its own. The one that Lettuce
 * reads has the password masked; the ones it was made of go back to Netty's pool, and there
 * the password must not be either.
 */
class RespReplyHandlerTest {

    private static final String PASSWORD = "Zq7-the-password";
    private static final String BEGUN = "-ERR unknown command, with args beginning with: ";

    @TempDir
    Path dir;
    private EmbeddedChannel channel;

    @BeforeEach
    void aLoginIsOnItsWay() throws Exception {
        Path file = dir.resolve("password");
        Files.writeString(file, PASSWORD);
        RedisUrl url = RedisUrl.parse("redis://localhost?provider=file&path="
                + file.toString().replace('\\', '/'));
        String placeholder = RespPasswordRewriter.newPlaceholder();
        RespPasswordRewriter rewriter = SeclumeLettuce.rewriterFor(url, placeholder, null,
                "localhost", 6379, true);
        String auth = "*2\r\n$4\r\nAUTH\r\n$" + placeholder.length() + "\r\n" + placeholder + "\r\n";
        ByteBuffer out = ByteBuffer.allocateDirect(auth.length());
        out.put(auth.getBytes(StandardCharsets.US_ASCII)).flip();
        out.position(rewriter.through(out));
        while (out.hasRemaining()) {
            SeclumeSslEngine.Outgoing.Step step = rewriter.next(out);
            if (step.replacement() == null) {
                out.position(out.position() + step.unchanged());
            } else {
                step.replacement().close();
                out.position(out.position() + step.replaced());
            }
        }
        channel = new EmbeddedChannel(new RespReplyHandler(rewriter.replies()));
    }

    private static ByteBuf of(String text) {
        ByteBuf buffer = Unpooled.directBuffer(256);
        buffer.writeCharSequence(text, StandardCharsets.US_ASCII);
        return buffer;
    }

    /** What the buffer's memory holds, read or not. */
    private static String left(ByteBuf buffer) {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < buffer.writerIndex(); i++) {
            text.append((char) buffer.getByte(i));
        }
        return text.toString();
    }

    private String heard() {
        StringBuilder text = new StringBuilder();
        for (ByteBuf in; (in = channel.readInbound()) != null; ) {
            text.append(in.toString(StandardCharsets.US_ASCII));
            in.release();
        }
        return text.toString();
    }

    @Test
    void thePartsOfAnAnswerKeepNothingOfIt() {
        ByteBuf first = of(BEGUN + PASSWORD).retain();
        ByteBuf second = of(" and again " + PASSWORD).retain();
        ByteBuf third = of("\r\n").retain();
        channel.writeInbound(first, second);
        assertNull(channel.readInbound(), "no end of the line yet");
        assertFalse(left(first).contains("Zq7"), left(first));
        assertFalse(left(second).contains("Zq7"), left(second));
        channel.writeInbound(third);
        String mask = "*".repeat(PASSWORD.length());
        assertEquals(BEGUN + mask + " and again " + mask + "\r\n", heard());
        for (ByteBuf part : new ByteBuf[] {first, second, third}) {
            assertEquals(1, part.refCnt(), "given back but for this test's own hold");
            part.release();
        }
    }

    /** What went on before the unfinished line is the client's, and stays readable. */
    @Test
    void anAnswerBeforeTheUnfinishedOneIsNotTouched() {
        ByteBuf both = of("+OK\r\n" + BEGUN + PASSWORD).retain();
        channel.writeInbound(both);
        ByteBuf passed = channel.readInbound();
        channel.finish();
        assertEquals("+OK\r\n", passed.toString(StandardCharsets.US_ASCII));
        assertFalse(left(both).contains("Zq7"), "closed with half an answer kept");
        passed.release();
        assertEquals(1, both.refCnt());
        both.release();
    }

    @Test
    void aBufferThatCannotBeWrittenIsLeftToItsOwner() {
        ByteBuf owner = of("-ERR " + PASSWORD + "\r\n");
        channel.writeInbound(owner.asReadOnly());
        assertEquals("-ERR " + "*".repeat(PASSWORD.length()) + "\r\n", heard());
        assertEquals(0, owner.refCnt());
    }
}
