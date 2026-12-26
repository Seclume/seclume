package space.seclume.redis;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;

/**
 * The first handler after the socket - or after seclume's TLS - on the way
 * in: what the server answers passes {@link RespReplyGuard} before Lettuce
 * reads it, so that a password a server gives back in an error is gone
 * before anything makes a {@code String} of the line.
 *
 * <p>The beginning of an error whose end has not arrived is kept here and put
 * in front of the next read; a connection that closes with one kept drops it -
 * half an answer is none.
 */
final class RespReplyHandler extends ChannelInboundHandlerAdapter {

    private final RespReplyGuard guard;
    private ByteBuf held;

    RespReplyHandler(RespReplyGuard guard) {
        this.guard = guard;
    }

    @Override
    public void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
        if (!(msg instanceof ByteBuf read)) {
            ctx.fireChannelRead(msg);
            return;
        }
        ByteBuf in = read;
        if (held != null || read.isReadOnly()) {
            // One buffer of what was kept and what came, and one that can be written to.
            in = ctx.alloc().buffer((held == null ? 0 : held.readableBytes()) + read.readableBytes());
            if (held != null) {
                in.writeBytes(held.duplicate());
                drop();
            }
            in.writeBytes(read.duplicate());
            letGo(read);
        }
        ByteBuf buffer = in;
        int start = buffer.readerIndex();
        int length = buffer.readableBytes();
        int passed;
        try {
            passed = guard.scan(new RespReplyGuard.Bytes() {
                @Override
                public int length() {
                    return length;
                }

                @Override
                public byte get(int index) {
                    return buffer.getByte(start + index);
                }

                @Override
                public void set(int index, byte value) {
                    buffer.setByte(start + index, value);
                }
            });
        } catch (RuntimeException | Error failure) {
            letGo(buffer);
            throw failure;
        }
        if (passed == length) {
            ctx.fireChannelRead(buffer);
            return;
        }
        if (passed > 0) {
            ctx.fireChannelRead(buffer.readRetainedSlice(passed));
        }
        held = buffer;
    }

    @Override
    public void channelInactive(ChannelHandlerContext ctx) throws Exception {
        drop();
        ctx.fireChannelInactive();
    }

    @Override
    public void handlerRemoved(ChannelHandlerContext ctx) {
        drop();
    }

    private void drop() {
        if (held != null) {
            letGo(held);
            held = null;
        }
    }

    /**
     * Gives back a buffer that nothing has gone through the guard of yet. What is in it can be
     * an error with the password in clear, and Netty puts a buffer into its pool as it is: the
     * answer passed on was masked, and the copy it was made of stayed in native memory.
     */
    private static void letGo(ByteBuf buffer) {
        if (!buffer.isReadOnly()) {
            buffer.setZero(buffer.readerIndex(), buffer.readableBytes());
        }
        buffer.release();
    }
}
