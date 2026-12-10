package com.smtpproxy.proxy;

import com.smtpproxy.common.tls.ServerHelloParser;
import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelOutboundHandlerAdapter;
import io.netty.channel.ChannelPromise;
import io.netty.util.AttributeKey;

/**
 * Sits between the socket and the {@code SslHandler} and copies the first bytes our server
 * writes, until the ServerHello's {@code key_share} names the key-exchange group. Then it
 * removes itself. Bytes pass through unchanged.
 */
final class ServerHelloSniffer extends ChannelOutboundHandlerAdapter {

    static final String NAME = "tls-sniffer";
    /** Where the result ends up once the ServerHello has been seen. */
    static final AttributeKey<ServerHelloParser.Result> RESULT = AttributeKey.valueOf("tls-server-hello");
    private static final int LIMIT = 16 * 1024 + 5;   // one maximal TLS record

    private final byte[] buf = new byte[LIMIT];
    private int len;
    private ServerHelloParser.Result result = new ServerHelloParser.Result.NeedMore();

    /** What the sniffer on this channel found; {@code NeedMore} if nothing yet. */
    static ServerHelloParser.Result resultOf(io.netty.channel.Channel ch) {
        ServerHelloParser.Result r = ch.attr(RESULT).get();
        return r != null ? r : new ServerHelloParser.Result.NeedMore();
    }

    @Override
    public void write(ChannelHandlerContext ctx, Object msg, ChannelPromise promise) throws Exception {
        if (msg instanceof ByteBuf b && result instanceof ServerHelloParser.Result.NeedMore) {
            int n = Math.min(b.readableBytes(), LIMIT - len);
            b.getBytes(b.readerIndex(), buf, len, n);
            len += n;
            ServerHelloParser.Result r = ServerHelloParser.parse(buf, len);
            if (r instanceof ServerHelloParser.Result.NeedMore && len == LIMIT) {
                r = new ServerHelloParser.Result.NotFound("no ServerHello in the first record");
            }
            result = r;
            ctx.channel().attr(RESULT).set(r);
            ctx.write(msg, promise);
            if (!(r instanceof ServerHelloParser.Result.NeedMore)) {
                ctx.pipeline().remove(this);
            }
            return;
        }
        ctx.write(msg, promise);
    }
}
