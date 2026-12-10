package com.smtpproxy.proxy;

import com.smtpproxy.common.tls.TlsGroups;
import io.netty.buffer.ByteBufAllocator;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslHandler;

import javax.net.ssl.SSLEngine;

/** Builds the listeners' {@link SslHandler}s with the configured key-exchange groups. */
final class TlsHandlers {

    private TlsHandlers() {}

    static SslHandler serverHandler(SslContext ctx, ByteBufAllocator alloc) {
        SslHandler handler = ctx.newHandler(alloc);
        SSLEngine engine = handler.engine();
        engine.setSSLParameters(TlsGroups.apply(engine.getSSLParameters()));
        return handler;
    }

    /**
     * Puts the sniffer between the socket and an {@code SslHandler} already in the pipeline,
     * so it sees the encrypted bytes, including our ServerHello.
     */
    static void sniff(io.netty.channel.ChannelPipeline pipeline) {
        pipeline.addFirst(ServerHelloSniffer.NAME, new ServerHelloSniffer());
    }
}
