package com.smtpproxy.proxy;

import com.smtpproxy.common.tls.TlsInfo;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.channel.Channel;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslHandler;
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import io.netty.handler.ssl.util.SelfSignedCertificate;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import javax.net.ssl.SSLSocket;
import java.net.InetSocketAddress;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/** The inbound sniffer reads the group our listener chose, as {@link SmtpServerSessionHandler} does. */
class ServerHelloSnifferTest {

    private static EventLoopGroup group;
    private static Channel server;
    private static SelfSignedCertificate cert;
    private static volatile CompletableFuture<TlsInfo> seen;

    @BeforeAll
    static void start() throws Exception {
        cert = new SelfSignedCertificate("localhost");
        SslContext ctx = SslContextBuilder.forServer(cert.certificate(), cert.privateKey()).build();
        group = new NioEventLoopGroup(1);
        server = new ServerBootstrap().group(group).channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override protected void initChannel(SocketChannel ch) {
                        SslHandler ssl = TlsHandlers.serverHandler(ctx, ch.alloc());
                        ch.pipeline().addLast("ssl", ssl);
                        TlsHandlers.sniff(ch.pipeline());
                        ssl.handshakeFuture().addListener(f -> seen.complete(f.isSuccess()
                                ? TlsInfo.of(ssl.engine().getSession(), ServerHelloSniffer.resultOf(ch))
                                : null));
                    }
                }).bind(0).sync().channel();
    }

    @AfterAll
    static void stop() throws Exception {
        server.close().sync();
        group.shutdownGracefully().sync();
        cert.delete();
    }

    @ParameterizedTest
    @CsvSource({
            "'X25519MLKEM768,x25519', X25519MLKEM768, PQC",
            "'x25519',                x25519,         CLASSICAL",
            "'secp256r1',             secp256r1,      CLASSICAL"})
    void recordsTheNegotiatedGroup(String offered, String expected, TlsInfo.KexClass kex) throws Exception {
        seen = new CompletableFuture<>();
        var clientCtx = SslContextBuilder.forClient().trustManager(InsecureTrustManagerFactory.INSTANCE).build();
        int port = ((InetSocketAddress) server.localAddress()).getPort();
        var jdk = ((io.netty.handler.ssl.JdkSslContext) clientCtx).context();
        try (SSLSocket s = (SSLSocket) jdk.getSocketFactory().createSocket("localhost", port)) {
            var p = s.getSSLParameters();
            p.setNamedGroups(offered.split(","));
            s.setSSLParameters(p);
            s.startHandshake();
            TlsInfo info = seen.get(5, TimeUnit.SECONDS);
            assertThat(info.protocol()).isEqualTo("TLSv1.3");
            assertThat(info.namedGroup()).isEqualTo(expected);
            assertThat(info.kexClass()).isEqualTo(kex);
        }
    }
}
