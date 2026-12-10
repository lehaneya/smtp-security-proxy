package com.smtpproxy.common.relay;

import com.smtpproxy.common.tls.ServerHelloParser;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.nio.channels.SocketChannel;

/**
 * A connected socket, seen through a tap on its input that copies the first bytes the peer
 * sends until the TLS ServerHello names the key-exchange group. JSSE layers its
 * {@code SSLSocket} on top of it (createSocket(Socket, host, port, autoClose)), so the tap sees
 * the raw TLS records. Everything else is delegated to the real socket.
 */
final class SniffingSocket extends Socket {

    private static final int LIMIT = 16 * 1024 + 5;

    private final Socket s;
    private final byte[] buf = new byte[LIMIT];
    private int len;
    private volatile ServerHelloParser.Result result = new ServerHelloParser.Result.NeedMore();
    private final InputStream in;

    SniffingSocket(Socket connected) throws IOException {
        this.s = connected;
        InputStream raw = connected.getInputStream();
        this.in = new FilterInputStream(raw) {
            @Override public int read() throws IOException {
                int b = super.read();
                if (b >= 0) tap(new byte[]{(byte) b}, 0, 1);
                return b;
            }
            @Override public int read(byte[] b, int off, int n) throws IOException {
                int r = super.read(b, off, n);
                if (r > 0) tap(b, off, r);
                return r;
            }
        };
    }

    ServerHelloParser.Result result() {
        return result;
    }

    private void tap(byte[] b, int off, int n) {
        if (!(result instanceof ServerHelloParser.Result.NeedMore)) return;
        int c = Math.min(n, LIMIT - len);
        System.arraycopy(b, off, buf, len, c);
        len += c;
        ServerHelloParser.Result r = ServerHelloParser.parse(buf, len);
        if (r instanceof ServerHelloParser.Result.NeedMore && len == LIMIT) {
            r = new ServerHelloParser.Result.NotFound("no ServerHello in the first record");
        }
        result = r;
    }

    @Override public InputStream getInputStream() { return in; }
    @Override public OutputStream getOutputStream() throws IOException { return s.getOutputStream(); }
    @Override public void close() throws IOException { s.close(); }
    @Override public boolean isConnected() { return s.isConnected(); }
    @Override public boolean isBound() { return s.isBound(); }
    @Override public boolean isClosed() { return s.isClosed(); }
    @Override public boolean isInputShutdown() { return s.isInputShutdown(); }
    @Override public boolean isOutputShutdown() { return s.isOutputShutdown(); }
    @Override public void shutdownInput() throws IOException { s.shutdownInput(); }
    @Override public void shutdownOutput() throws IOException { s.shutdownOutput(); }
    @Override public InetAddress getInetAddress() { return s.getInetAddress(); }
    @Override public InetAddress getLocalAddress() { return s.getLocalAddress(); }
    @Override public int getPort() { return s.getPort(); }
    @Override public int getLocalPort() { return s.getLocalPort(); }
    @Override public SocketAddress getRemoteSocketAddress() { return s.getRemoteSocketAddress(); }
    @Override public SocketAddress getLocalSocketAddress() { return s.getLocalSocketAddress(); }
    @Override public SocketChannel getChannel() { return null; }
    @Override public void setSoTimeout(int t) throws SocketException { s.setSoTimeout(t); }
    @Override public int getSoTimeout() throws SocketException { return s.getSoTimeout(); }
    @Override public void setTcpNoDelay(boolean on) throws SocketException { s.setTcpNoDelay(on); }
    @Override public boolean getTcpNoDelay() throws SocketException { return s.getTcpNoDelay(); }
    @Override public void setKeepAlive(boolean on) throws SocketException { s.setKeepAlive(on); }
    @Override public boolean getKeepAlive() throws SocketException { return s.getKeepAlive(); }
    @Override public void setSoLinger(boolean on, int linger) throws SocketException { s.setSoLinger(on, linger); }
    @Override public int getSoLinger() throws SocketException { return s.getSoLinger(); }
    @Override public void connect(SocketAddress a) throws IOException { throw new SocketException("already connected"); }
    @Override public void connect(SocketAddress a, int t) throws IOException { throw new SocketException("already connected"); }
    @Override public void bind(SocketAddress a) throws IOException { throw new SocketException("already bound"); }
    @Override public String toString() { return "Sniffing" + s; }
}
