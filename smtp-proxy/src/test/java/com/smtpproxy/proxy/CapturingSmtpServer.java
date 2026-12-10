package com.smtpproxy.proxy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * A minimal upstream MTA for tests that need the exact bytes the proxy put on the wire.
 * GreenMail parses and re-encodes messages; this server keeps every DATA payload byte for
 * byte, counts MAIL commands (to spot smuggled transactions) and lets a test choose the
 * reply to the end of DATA.
 *
 * <p>End of DATA is only the strict {@code CRLF . CRLF} sequence, as RFC 5321 requires.
 */
final class CapturingSmtpServer implements AutoCloseable {

    /** One relayed message: the payload as sent (still dot-stuffed) and as meant. */
    record Transaction(String mailFrom, List<String> rcptTo, byte[] wireData) {
        /** The payload with RFC 5321 §4.5.2 dot-stuffing removed. */
        byte[] content() {
            ByteArrayOutputStream out = new ByteArrayOutputStream(wireData.length);
            boolean lineStart = true;
            for (int i = 0; i < wireData.length; i++) {
                byte b = wireData[i];
                if (lineStart && b == '.') {
                    lineStart = false;
                    continue;                     // drop the stuffed dot
                }
                out.write(b);
                lineStart = b == '\n' && i > 0 && wireData[i - 1] == '\r';
            }
            return out.toByteArray();
        }

        String contentAsLatin1() {
            return new String(content(), StandardCharsets.ISO_8859_1);
        }
    }

    private final ServerSocket server;
    private final Thread acceptor;
    final List<Transaction> transactions = new CopyOnWriteArrayList<>();
    final AtomicInteger mailCommands = new AtomicInteger();
    /** Reply sent after the end of DATA; set it to a 4xx/5xx to make relaying fail. */
    final AtomicReference<String> dataEndReply = new AtomicReference<>("250 2.0.0 queued");

    CapturingSmtpServer() throws IOException {
        server = new ServerSocket(0);
        acceptor = Thread.ofVirtual().start(this::acceptLoop);
    }

    int port() {
        return server.getLocalPort();
    }

    void reset() {
        transactions.clear();
        mailCommands.set(0);
        dataEndReply.set("250 2.0.0 queued");
    }

    /** Waits until {@code n} transactions have arrived or the timeout passes. */
    boolean awaitTransactions(int n, long timeoutMs) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (transactions.size() < n && System.nanoTime() < deadline) {
            Thread.sleep(20);
        }
        return transactions.size() >= n;
    }

    private void acceptLoop() {
        while (!server.isClosed()) {
            try {
                Socket s = server.accept();
                Thread.ofVirtual().start(() -> handle(s));
            } catch (IOException e) {
                return;
            }
        }
    }

    private void handle(Socket socket) {
        try (socket) {
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            reply(out, "220 capture.test ESMTP");
            String mailFrom = null;
            List<String> rcpts = new CopyOnWriteArrayList<>();
            String line;
            while ((line = readLine(in)) != null) {
                String upper = line.toUpperCase();
                if (upper.startsWith("EHLO") || upper.startsWith("HELO")) {
                    reply(out, "250-capture.test\r\n250 8BITMIME");
                } else if (upper.startsWith("MAIL FROM:")) {
                    mailCommands.incrementAndGet();
                    mailFrom = line.substring(10).trim();
                    rcpts = new CopyOnWriteArrayList<>();
                    reply(out, "250 2.1.0 ok");
                } else if (upper.startsWith("RCPT TO:")) {
                    rcpts.add(line.substring(8).trim());
                    reply(out, "250 2.1.5 ok");
                } else if (upper.equals("DATA")) {
                    reply(out, "354 go ahead");
                    byte[] data = readData(in);
                    if (data == null) return;
                    String answer = dataEndReply.get();
                    if (answer.startsWith("250")) {
                        transactions.add(new Transaction(mailFrom, List.copyOf(rcpts), data));
                    }
                    reply(out, answer);
                } else if (upper.equals("QUIT")) {
                    reply(out, "221 bye");
                    return;
                } else {
                    reply(out, "250 ok");
                }
            }
        } catch (IOException ignored) {
            // connection dropped by the proxy
        }
    }

    /** Reads up to and including CRLF.CRLF; returns the payload without the terminator. */
    private static byte[] readData(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        // Starts as if a CRLF came just before, so ".\r\n" right after 354 is an empty message.
        int w0 = 0, w1 = 0, w2 = 0, w3 = '\r', w4 = '\n';   // the last five bytes seen
        int n = 0;
        int b;
        while ((b = in.read()) != -1) {
            buf.write(b);
            n++;
            w0 = w1; w1 = w2; w2 = w3; w3 = w4; w4 = b;
            if (w0 == '\r' && w1 == '\n' && w2 == '.' && w3 == '\r' && w4 == '\n') {
                byte[] a = buf.toByteArray();
                byte[] payload = new byte[n - 3];          // keep the CRLF that ends the last line
                System.arraycopy(a, 0, payload, 0, n - 3);
                return payload;
            }
        }
        return null;
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') {
                byte[] a = buf.toByteArray();
                int len = a.length > 0 && a[a.length - 1] == '\r' ? a.length - 1 : a.length;
                return new String(a, 0, len, StandardCharsets.ISO_8859_1);
            }
            buf.write(b);
        }
        return null;
    }

    private static void reply(OutputStream out, String text) throws IOException {
        out.write((text + "\r\n").getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    @Override
    public void close() throws IOException {
        server.close();
        acceptor.interrupt();
    }
}
