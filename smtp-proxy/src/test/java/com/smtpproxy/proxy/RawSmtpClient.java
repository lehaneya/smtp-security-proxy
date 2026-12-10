package com.smtpproxy.proxy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * Byte-level SMTP client for tests: sends exactly the bytes given (bare LF, 8-bit, broken
 * terminators) and reads replies. {@link #command} returns the last line of the reply.
 */
final class RawSmtpClient implements AutoCloseable {

    private final Socket socket;
    private final InputStream in;
    private final OutputStream out;

    RawSmtpClient(int port) throws IOException {
        socket = new Socket("localhost", port);
        socket.setSoTimeout(15_000);
        in = socket.getInputStream();
        out = socket.getOutputStream();
    }

    /** Opens a session: greeting, then EHLO. */
    static RawSmtpClient open(int port) throws IOException {
        RawSmtpClient c = new RawSmtpClient(port);
        c.reply();
        c.command("EHLO client.test");
        return c;
    }

    /** Sends one command line (CRLF added) and returns the final reply line. */
    String command(String line) throws IOException {
        send((line + "\r\n").getBytes(StandardCharsets.US_ASCII));
        return reply();
    }

    void send(byte[] bytes) throws IOException {
        out.write(bytes);
        out.flush();
    }

    /** Reads a whole (possibly multi-line) reply and returns its last line, or null at EOF. */
    String reply() throws IOException {
        String line;
        do {
            line = readLine();
            if (line == null) return null;
        } while (line.length() >= 4 && line.charAt(3) == '-');
        return line;
    }

    /** MAIL, RCPT and DATA, then the payload bytes; returns the reply to the end of DATA. */
    String sendMessage(String from, String to, byte[] payloadWithTerminator) throws IOException {
        String r = command("MAIL FROM:<" + from + ">");
        if (!r.startsWith("250")) return r;
        r = command("RCPT TO:<" + to + ">");
        if (!r.startsWith("250")) return r;
        r = command("DATA");
        if (!r.startsWith("354")) return r;
        send(payloadWithTerminator);
        return reply();
    }

    private String readLine() throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') break;
            if (b != '\r') buf.write(b);
        }
        if (b == -1 && buf.size() == 0) return null;
        return buf.toString(StandardCharsets.UTF_8);
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }
}
