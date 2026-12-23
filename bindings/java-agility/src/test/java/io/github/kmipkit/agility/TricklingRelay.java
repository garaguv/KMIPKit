package io.github.kmipkit.agility;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;

/**
 * A relay to a port of this machine for one connection which, once told to,
 * passes what the client sends a byte at a time: a client whose bytes
 * trickle, whatever TLS puts in them.
 */
final class TricklingRelay implements AutoCloseable {
    private final ServerSocket listening;
    private final int to;
    private volatile long pause;
    private volatile Socket client;
    private volatile Socket server;

    TricklingRelay(int to) throws IOException {
        this.to = to;
        this.listening = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        Thread.ofPlatform().daemon().start(this::run);
    }

    /** Where the client connects. */
    int port() {
        return listening.getLocalPort();
    }

    /** From now on, so many milliseconds after each byte the client sends. */
    void trickle(long milliseconds) {
        pause = milliseconds;
    }

    private void run() {
        try {
            client = listening.accept();
            server = new Socket(InetAddress.getLoopbackAddress(), to);
            Thread.ofPlatform().daemon().start(() -> pass(server, client, false));
            pass(client, server, true);
        } catch (IOException ended) {
            close();
        }
    }

    private void pass(Socket from, Socket into, boolean trickles) {
        try {
            InputStream in = from.getInputStream();
            OutputStream out = into.getOutputStream();
            byte[] bytes = new byte[4096];
            for (int read = in.read(bytes); read > 0; read = in.read(bytes)) {
                for (int sent = 0; sent < read;) {
                    long wait = trickles ? pause : 0;
                    int length = wait > 0 ? 1 : read - sent;
                    out.write(bytes, sent, length);
                    sent += length;
                    Thread.sleep(wait);
                }
            }
        } catch (IOException | InterruptedException ended) {
            // One end is gone: so is the other, below.
        }
        close();
    }

    @Override
    public void close() {
        for (AutoCloseable open : new AutoCloseable[] {client, server, listening}) {
            try {
                if (open != null) {
                    open.close();
                }
            } catch (Exception ignored) {
                // Closed already.
            }
        }
    }
}
