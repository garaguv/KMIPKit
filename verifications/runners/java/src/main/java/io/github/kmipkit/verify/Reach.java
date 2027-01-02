package io.github.kmipkit.verify;

import io.github.kmipkit.TlsVersion;

/**
 * How a check about the connection itself reaches the server: the options of
 * the run, changed. {@link #RUN} changes nothing.
 *
 * @param minimumTls the oldest TLS accepted; null: as the run
 * @param maximumTls the newest TLS offered; null: as the run
 * @param address another address of the server; its certificate is still
 *     checked against --server-name or --host. Null: --host
 * @param port another port of it; null: that of the run
 * @param noCredential no credential in the requests, even if --username gives one
 * @param groups the TLS key exchange groups to offer, in OpenSSL's syntax;
 *     null: as the run
 */
public record Reach(TlsVersion minimumTls, TlsVersion maximumTls, String address, Integer port,
        boolean noCredential, String groups) {
    /** The options of the run, unchanged. */
    public static final Reach RUN = new Reach(null, null, null, null, false, null);
}
