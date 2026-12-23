package io.github.kmipkit.agility;

import io.github.kmipkit.Item;
import java.time.Duration;
import java.util.List;

/**
 * How {@link Certificates#renew(io.github.kmipkit.Client, String, RenewOptions)}
 * renews a certificate. From 1.3.0 on.
 *
 * @param offset after how long the new certificate is <em>Active</em> in the
 *     server, in whole seconds; null for at once
 * @param publicKey the public key of a new pair in the server, for a
 *     certificate of another key (<em>Certify</em>); null for the same key
 *     (<em>Re-certify</em>)
 * @param certificateRequest a PKCS#10 certificate request, DER or PEM, or
 *     null; not together with {@code publicKey}. If its key is that of the
 *     certificate it is a <em>Re-certify</em>, otherwise a <em>Certify</em>
 * @param attributes the attributes of the request, without a <em>Name</em>
 *     and, with an {@code offset}, without an <em>Activation Date</em>.
 *     If there are none, a <em>Certify</em> of a {@code publicKey} has the
 *     subject of the old certificate
 */
public record RenewOptions(Duration offset, String publicKey, byte[] certificateRequest, List<Item> attributes) {
    /** The same key, at once. */
    public RenewOptions() {
        this(null, null, null, List.of());
    }

    /**
     * The same, with this {@link #offset()}.
     *
     * @param offset after how long it is <em>Active</em>
     * @return the options
     */
    public RenewOptions offset(Duration offset) {
        return new RenewOptions(offset, publicKey, certificateRequest, attributes);
    }

    /**
     * The same, for this {@link #publicKey()}.
     *
     * @param publicKey the identifier of the public key
     * @return the options
     */
    public RenewOptions publicKey(String publicKey) {
        return new RenewOptions(offset, publicKey, certificateRequest, attributes);
    }

    /**
     * The same, with this {@link #certificateRequest()}.
     *
     * @param request the PKCS#10 request, DER or PEM
     * @return the options
     */
    public RenewOptions certificateRequest(byte[] request) {
        return new RenewOptions(offset, publicKey, request, attributes);
    }

    /**
     * The same, with these {@link #attributes()}.
     *
     * @param attributes the attributes
     * @return the options
     */
    public RenewOptions attributes(List<Item> attributes) {
        return new RenewOptions(offset, publicKey, certificateRequest, attributes);
    }
}
