package io.github.kmipkit.agility;

import io.github.kmipkit.Id;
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
 * @param reference whether {@code publicKey} is a <em>Reference</em> of KMIP 3.0. From 1.4.0 on, with
 *     {@code kmipkit_agility_c} 1.3.0
 */
public record RenewOptions(Duration offset, String publicKey, byte[] certificateRequest, List<Item> attributes,
        boolean reference) {
    /** The same key, at once. */
    public RenewOptions() {
        this(null, null, null, List.of());
    }

    /**
     * With the identifier of a public key, as before 1.4.0.
     *
     * @param offset after how long it is <em>Active</em>, or null
     * @param publicKey the identifier of the public key, or null
     * @param certificateRequest the PKCS#10 request, or null
     * @param attributes the attributes
     */
    public RenewOptions(Duration offset, String publicKey, byte[] certificateRequest, List<Item> attributes) {
        this(offset, publicKey, certificateRequest, attributes, false);
    }

    /**
     * The same, with this {@link #offset()}.
     *
     * @param offset after how long it is <em>Active</em>
     * @return the options
     */
    public RenewOptions offset(Duration offset) {
        return new RenewOptions(offset, publicKey, certificateRequest, attributes, reference);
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
     * The same, for a public key that may be a reference. From 1.4.0 on.
     *
     * @param publicKey {@link Id#of} or {@link Id#reference}
     * @return the options
     */
    public RenewOptions publicKey(Id publicKey) {
        return new RenewOptions(offset, publicKey.text(), certificateRequest, attributes,
            Native.isReference(publicKey, "publicKey"));
    }

    /**
     * The same, with this {@link #certificateRequest()}.
     *
     * @param request the PKCS#10 request, DER or PEM
     * @return the options
     */
    public RenewOptions certificateRequest(byte[] request) {
        return new RenewOptions(offset, publicKey, request, attributes, reference);
    }

    /**
     * The same, with these {@link #attributes()}.
     *
     * @param attributes the attributes
     * @return the options
     */
    public RenewOptions attributes(List<Item> attributes) {
        return new RenewOptions(offset, publicKey, certificateRequest, attributes, reference);
    }
}
