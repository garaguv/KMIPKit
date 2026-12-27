package io.github.kmipkit;

/**
 * The shortcut of <em>Certify</em>: what {@code certify(id)} returns. The
 * attributes given ({@link #name(String)}, {@link #attribute(Item)}) are for
 * the new certificate: its subject, among others. Rust:
 * {@code Call<CertifyRequest>}.
 *
 * <pre>{@code
 * CertifyResponse issued = client.certify(publicKey)
 *     .attribute(Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509))
 *     .attribute(Item.text(Tag.CERTIFICATE_SUBJECT_CN, "backup-signer"))
 *     .send();
 * }</pre>
 *
 * @param <T> what {@link #send()} returns: {@link CertifyResponse}, or its future
 */
public final class CertifyCall<T> extends NamedCall<CertifyRequest, T, CertifyCall<T>> {
    CertifyCall(CertifyRequest request, Via<CertifyRequest, T> via) {
        super(request, via, CertifyRequest::attributes, CertifyRequest::attributes);
    }

    @Override
    CertifyCall<T> self() {
        return this;
    }
}
