package io.github.kmipkit;

import java.lang.foreign.MemorySegment;

/**
 * One connection of an {@link AsyncPool}, kept for several requests
 * ({@code kmip_async_client} in C): what {@link AsyncPool#get} gives. It has
 * every method of the pool, and is used as a pool of one connection. From 1.5.0
 * on.
 *
 * <p>Its requests go one after the other, however many are sent at once. What is
 * changed on it (a credential, the settings, the trace, the request hook) is its
 * own and ends when it is given back. If its connection is lost, or a request of
 * it is cancelled half way, the next one opens another: what the server kept of
 * the first, such as a session, is gone. {@link #inFlight} counts the requests of
 * the whole pool.
 *
 * <p>It is one connection less for the others until it is closed. Closing the
 * pool closes it; one that is lost without closing is given back when the garbage
 * collector finds it, which may be never.
 */
public final class AsyncClient extends AsyncPool {
    AsyncClient(AsyncPool pool, MemorySegment client, Functions given) {
        super(pool, client, given);
    }

    /**
     * Gives the connection back to its pool, with its options as they were. It
     * does not wait, and may be called from what a future runs on the library's
     * thread: the requests in flight end first. A request sent after fails with
     * {@link IllegalStateException}. Closing twice does nothing.
     *
     * @throws IllegalStateException if called from the request hook that
     *     {@link #validateRequest} or {@link #previewRequest} of this client asks,
     *     or from the transport that its {@link #tlsDetails} asks
     */
    @Override
    public void close() {
        if (inCall()) {
            throw new IllegalStateException("a client cannot be closed by its own request hook or transport");
        }
        shut();
        free();
    }

    // --- Data in parts --------------------------------------------------------

    /**
     * {@link #encryptParts(EncryptRequest, Call)} without a call.
     *
     * @param request the request
     * @return the parts, to close when done
     */
    public AsyncEncryptParts encryptParts(EncryptRequest request) {
        return encryptParts(request, null);
    }

    /**
     * <em>Encrypt</em> of data that is given in parts, for what is not whole in
     * memory. The data of {@code request}, if it has any, is the first. The
     * parameters have to say the <em>Block Cipher Mode</em>, and the <em>Tag
     * Length</em> of GCM; and the request the IV, unless they ask the server for a
     * random one.
     * Rust: {@code client.encrypt(id, data).in_parts()}. From 2.0.0 on.
     *
     * @param request the request
     * @param call what each part is sent with, or null for nothing more
     * @return the parts, to close when done
     * @throws KmipException if the data cannot go in parts: nothing is sent
     */
    public AsyncEncryptParts encryptParts(EncryptRequest request, Call call) {
        return new AsyncEncryptParts(this, request, call);
    }

    /**
     * {@link #decryptParts(DecryptRequest, Call)} without a call.
     *
     * @param request the request
     * @return the parts, to close when done
     */
    public AsyncDecryptParts decryptParts(DecryptRequest request) {
        return decryptParts(request, null);
    }

    /**
     * <em>Decrypt</em> of data that is given in parts, for what is not whole in
     * memory. The data of {@code request}, if it has any, is the first. Nothing
     * says that the plaintext is right until {@code finish}: see {@link Unverified}.
     * Rust: {@code client.decrypt(id, data).in_parts()}. From 2.0.0 on.
     *
     * @param request the request
     * @param call what each part is sent with, or null for nothing more
     * @return the parts, to close when done
     * @throws KmipException if the data cannot go in parts: nothing is sent
     */
    public AsyncDecryptParts decryptParts(DecryptRequest request, Call call) {
        return new AsyncDecryptParts(this, request, call);
    }

    /**
     * {@link #signParts(SignRequest, Call)} without a call.
     *
     * @param request the request
     * @return the parts, to close when done
     */
    public AsyncParts<SignResponse> signParts(SignRequest request) {
        return signParts(request, null);
    }

    /**
     * <em>Sign</em> of data that is given in parts, for what is not whole in
     * memory. The data of {@code request}, if it has any, is the first.
     * Rust: {@code client.sign(id, data).in_parts()}. From 2.0.0 on.
     *
     * @param request the request
     * @param call what each part is sent with, or null for nothing more
     * @return the parts, to close when done
     * @throws KmipException if the data cannot go in parts: nothing is sent
     */
    public AsyncParts<SignResponse> signParts(SignRequest request, Call call) {
        return new AsyncParts<>(this, request, call);
    }

    /**
     * {@link #signatureVerifyParts(SignatureVerifyRequest, Call)} without a call.
     *
     * @param request the request
     * @return the parts, to close when done
     */
    public AsyncParts<SignatureVerifyResponse> signatureVerifyParts(SignatureVerifyRequest request) {
        return signatureVerifyParts(request, null);
    }

    /**
     * <em>Signature Verify</em> of data that is given in parts, for what is not whole in
     * memory. The data of {@code request}, if it has any, is the first.
     * Rust: {@code client.signature_verify(id, data, signature).in_parts()}. From 2.0.0 on.
     *
     * @param request the request
     * @param call what each part is sent with, or null for nothing more
     * @return the parts, to close when done
     * @throws KmipException if the data cannot go in parts: nothing is sent
     */
    public AsyncParts<SignatureVerifyResponse> signatureVerifyParts(SignatureVerifyRequest request, Call call) {
        return new AsyncParts<>(this, request, call);
    }

    /**
     * {@link #macParts(MacRequest, Call)} without a call.
     *
     * @param request the request
     * @return the parts, to close when done
     */
    public AsyncParts<MacResponse> macParts(MacRequest request) {
        return macParts(request, null);
    }

    /**
     * <em>MAC</em> of data that is given in parts, for what is not whole in
     * memory. The data of {@code request}, if it has any, is the first.
     * Rust: {@code client.mac(id, data).in_parts()}. From 2.0.0 on.
     *
     * @param request the request
     * @param call what each part is sent with, or null for nothing more
     * @return the parts, to close when done
     * @throws KmipException if the data cannot go in parts: nothing is sent
     */
    public AsyncParts<MacResponse> macParts(MacRequest request, Call call) {
        return new AsyncParts<>(this, request, call);
    }

    /**
     * {@link #macVerifyParts(MacVerifyRequest, Call)} without a call.
     *
     * @param request the request
     * @return the parts, to close when done
     */
    public AsyncParts<MacVerifyResponse> macVerifyParts(MacVerifyRequest request) {
        return macVerifyParts(request, null);
    }

    /**
     * <em>MAC Verify</em> of data that is given in parts, for what is not whole in
     * memory. The data of {@code request}, if it has any, is the first.
     * Rust: {@code client.mac_verify(id, data, mac).in_parts()}. From 2.0.0 on.
     *
     * @param request the request
     * @param call what each part is sent with, or null for nothing more
     * @return the parts, to close when done
     * @throws KmipException if the data cannot go in parts: nothing is sent
     */
    public AsyncParts<MacVerifyResponse> macVerifyParts(MacVerifyRequest request, Call call) {
        return new AsyncParts<>(this, request, call);
    }

    /**
     * {@link #hashParts(HashRequest, Call)} without a call.
     *
     * @param request the request
     * @return the parts, to close when done
     */
    public AsyncParts<HashResponse> hashParts(HashRequest request) {
        return hashParts(request, null);
    }

    /**
     * <em>Hash</em> of data that is given in parts, for what is not whole in
     * memory. The data of {@code request}, if it has any, is the first.
     * Rust: {@code client.hash(parameters, data).in_parts()}. From 2.0.0 on.
     *
     * @param request the request
     * @param call what each part is sent with, or null for nothing more
     * @return the parts, to close when done
     * @throws KmipException if the data cannot go in parts: nothing is sent
     */
    public AsyncParts<HashResponse> hashParts(HashRequest request, Call call) {
        return new AsyncParts<>(this, request, call);
    }
}
