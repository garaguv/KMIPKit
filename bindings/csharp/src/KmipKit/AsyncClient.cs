#nullable enable

namespace KmipKit;

/// <summary>
/// One connection of an <see cref="AsyncPool"/>, kept for several requests (<c>kmip_async_client</c> in C): what
/// <see cref="AsyncPool.AcquireAsync(System.Threading.CancellationToken)"/> gives. It has every method of the pool, and is
/// used as a pool of one connection, until it is disposed of. From 1.5.0 on.
/// </summary>
/// <remarks>
/// Its requests go one after the other, however many are sent at once. What is changed on it (a credential, the
/// settings, the trace, the request hook) is its own and ends when it is given back. If its connection is lost, or a
/// request of it is cancelled half way, the next one opens another: what the server kept of the first, such as a session,
/// is gone. <see cref="AsyncPool.InFlight"/> counts the requests of the whole pool. Disposing of it does not wait: its
/// requests in flight end first. It is one connection less for the others until then; one that is lost is given back
/// when the garbage collector finds it, which may be never.
/// </remarks>
public sealed class AsyncClient : AsyncPool
{
    internal AsyncClient(AsyncPool pool, nint client, Registered trace, Registered hook)
        : base(pool, client, trace, hook)
    {
    }

    /// <summary>
    /// <em>Encrypt</em> of data that is given in parts, for what is not whole in memory. The data of
    /// <paramref name="request"/>, if it has any, is the first.
    /// The parameters have to say the <em>Block Cipher Mode</em>, and the <em>Tag Length</em> of GCM; and the request the
    /// IV, unless they ask the server for a random one. Rust: <c>client.encrypt(id, data).in_parts()</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="call">What each part is sent with, or null for nothing more.</param>
    /// <exception cref="KmipException">The data cannot go in parts: nothing is sent.</exception>
    public AsyncEncryptParts EncryptParts(EncryptRequest request, Call? call = null) => new(this, request, call);

    /// <summary>
    /// <em>Decrypt</em> of data that is given in parts, for what is not whole in memory. The data of
    /// <paramref name="request"/>, if it has any, is the first.
    /// Nothing says that the plaintext is right until it is finished: see <see cref="Unverified"/>. Rust: <c>client.decrypt(id, data).in_parts()</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="call">What each part is sent with, or null for nothing more.</param>
    /// <exception cref="KmipException">The data cannot go in parts: nothing is sent.</exception>
    public AsyncDecryptParts DecryptParts(DecryptRequest request, Call? call = null) => new(this, request, call);

    /// <summary>
    /// <em>Sign</em> of data that is given in parts, for what is not whole in memory. The data of
    /// <paramref name="request"/>, if it has any, is the first. Rust: <c>client.sign(id, data).in_parts()</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="call">What each part is sent with, or null for nothing more.</param>
    /// <exception cref="KmipException">The data cannot go in parts: nothing is sent.</exception>
    public AsyncParts<SignResponse> SignParts(SignRequest request, Call? call = null) => new(this, request, call);

    /// <summary>
    /// <em>Signature Verify</em> of data that is given in parts, for what is not whole in memory. The data of
    /// <paramref name="request"/>, if it has any, is the first. Rust: <c>client.signature_verify(id, data, signature).in_parts()</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="call">What each part is sent with, or null for nothing more.</param>
    /// <exception cref="KmipException">The data cannot go in parts: nothing is sent.</exception>
    public AsyncParts<SignatureVerifyResponse> SignatureVerifyParts(SignatureVerifyRequest request, Call? call = null) => new(this, request, call);

    /// <summary>
    /// <em>MAC</em> of data that is given in parts, for what is not whole in memory. The data of
    /// <paramref name="request"/>, if it has any, is the first. Rust: <c>client.mac(id, data).in_parts()</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="call">What each part is sent with, or null for nothing more.</param>
    /// <exception cref="KmipException">The data cannot go in parts: nothing is sent.</exception>
    public AsyncParts<MacResponse> MacParts(MacRequest request, Call? call = null) => new(this, request, call);

    /// <summary>
    /// <em>MAC Verify</em> of data that is given in parts, for what is not whole in memory. The data of
    /// <paramref name="request"/>, if it has any, is the first. Rust: <c>client.mac_verify(id, data, mac).in_parts()</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="call">What each part is sent with, or null for nothing more.</param>
    /// <exception cref="KmipException">The data cannot go in parts: nothing is sent.</exception>
    public AsyncParts<MacVerifyResponse> MacVerifyParts(MacVerifyRequest request, Call? call = null) => new(this, request, call);

    /// <summary>
    /// <em>Hash</em> of data that is given in parts, for what is not whole in memory. The data of
    /// <paramref name="request"/>, if it has any, is the first. Rust: <c>client.hash(parameters, data).in_parts()</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="call">What each part is sent with, or null for nothing more.</param>
    /// <exception cref="KmipException">The data cannot go in parts: nothing is sent.</exception>
    public AsyncParts<HashResponse> HashParts(HashRequest request, Call? call = null) => new(this, request, call);
}
