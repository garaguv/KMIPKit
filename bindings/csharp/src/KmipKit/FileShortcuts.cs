#nullable enable

using System;
using System.Threading.Tasks;

namespace KmipKit;

/// <summary>
/// The shortcuts that register a key or a certificate as a file has it, on a <see cref="Client"/> and on an
/// <see cref="AsyncPool"/>. What cannot be read is a <see cref="KmipException"/> of the kind
/// <see cref="ErrorKind.Configuration"/>, and no usage one of the kind <see cref="ErrorKind.InvalidRequest"/>: nothing
/// is sent. <see cref="Item.ToPem"/> and <see cref="Item.ToDer"/> write what the server gives.
/// </summary>
/// <example><code>
/// client.RegisterPrivateKey(File.ReadAllBytes("signer.pem"), CryptographicUsageMask.Sign).WithName("signer").Send();
/// </code></example>
public static class FileShortcuts
{
    /// <summary>
    /// A Register of a symmetric key from its bytes, which are its length. An algorithm that is not AES, Triple DES,
    /// Camellia, ARIA, SM4, ChaCha20, ChaCha20-Poly1305 or an HMAC, or that has no key of that length, is refused. Rust:
    /// <c>client.register_symmetric_key</c>.
    /// The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public static RegisterCall<RegisterResponse> RegisterSymmetricKey(this Client client, uint algorithm, byte[] key, uint usage) =>
        new(FileStarts.RegisterSymmetricKey(algorithm, key, usage), client.SyncVia<RegisterRequest, RegisterResponse, RegisterCall<RegisterResponse>>());

    /// <summary>
    /// A Register of a private key as a file has it, in PEM or DER. One that is encrypted without its passphrase is an
    /// error: nobody is asked for it. Rust: <c>client.register_private_key</c>.
    /// The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public static RegisterCall<RegisterResponse> RegisterPrivateKey(this Client client, byte[] key, uint usage, string? passphrase = null) =>
        new(FileStarts.RegisterPrivateKey(key, usage, passphrase), client.SyncVia<RegisterRequest, RegisterResponse, RegisterCall<RegisterResponse>>());

    /// <summary>
    /// A Register of a public key as a file has it, in PEM or DER. Rust: <c>client.register_public_key</c>.
    /// </summary>
    public static RegisterCall<RegisterResponse> RegisterPublicKey(this Client client, byte[] key, uint usage) =>
        new(FileStarts.RegisterPublicKey(key, usage), client.SyncVia<RegisterRequest, RegisterResponse, RegisterCall<RegisterResponse>>());

    /// <summary>
    /// A Register of an X.509 certificate as a file has it, in PEM or DER, whose key is for <paramref name="usage"/>,
    /// with the attributes that KMIP requires of one. Of a chain, each is registered on its own. Rust:
    /// <c>client.register_certificate</c>.
    /// </summary>
    public static RegisterCall<RegisterResponse> RegisterCertificate(this Client client, byte[] certificate, uint usage) =>
        new(FileStarts.RegisterCertificate(certificate, usage), client.SyncVia<RegisterRequest, RegisterResponse, RegisterCall<RegisterResponse>>());

    /// <summary>
    /// A Register of a symmetric key from its bytes, which are its length. An algorithm that is not AES, Triple DES,
    /// Camellia, ARIA, SM4, ChaCha20, ChaCha20-Poly1305 or an HMAC, or that has no key of that length, is refused. Rust:
    /// <c>client.register_symmetric_key</c>.
    /// The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public static RegisterCall<Task<RegisterResponse>> RegisterSymmetricKey(this AsyncPool pool, uint algorithm, byte[] key, uint usage) =>
        new(FileStarts.RegisterSymmetricKey(algorithm, key, usage), pool.AsyncVia<RegisterRequest, RegisterResponse, RegisterCall<Task<RegisterResponse>>>());

    /// <summary>
    /// A Register of a private key as a file has it, in PEM or DER. One that is encrypted without its passphrase is an
    /// error: nobody is asked for it. Rust: <c>client.register_private_key</c>.
    /// The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// </summary>
    public static RegisterCall<Task<RegisterResponse>> RegisterPrivateKey(this AsyncPool pool, byte[] key, uint usage, string? passphrase = null) =>
        new(FileStarts.RegisterPrivateKey(key, usage, passphrase), pool.AsyncVia<RegisterRequest, RegisterResponse, RegisterCall<Task<RegisterResponse>>>());

    /// <summary>
    /// A Register of a public key as a file has it, in PEM or DER. Rust: <c>client.register_public_key</c>.
    /// </summary>
    public static RegisterCall<Task<RegisterResponse>> RegisterPublicKey(this AsyncPool pool, byte[] key, uint usage) =>
        new(FileStarts.RegisterPublicKey(key, usage), pool.AsyncVia<RegisterRequest, RegisterResponse, RegisterCall<Task<RegisterResponse>>>());

    /// <summary>
    /// A Register of an X.509 certificate as a file has it, in PEM or DER, whose key is for <paramref name="usage"/>,
    /// with the attributes that KMIP requires of one. Of a chain, each is registered on its own. Rust:
    /// <c>client.register_certificate</c>.
    /// </summary>
    public static RegisterCall<Task<RegisterResponse>> RegisterCertificate(this AsyncPool pool, byte[] certificate, uint usage) =>
        new(FileStarts.RegisterCertificate(certificate, usage), pool.AsyncVia<RegisterRequest, RegisterResponse, RegisterCall<Task<RegisterResponse>>>());

    private static class FileStarts
    {
        private delegate uint Read(nint list, nint found, KmipBytes data, nint error);

        internal static RegisterRequest RegisterSymmetricKey(uint algorithm, byte[] key, uint usage) =>
            Of(key, (list, found, data, error) =>
                Native.kmip_register_request_set_symmetric_key(0, list, found, algorithm, data.Data, data.Len, usage, error));

        internal static RegisterRequest RegisterPrivateKey(byte[] key, uint usage, string? passphrase)
        {
            using var arena = new MarshalArena();
            nint text = arena.WriteText(passphrase, "passphrase");
            return Of(key, (list, found, data, error) =>
                Native.kmip_register_request_set_private_key(0, list, found, data.Data, data.Len, usage, text, error));
        }

        internal static RegisterRequest RegisterPublicKey(byte[] key, uint usage) =>
            Of(key, (list, found, data, error) =>
                Native.kmip_register_request_set_public_key(0, list, found, data.Data, data.Len, usage, error));

        internal static RegisterRequest RegisterCertificate(byte[] certificate, uint usage) =>
            Of(certificate, (list, found, data, error) =>
                Native.kmip_register_request_set_certificate(0, list, found, data.Data, data.Len, usage, error));

        private static unsafe RegisterRequest Of(byte[] file, Read read)
        {
            ArgumentNullException.ThrowIfNull(file);
            using var arena = new MarshalArena();
            nint list = arena.WriteAttributes(new Attributes());
            nint found = arena.AllocPointer();
            nint error = arena.AllocPointer();
            KmipException.Check(read(list, found, arena.WriteBytes(file), error), error);
            Item made = Item.TakeNative(*(nint*)found, "the object is not a valid item");
            RegisterRequest request = ShortcutStarts.Register(made);
            request.Attributes = Attributes.FromNative(list);
            return request;
        }
    }
}
