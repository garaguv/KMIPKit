#nullable enable

using System.Linq;
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>
/// What <see cref="Client.EncryptAesGcm(Id, byte[])"/> and <see cref="Client.EncryptChaCha20Poly1305(Id, byte[])"/> give:
/// the encrypted data and all that decrypting it needs, but the additional data if there was any. None of it is a
/// secret. To keep it, a program stores the four fields as it likes, and makes it again from them. For files, for data
/// of any size and for what another program has to open, there is <see cref="Envelope"/>, which has a format of its own.
/// From 2.0.0 on.
/// </summary>
/// <param name="key">The key it was encrypted with.</param>
/// <param name="iv">The nonce that the server made, of 12 bytes.</param>
/// <param name="data">The encrypted data, as long as the data was.</param>
/// <param name="tag">The authentication tag, of 16 bytes.</param>
public sealed class EncryptedData(Id key, byte[] iv, byte[] data, byte[] tag)
{
    /// <summary>The key it was encrypted with.</summary>
    public Id Key { get; } = key ?? throw new ArgumentNullException(nameof(key));

    /// <summary>The nonce that the server made, of 12 bytes.</summary>
    public byte[] Iv { get; } = iv ?? throw new ArgumentNullException(nameof(iv));

    /// <summary>The encrypted data, as long as the data was.</summary>
    public byte[] Data { get; } = data ?? throw new ArgumentNullException(nameof(data));

    /// <summary>The authentication tag, of 16 bytes.</summary>
    public byte[] Tag { get; } = tag ?? throw new ArgumentNullException(nameof(tag));

    /// <summary>The key, and how much data there is.</summary>
    public override string ToString() => $"EncryptedData(key {Key}, {Data.Length} bytes)";
}

/// <summary>
/// What <see cref="Client.FindByName(string)"/> found: nothing (<see cref="All"/> is empty), one object
/// (<see cref="One"/>), or several, among which the program chooses. From 2.0.0 on.
/// </summary>
/// <param name="One">The object, only if exactly one has the name. Null is not that there is none: that is an empty
/// <paramref name="All"/>.</param>
/// <param name="All">Every object that the server gave.</param>
public sealed record Found(Id? One, IReadOnlyList<Id> All);

/// <summary>
/// Whether a server is ready for post-quantum cryptography, as far as it says so
/// (<see cref="Client.PostQuantumReadiness()"/>). Null is that it is not known. From 2.0.0 on.
/// </summary>
/// <param name="Ready">All of the three that follow: false if one is not, and null if one is not known and none is
/// false.</param>
/// <param name="Connection">Whether this connection agreed on its keys with a post-quantum group: what goes through it
/// now is safe from who records it to open it later.</param>
/// <param name="Server">Whether the server says that it is quantum safe: its Quantum Safe Capability, or the profile
/// Quantum Safe Server.</param>
/// <param name="Encapsulation">Whether it can agree on a secret with ML-KEM and the like: Encapsulate and Decapsulate, of
/// KMIP 3.0.</param>
/// <param name="Explanation">The same in plain words, for people.</param>
public sealed record PostQuantumReadiness(
    bool? Ready, bool? Connection, bool? Server, bool? Encapsulation, string Explanation)
{
    /// <summary>A copy of a <c>kmip_readiness</c>.</summary>
    internal static PostQuantumReadiness Read(nint readiness)
    {
        bool? Answer(uint of) => Native.kmip_readiness_answer(readiness, of) switch
        {
            1 => true,
            2 => false,
            _ => null,
        };
        string explanation = NativeRead.Text(Native.kmip_readiness_explanation(readiness)) ?? string.Empty;
        return new PostQuantumReadiness(Answer(0), Answer(1), Answer(2), Answer(3), explanation);
    }

    /// <summary>The explanation.</summary>
    public override string ToString() => Explanation;
}

/// <summary>Shortcut for Derive Key: what <see cref="Client.DeriveAesKeyHkdf"/> returns. The attributes are of the new key. From 2.0.0 on.</summary>
public sealed class DeriveKeyCall<TResult> : NamedCall<DeriveKeyRequest, TResult, DeriveKeyCall<TResult>>
{
    internal DeriveKeyCall(DeriveKeyRequest request, Via via)
        : base(request, via, r => r.Attributes, (r, a) => r.Attributes = a) { }

    internal override DeriveKeyCall<TResult> Self() => this;

    /// <summary>
    /// Makes the new key Active, ready to use, in this one request, as <see cref="RegisterCall{TResult}.WithActive"/>.
    /// </summary>
    public DeriveKeyCall<TResult> WithActive()
    {
        EnsureAttributes().AddActive().Settled();
        return this;
    }
}

/// <summary>Shortcut for Import: what <see cref="Client.ImportWrappedKey"/> returns. The attributes are of the new key. From 2.0.0 on.</summary>
public sealed class ImportCall<TResult> : NamedCall<ImportRequest, TResult, ImportCall<TResult>>
{
    internal ImportCall(ImportRequest request, Via via)
        : base(request, via, r => r.Attributes, (r, a) => r.Attributes = a) { }

    internal override ImportCall<TResult> Self() => this;

    /// <summary>
    /// Makes the new key Active, ready to use, in this one request, as <see cref="RegisterCall{TResult}.WithActive"/>.
    /// </summary>
    public ImportCall<TResult> WithActive()
    {
        EnsureAttributes().AddActive().Settled();
        return this;
    }
}

/// <summary>
/// What a server keeps of how long and how well an object has to protect (<see cref="Client.GetProtection"/>). Null is that it
/// does not say it, unless it is in <c>Unread</c>. That it says it is not that it does something with it. From 2.0.0 on.
/// </summary>
/// <param name="Period">Protection Period, in seconds. A year of <c>WithProtection</c> has 31,557,600.</param>
/// <param name="Level">Protection Level: a <see cref="ProtectionLevel"/>.</param>
/// <param name="QuantumSafe">Quantum Safe.</param>
/// <param name="Unread">The tags of those of the three that the server gave and could not be read, since they are not of the
/// type that KMIP says. <see cref="Client.GetAttributes(Id)"/> has them as they came.</param>
public sealed record Protection(uint? Period, uint? Level, bool? QuantumSafe, IReadOnlyList<uint> Unread);

public partial class Client
{
    /// <summary>
    /// Whether the server is ready for post-quantum cryptography: what it says in Query, and what TLS agreed on for this
    /// connection. What the server does not say is not known, and the answer says so. A refusal of Query is its error.
    /// Rust: <c>client.post_quantum_readiness</c>. From 2.0.0 on.
    /// </summary>
    public unsafe PostQuantumReadiness PostQuantumReadiness() => _lock.Use(h =>
    {
        using var arena = new MarshalArena();
        nint outPtr = arena.AllocPointer();
        nint errPtr = arena.AllocPointer();
        KmipException.Check(Native.kmip_post_quantum_readiness(h, outPtr, errPtr), errPtr);
        nint readiness = *(nint*)outPtr;
        try
        {
            return KmipKit.PostQuantumReadiness.Read(readiness);
        }
        finally
        {
            Native.kmip_readiness_free(readiness);
        }
    });

    /// <summary>
    /// Encrypts data with an AES key of the server, with AES-GCM. The server makes the nonce, and the answer has all that
    /// <see cref="DecryptAesGcm"/> needs. <see cref="EncryptCall{TResult}.WithAdditionalData"/> gives data that goes with
    /// it without being encrypted, such as the number of the customer it is of: it is not kept in the answer, and is given
    /// again to decrypt. The data goes to the server, so it is of what fits in a message; and a key is for less than 2^32 of
    /// them (NIST SP 800-38D). For more, for files and for what another program opens, use <see cref="Envelope"/>. An
    /// answer without the nonce or the tag is an <see cref="ErrorKind.InvalidResponse"/>: the data could not be
    /// decrypted. Rust: <c>client.encrypt_aes_gcm</c>. From 2.0.0 on.
    /// </summary>
    public EncryptCall<EncryptedData> EncryptAesGcm(Id key, byte[] data) =>
        Encrypts(CryptographicAlgorithm.Aes, Parameters.AesGcm(true), key, data);

    /// <summary>
    /// Decrypts what <see cref="EncryptAesGcm"/> gave. If the key, the data, its nonce, its tag or the additional data
    /// (<see cref="DecryptCall{TResult}.WithAdditionalData"/>) are not the same, the server refuses, and nothing is given. A
    /// nonce that is not of 12 bytes, or a tag that is not of 16, is an <see cref="ErrorKind.InvalidRequest"/>, and nothing
    /// is sent. Rust: <c>client.decrypt_aes_gcm</c>. From 2.0.0 on.
    /// </summary>
    public DecryptCall<byte[]> DecryptAesGcm(EncryptedData encrypted) =>
        Decrypts(CryptographicAlgorithm.Aes, Parameters.AesGcm(false), encrypted);

    /// <summary>
    /// <see cref="EncryptAesGcm"/> with a ChaCha20-Poly1305 key (RFC 8439), for less than 2^32 messages too. Rust: <c>client.encrypt_chacha20_poly1305</c>. From 2.0.0 on.
    /// </summary>
    public EncryptCall<EncryptedData> EncryptChaCha20Poly1305(Id key, byte[] data) =>
        Encrypts(CryptographicAlgorithm.ChaCha20Poly1305, Parameters.Chacha20Poly1305(true), key, data);

    /// <summary>
    /// Decrypts what <see cref="EncryptChaCha20Poly1305"/> gave, as <see cref="DecryptAesGcm"/> does. Rust: <c>client.decrypt_chacha20_poly1305</c>. From 2.0.0 on.
    /// </summary>
    public DecryptCall<byte[]> DecryptChaCha20Poly1305(EncryptedData encrypted) =>
        Decrypts(CryptographicAlgorithm.ChaCha20Poly1305, Parameters.Chacha20Poly1305(false), encrypted);

    private EncryptCall<EncryptedData> Encrypts(uint algorithm, CryptographicParameters parameters, Id key, byte[] data) =>
        new(Daily.Encrypt(parameters, key, data), new(
            (request, call, _) => Daily.Encrypted(key, data)(Send(Daily.Look(request, algorithm), call)),
            (request, call) => ValidateRequest(Daily.Look(request, algorithm), call),
            (request, call) => PreviewRequest(Daily.Look(request, algorithm), call)));

    private DecryptCall<byte[]> Decrypts(uint algorithm, CryptographicParameters parameters, EncryptedData encrypted) =>
        new(Daily.Decrypt(parameters, encrypted), new(
            (request, call, _) => Daily.Decrypted(encrypted)(Send(Daily.Look(request, algorithm), call)),
            (request, call) => ValidateRequest(Daily.Look(request, algorithm), call),
            (request, call) => PreviewRequest(Daily.Look(request, algorithm), call)));

    /// <summary>
    /// Finds the object with a name: none, one or several, told apart. It looks at every type of object, on-line and
    /// archived: a certificate or a key of a pair may have the same name as a key. Rust: <c>client.find_by_name</c>. From
    /// 2.0.0 on.
    /// </summary>
    public LocateCall<Found> FindByName(string name) =>
        new(Daily.ByName(name), new(
            (request, call, _) => Daily.Found(Send(request, call)), ValidateRequest, PreviewRequest));

    /// <summary>
    /// Reads a key wrapped with another of the server: its bytes, wrapped alone. If the server gives the key in clear, or
    /// wrapped with another or another way, it is an <see cref="ErrorKind.InvalidResponse"/>, and the key is not given. With
    /// padding, if <paramref name="how"/> is not said, is what a key made with <c>CreateAesKey(256, KeyPurpose.Wrap)</c> has;
    /// a server refuses a way that the wrapping key does not say in its Cryptographic Parameters. Rust:
    /// <c>client.get_wrapped_key</c>. From 2.0.0 on.
    /// </summary>
    public GetCall<byte[]> GetWrappedKey(Id key, Id wrappingKey, WrapMode how = WrapMode.Padded) =>
        new(Daily.Wrapped(key, wrappingKey, how), new(
            (request, call, _) => Daily.WrappedKey(wrappingKey, how)(Send(request, call)), ValidateRequest, PreviewRequest));

    /// <summary>
    /// An AES key of 128, 192 or 256 bits derived with HKDF (RFC 5869) from another key or secret of the server, which has to
    /// be for Derive Key. <paramref name="info"/> says what this key is for, so that another gives another key: the purpose is not part of what is derived. The hash is a
    /// <see cref="HashingAlgorithm"/>, SHA-256 if it is null. The key does nothing
    /// until it is activated: <c>.WithActive()</c> does it in this request. The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never. Rust: <c>client.derive_aes_key_hkdf</c>. From
    /// 2.0.0 on.
    /// </summary>
    public DeriveKeyCall<DeriveKeyResponse> DeriveAesKeyHkdf(
        Id key, int length, KeyPurpose purpose, byte[]? salt = null, byte[]? info = null, uint? hash = null) =>
        new(Daily.Hkdf(key, length, purpose, salt, info, hash), SyncVia<DeriveKeyRequest, DeriveKeyResponse, DeriveKeyCall<DeriveKeyResponse>>());

    /// <summary>
    /// An AES key derived with PBKDF2 (RFC 8018) from a password that the server has as a Secret Data for Derive Key: KMIP
    /// takes an object, and not the text. The salt is of 16 bytes or more, at random, and is kept to derive the same key
    /// again. It is of 600,000 iterations and with SHA-256 if they are null. Warning: with fewer iterations a password is
    /// guessed sooner; say another number only for a key that was derived with it. Less than 1,000 are refused. The key does nothing
    /// until it is activated: <c>.WithActive()</c> does it in this request. The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// Rust: <c>client.derive_aes_key_pbkdf2</c>. From 2.0.0 on.
    /// </summary>
    public DeriveKeyCall<DeriveKeyResponse> DeriveAesKeyPbkdf2(
        Id password, int length, KeyPurpose purpose, byte[] salt, int? iterations = null, uint? hash = null) =>
        new(Daily.Pbkdf2(password, length, purpose, salt, iterations, hash), SyncVia<DeriveKeyRequest, DeriveKeyResponse, DeriveKeyCall<DeriveKeyResponse>>());

    /// <summary>
    /// Register of a symmetric key that came wrapped, alone, with another of the server: what <see cref="GetWrappedKey"/>
    /// gives, or another program. With padding, if <paramref name="how"/> it was wrapped is not said. Bytes that are
    /// not longer than the key, which may be in clear, are an <see cref="ErrorKind.Configuration"/>. The key does nothing
    /// until it is activated: <c>.WithActive()</c> does it in this request. The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// Rust: <c>client.register_wrapped_key</c>. From 2.0.0 on.
    /// </summary>
    public RegisterCall<RegisterResponse> RegisterWrappedKey(
        uint algorithm, int length, byte[] wrapped, Id wrappingKey, uint usage, WrapMode how = WrapMode.Padded) =>
        new(Daily.RegisterWrapped(algorithm, length, wrapped, wrappingKey, usage, how), SyncVia<RegisterRequest, RegisterResponse, RegisterCall<RegisterResponse>>());

    /// <summary>
    /// Import of the key of <see cref="RegisterWrappedKey"/>, with the identifier that it has to have. The server unwraps it
    /// before it stores it. The key does nothing
    /// until it is activated: <c>.WithActive()</c> does it in this request. The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never. Rust: <c>client.import_wrapped_key</c>. From
    /// 2.0.0 on.
    /// </summary>
    public ImportCall<ImportResponse> ImportWrappedKey(
        Id id, uint algorithm, int length, byte[] wrapped, Id wrappingKey, uint usage, WrapMode how = WrapMode.Padded) =>
        new(Daily.ImportWrapped(id, algorithm, length, wrapped, wrappingKey, usage, how), SyncVia<ImportRequest, ImportResponse, ImportCall<ImportResponse>>());

    /// <summary>
    /// Certify of a certificate request (CSR) that a file has in PEM or DER. Bytes that are not one are an
    /// <see cref="ErrorKind.Configuration"/>. The answer has the identifier of the certificate, which <c>Get</c> gives and
    /// <see cref="Item.ToPem"/> writes. Rust: <c>client.certify_csr</c>. From 2.0.0 on.
    /// </summary>
    public CertifyCall<CertifyResponse> CertifyCsr(byte[] csr) =>
        new(Daily.Csr(csr), SyncVia<CertifyRequest, CertifyResponse, CertifyCall<CertifyResponse>>());

    /// <summary>
    /// Register of a private key of ML-DSA or ML-KEM by its seed, of 32 bytes for ML-DSA and of 64 for ML-KEM, d and then z.
    /// One of another size, or of another algorithm, is an <see cref="ErrorKind.InvalidRequest"/>. KMIP 3.0.
    /// <para>Warning: the seed is the private key. The program erases its array.</para>
    /// The server decides whether the key may be taken out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets
    /// it out only wrapped, and <c>Item.Bool(Tag.Extractable, false)</c> never. Rust:
    /// <c>client.register_private_key_seed</c>. From 2.0.0 on.
    /// </summary>
    public RegisterCall<RegisterResponse> RegisterPrivateKeySeed(uint algorithm, byte[] seed, uint usage) =>
        new(Daily.RegisterSeed(algorithm, seed, usage), SyncVia<RegisterRequest, RegisterResponse, RegisterCall<RegisterResponse>>());

    /// <summary>
    /// Import of the key of <see cref="RegisterPrivateKeySeed"/>, with the identifier that it has to have. More servers take
    /// the Register. Rust: <c>client.import_private_key_seed</c>. From 2.0.0 on.
    /// </summary>
    public ImportCall<ImportResponse> ImportPrivateKeySeed(Id id, uint algorithm, byte[] seed, uint usage) =>
        new(Daily.ImportSeed(id, algorithm, seed, usage), SyncVia<ImportRequest, ImportResponse, ImportCall<ImportResponse>>());

    /// <summary>
    /// Takes the seed of a private key of ML-DSA or ML-KEM out of the server. Null is that the server gave the key without it.
    /// KMIP 3.0.
    /// <para>Warning: the seed is the private key: once it is out, the server protects it no more. The program erases the
    /// array.</para>
    /// Rust: <c>client.get_private_key_seed</c>. From 2.0.0 on.
    /// </summary>
    public GetCall<byte[]?> GetPrivateKeySeed(Id key) =>
        new(Daily.SeedOf(key), new(
            (request, call, _) => Daily.Seed(Send(request, call)), ValidateRequest, PreviewRequest));

    /// <summary>
    /// What the server keeps of <c>WithProtection</c>, which may be nothing: a server may make the key and drop what it was
    /// told. Rust: <c>client.get_protection</c>. From 2.0.0 on.
    /// </summary>
    public GetAttributesCall<Protection> GetProtection(Id id) =>
        new(Daily.ProtectionOf(id), new(
            (request, call, _) => Daily.Protection(Send(request, Call.Keeping(call))), ValidateRequest, PreviewRequest));
}

public partial class AsyncPool
{
    /// <summary>
    /// Whether the server is ready for post-quantum cryptography, as <see cref="Client.PostQuantumReadiness"/>, for the
    /// connection of the pool that is used. From 2.0.0 on.
    /// </summary>
    public Task<PostQuantumReadiness> PostQuantumReadinessAsync(CancellationToken cancellationToken = default) =>
        Start(PostQuantumReadiness.Read, (h, _, user, errPtr) =>
            Native.kmip_async_post_quantum_readiness(h, Upcalls.CompletionPtr, user, errPtr), cancellationToken);

    /// <summary>
    /// Encrypts data with an AES key of the server, with AES-GCM. The server makes the nonce, and the answer has all that
    /// <see cref="DecryptAesGcm"/> needs. <see cref="EncryptCall{TResult}.WithAdditionalData"/> gives data that goes with
    /// it without being encrypted, such as the number of the customer it is of: it is not kept in the answer, and is given
    /// again to decrypt. The data goes to the server, so it is of what fits in a message; and a key is for less than 2^32 of
    /// them (NIST SP 800-38D). For more, for files and for what another program opens, use <see cref="Envelope"/>. An
    /// answer without the nonce or the tag is an <see cref="ErrorKind.InvalidResponse"/>: the data could not be
    /// decrypted. Rust: <c>client.encrypt_aes_gcm</c>. From 2.0.0 on.
    /// </summary>
    public EncryptCall<Task<EncryptedData>> EncryptAesGcm(Id key, byte[] data) =>
        Encrypts(CryptographicAlgorithm.Aes, Parameters.AesGcm(true), key, data);

    /// <summary>
    /// Decrypts what <see cref="EncryptAesGcm"/> gave. If the key, the data, its nonce, its tag or the additional data
    /// (<see cref="DecryptCall{TResult}.WithAdditionalData"/>) are not the same, the server refuses, and nothing is given. A
    /// nonce that is not of 12 bytes, or a tag that is not of 16, is an <see cref="ErrorKind.InvalidRequest"/>, and nothing
    /// is sent. Rust: <c>client.decrypt_aes_gcm</c>. From 2.0.0 on.
    /// </summary>
    public DecryptCall<Task<byte[]>> DecryptAesGcm(EncryptedData encrypted) =>
        Decrypts(CryptographicAlgorithm.Aes, Parameters.AesGcm(false), encrypted);

    /// <summary>
    /// <see cref="EncryptAesGcm"/> with a ChaCha20-Poly1305 key (RFC 8439), for less than 2^32 messages too. Rust: <c>client.encrypt_chacha20_poly1305</c>. From 2.0.0 on.
    /// </summary>
    public EncryptCall<Task<EncryptedData>> EncryptChaCha20Poly1305(Id key, byte[] data) =>
        Encrypts(CryptographicAlgorithm.ChaCha20Poly1305, Parameters.Chacha20Poly1305(true), key, data);

    /// <summary>
    /// Decrypts what <see cref="EncryptChaCha20Poly1305"/> gave, as <see cref="DecryptAesGcm"/> does. Rust: <c>client.decrypt_chacha20_poly1305</c>. From 2.0.0 on.
    /// </summary>
    public DecryptCall<Task<byte[]>> DecryptChaCha20Poly1305(EncryptedData encrypted) =>
        Decrypts(CryptographicAlgorithm.ChaCha20Poly1305, Parameters.Chacha20Poly1305(false), encrypted);

    private EncryptCall<Task<EncryptedData>> Encrypts(uint algorithm, CryptographicParameters parameters, Id key, byte[] data) =>
        new(Daily.Encrypt(parameters, key, data), new(
            async (request, call, token) => Daily.Encrypted(key, data)(
                await SendAsync(Daily.Look(request, algorithm), call, token).ConfigureAwait(false)),
            (request, call) => ValidateRequest(Daily.Look(request, algorithm), call),
            (request, call) => PreviewRequest(Daily.Look(request, algorithm), call)));

    private DecryptCall<Task<byte[]>> Decrypts(uint algorithm, CryptographicParameters parameters, EncryptedData encrypted) =>
        new(Daily.Decrypt(parameters, encrypted), new(
            async (request, call, token) => Daily.Decrypted(encrypted)(
                await SendAsync(Daily.Look(request, algorithm), call, token).ConfigureAwait(false)),
            (request, call) => ValidateRequest(Daily.Look(request, algorithm), call),
            (request, call) => PreviewRequest(Daily.Look(request, algorithm), call)));

    /// <summary>
    /// Finds the object with a name: none, one or several, told apart. It looks at every type of object, on-line and
    /// archived: a certificate or a key of a pair may have the same name as a key. Rust: <c>client.find_by_name</c>. From
    /// 2.0.0 on.
    /// </summary>
    public LocateCall<Task<Found>> FindByName(string name) =>
        new(Daily.ByName(name), new(
            async (request, call, token) => Daily.Found(await SendAsync(request, call, token).ConfigureAwait(false)),
            ValidateRequest, PreviewRequest));

    /// <summary>
    /// Reads a key wrapped with another of the server: its bytes, wrapped alone. If the server gives the key in clear, or
    /// wrapped with another or another way, it is an <see cref="ErrorKind.InvalidResponse"/>, and the key is not given. With
    /// padding, if <paramref name="how"/> is not said, is what a key made with <c>CreateAesKey(256, KeyPurpose.Wrap)</c> has;
    /// a server refuses a way that the wrapping key does not say in its Cryptographic Parameters. Rust:
    /// <c>client.get_wrapped_key</c>. From 2.0.0 on.
    /// </summary>
    public GetCall<Task<byte[]>> GetWrappedKey(Id key, Id wrappingKey, WrapMode how = WrapMode.Padded) =>
        new(Daily.Wrapped(key, wrappingKey, how), new(
            async (request, call, token) => Daily.WrappedKey(wrappingKey, how)(await SendAsync(request, call, token).ConfigureAwait(false)),
            ValidateRequest, PreviewRequest));

    /// <summary>
    /// An AES key of 128, 192 or 256 bits derived with HKDF (RFC 5869) from another key or secret of the server, which has to
    /// be for Derive Key. <paramref name="info"/> says what this key is for, so that another gives another key: the purpose is not part of what is derived. The hash is a
    /// <see cref="HashingAlgorithm"/>, SHA-256 if it is null. The key does nothing
    /// until it is activated: <c>.WithActive()</c> does it in this request. The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never. Rust: <c>client.derive_aes_key_hkdf</c>. From
    /// 2.0.0 on.
    /// </summary>
    public DeriveKeyCall<Task<DeriveKeyResponse>> DeriveAesKeyHkdf(
        Id key, int length, KeyPurpose purpose, byte[]? salt = null, byte[]? info = null, uint? hash = null) =>
        new(Daily.Hkdf(key, length, purpose, salt, info, hash), AsyncVia<DeriveKeyRequest, DeriveKeyResponse, DeriveKeyCall<Task<DeriveKeyResponse>>>());

    /// <summary>
    /// An AES key derived with PBKDF2 (RFC 8018) from a password that the server has as a Secret Data for Derive Key: KMIP
    /// takes an object, and not the text. The salt is of 16 bytes or more, at random, and is kept to derive the same key
    /// again. It is of 600,000 iterations and with SHA-256 if they are null. Warning: with fewer iterations a password is
    /// guessed sooner; say another number only for a key that was derived with it. Less than 1,000 are refused. The key does nothing
    /// until it is activated: <c>.WithActive()</c> does it in this request. The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// Rust: <c>client.derive_aes_key_pbkdf2</c>. From 2.0.0 on.
    /// </summary>
    public DeriveKeyCall<Task<DeriveKeyResponse>> DeriveAesKeyPbkdf2(
        Id password, int length, KeyPurpose purpose, byte[] salt, int? iterations = null, uint? hash = null) =>
        new(Daily.Pbkdf2(password, length, purpose, salt, iterations, hash), AsyncVia<DeriveKeyRequest, DeriveKeyResponse, DeriveKeyCall<Task<DeriveKeyResponse>>>());

    /// <summary>
    /// Register of a symmetric key that came wrapped, alone, with another of the server: what <see cref="GetWrappedKey"/>
    /// gives, or another program. With padding, if <paramref name="how"/> it was wrapped is not said. Bytes that are
    /// not longer than the key, which may be in clear, are an <see cref="ErrorKind.Configuration"/>. The key does nothing
    /// until it is activated: <c>.WithActive()</c> does it in this request. The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never.
    /// Rust: <c>client.register_wrapped_key</c>. From 2.0.0 on.
    /// </summary>
    public RegisterCall<Task<RegisterResponse>> RegisterWrappedKey(
        uint algorithm, int length, byte[] wrapped, Id wrappingKey, uint usage, WrapMode how = WrapMode.Padded) =>
        new(Daily.RegisterWrapped(algorithm, length, wrapped, wrappingKey, usage, how), AsyncVia<RegisterRequest, RegisterResponse, RegisterCall<Task<RegisterResponse>>>());

    /// <summary>
    /// Import of the key of <see cref="RegisterWrappedKey"/>, with the identifier that it has to have. The server unwraps it
    /// before it stores it. The key does nothing
    /// until it is activated: <c>.WithActive()</c> does it in this request. The server decides whether the key may be taken
    /// out of it: <c>.WithAttribute(Item.Bool(Tag.Sensitive, true))</c> lets it out only wrapped, and
    /// <c>Item.Bool(Tag.Extractable, false)</c> never. Rust: <c>client.import_wrapped_key</c>. From
    /// 2.0.0 on.
    /// </summary>
    public ImportCall<Task<ImportResponse>> ImportWrappedKey(
        Id id, uint algorithm, int length, byte[] wrapped, Id wrappingKey, uint usage, WrapMode how = WrapMode.Padded) =>
        new(Daily.ImportWrapped(id, algorithm, length, wrapped, wrappingKey, usage, how), AsyncVia<ImportRequest, ImportResponse, ImportCall<Task<ImportResponse>>>());

    /// <summary>
    /// Certify of a certificate request (CSR) that a file has in PEM or DER. Bytes that are not one are an
    /// <see cref="ErrorKind.Configuration"/>. The answer has the identifier of the certificate, which <c>Get</c> gives and
    /// <see cref="Item.ToPem"/> writes. Rust: <c>client.certify_csr</c>. From 2.0.0 on.
    /// </summary>
    public CertifyCall<Task<CertifyResponse>> CertifyCsr(byte[] csr) =>
        new(Daily.Csr(csr), AsyncVia<CertifyRequest, CertifyResponse, CertifyCall<Task<CertifyResponse>>>());

    /// <summary><see cref="Client.RegisterPrivateKeySeed"/>, awaited. From 2.0.0 on.</summary>
    public RegisterCall<Task<RegisterResponse>> RegisterPrivateKeySeed(uint algorithm, byte[] seed, uint usage) =>
        new(Daily.RegisterSeed(algorithm, seed, usage), AsyncVia<RegisterRequest, RegisterResponse, RegisterCall<Task<RegisterResponse>>>());

    /// <summary><see cref="Client.ImportPrivateKeySeed"/>, awaited. From 2.0.0 on.</summary>
    public ImportCall<Task<ImportResponse>> ImportPrivateKeySeed(Id id, uint algorithm, byte[] seed, uint usage) =>
        new(Daily.ImportSeed(id, algorithm, seed, usage), AsyncVia<ImportRequest, ImportResponse, ImportCall<Task<ImportResponse>>>());

    /// <summary><see cref="Client.GetPrivateKeySeed"/>, awaited. From 2.0.0 on.</summary>
    public GetCall<Task<byte[]?>> GetPrivateKeySeed(Id key) =>
        new(Daily.SeedOf(key), new(
            async (request, call, token) => Daily.Seed(await SendAsync(request, call, token).ConfigureAwait(false)),
            ValidateRequest, PreviewRequest));

    /// <summary><see cref="Client.GetProtection"/>, awaited. From 2.0.0 on.</summary>
    public GetAttributesCall<Task<Protection>> GetProtection(Id id) =>
        new(Daily.ProtectionOf(id), new(
            async (request, call, token) => Daily.Protection(
                await SendAsync(request, Call.Keeping(call), token).ConfigureAwait(false)),
            ValidateRequest, PreviewRequest));
}

/// <summary>What these shortcuts send, and how the answer is read. The rules are of the library, for every language.</summary>
internal static unsafe class Daily
{
    private static void Check(Func<nint, uint> check)
    {
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        nint error = arena.AllocPointer();
        KmipException.Check(check(error), error);
    }

    internal static EncryptRequest Encrypt(CryptographicParameters parameters, Id key, byte[] data)
    {
        EncryptRequest request = ShortcutStarts.Encrypt(key, ShortcutStarts.Data(data));
        request.CryptographicParameters = parameters;
        return request;
    }

    internal static Func<EncryptResponse, EncryptedData> Encrypted(Id key, byte[] data)
    {
        nuint given = (nuint)data.Length;
        return answer =>
        {
            byte[] iv = answer.IvCounterNonce ?? [];
            byte[] tag = answer.AuthenticatedEncryptionTag ?? [];
            byte[] encrypted = answer.Data ?? [];
            Check(error => Native.kmip_encrypted_check(
                (nuint)iv.Length, (nuint)tag.Length, (nuint)encrypted.Length, given, error));
            return new EncryptedData(answer.UniqueIdentifier ?? key, iv, encrypted, tag);
        };
    }

    internal static DecryptRequest Decrypt(CryptographicParameters parameters, EncryptedData encrypted)
    {
        ArgumentNullException.ThrowIfNull(encrypted);
        Check(error => Native.kmip_decrypt_check((nuint)encrypted.Iv.Length, (nuint)encrypted.Tag.Length, error));
        DecryptRequest request = ShortcutStarts.Decrypt(encrypted.Key, ShortcutStarts.Data(encrypted.Data));
        request.CryptographicParameters = parameters;
        request.IvCounterNonce = encrypted.Iv;
        request.AuthenticatedEncryptionTag = encrypted.Tag;
        return request;
    }

    // What is sent is looked at last: what was said after the call too.
    internal static EncryptRequest Look(EncryptRequest sent, uint algorithm)
    {
        Look(algorithm, true, sent.CryptographicParameters,
            (sent.InitIndicator ?? sent.FinalIndicator) is not null || sent.CorrelationValue is not null,
            sent.IvCounterNonce, null);
        return sent;
    }

    internal static DecryptRequest Look(DecryptRequest sent, uint algorithm)
    {
        Look(algorithm, false, sent.CryptographicParameters,
            (sent.InitIndicator ?? sent.FinalIndicator) is not null || sent.CorrelationValue is not null,
            sent.IvCounterNonce, sent.AuthenticatedEncryptionTag);
        return sent;
    }

    private static void Look(uint algorithm, bool encrypts, Item? parameters, bool inParts, byte[]? iv, byte[]? tag)
    {
        using var arena = new MarshalArena();
        nint given = arena.WriteItem(parameters);
        Check(error => Native.kmip_aead_check(
            algorithm, encrypts, given, inParts, (nuint)(iv?.Length ?? 0), (nuint)(tag?.Length ?? 0), error));
    }

    internal static Func<DecryptResponse, byte[]> Decrypted(EncryptedData encrypted)
    {
        nuint size = (nuint)encrypted.Data.Length;
        return answer =>
        {
            byte[] data = answer.Data ?? [];
            Check(error => Native.kmip_decrypted_check((nuint)data.Length, size, error));
            return data;
        };
    }

    internal static LocateRequest ByName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return new LocateRequest
        {
            StorageStatusMask = StorageStatusMask.OnLineStorage | StorageStatusMask.ArchivalStorage,
            Attributes = new Attributes().AddName(name).Settled(),
        };
    }

    internal static Found Found(LocateResponse answer)
    {
        IReadOnlyList<Id> all = answer.UniqueIdentifiers ?? [];
        int located = answer.LocatedItems ?? 0;
        byte one = 0;
        nint said = answer.LocatedItems is null ? 0 : (nint)(&located);
        byte* place = &one;
        using var arena = new MarshalArena();
        nint error = arena.AllocPointer();
        KmipException.Check(Native.kmip_located_one((nuint)all.Count, said, (nint)place, error), error);
        return new Found(one != 0 ? all[0] : null, all);
    }

    internal static GetRequest Wrapped(Id key, Id wrappingKey, WrapMode how)
    {
        ShortcutStarts.RequireId(key);
        ShortcutStarts.RequireId(wrappingKey);
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        nint specification = arena.AllocPointer();
        nint error = arena.AllocPointer();
        KmipException.Check(
            Native.kmip_get_request_set_wrapped(
                0, specification, 0, arena.IdPointer(wrappingKey, nameof(wrappingKey)), (uint)how, error),
            error);
        return new GetRequest
        {
            UniqueIdentifier = key,
            KeyWrappingSpecification =
                Item.TakeNative(*(nint*)specification, "the Key Wrapping Specification is not a valid item"),
        };
    }

    internal static Func<GetResponse, byte[]> WrappedKey(Id wrappingKey, WrapMode how) => answer =>
    {
        using var arena = new MarshalArena();
        nint with = arena.IdPointer(wrappingKey, nameof(wrappingKey));
        return Kmip.Written(answer.Object!, (item, buffer, error) =>
            Native.kmip_object_wrapped_key(item, with, (uint)how, buffer, error));
    };

    private delegate uint Derives(nint list, nint parameters, MarshalArena arena, nint error);

    private static DeriveKeyRequest Derived(Id from, uint method, Derives derives)
    {
        ShortcutStarts.RequireId(from);
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        nint list = arena.WriteAttributes(new Attributes());
        nint parameters = arena.AllocPointer();
        nint error = arena.AllocPointer();
        KmipException.Check(derives(list, parameters, arena, error), error);
        return new DeriveKeyRequest
        {
            ObjectType = ObjectType.SymmetricKey,
            UniqueIdentifiers = [from],
            DerivationMethod = method,
            DerivationParameters =
                Item.TakeNative(*(nint*)parameters, "the Derivation Parameters are not a valid item"),
            Attributes = Attributes.FromNative(list),
        };
    }

    internal static DeriveKeyRequest Hkdf(
        Id key, int length, KeyPurpose purpose, byte[]? salt, byte[]? info, uint? hash) =>
        Derived(key, DerivationMethod.Hkdf, (list, parameters, arena, error) =>
        {
            KmipBytes salted = arena.WriteBytes(salt);
            KmipBytes about = arena.WriteBytes(info);
            return Native.kmip_derive_key_request_set_aes_hkdf(
                0, list, parameters, 0, length, (uint)purpose, salted.Data, salted.Len, about.Data, about.Len, hash ?? 0, error);
        });

    internal static DeriveKeyRequest Pbkdf2(
        Id password, int length, KeyPurpose purpose, byte[] salt, int? iterations, uint? hash)
    {
        ArgumentNullException.ThrowIfNull(salt);
        // What is not given is 0 in C, and a 0 that is given is too few.
        int rounds = iterations switch { null => 0, 0 => -1, int given => given };
        return Derived(password, DerivationMethod.Pbkdf2, (list, parameters, arena, error) =>
        {
            KmipBytes salted = arena.WriteBytes(salt);
            return Native.kmip_derive_key_request_set_aes_pbkdf2(
                0, list, parameters, 0, length, (uint)purpose, salted.Data, salted.Len, rounds, hash ?? 0, error);
        });
    }

    private delegate uint Registers(nint list, nint found, MarshalArena arena, nint error);

    private static RegisterRequest Registered(Registers registers)
    {
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        nint list = arena.WriteAttributes(new Attributes());
        nint found = arena.AllocPointer();
        nint error = arena.AllocPointer();
        KmipException.Check(registers(list, found, arena, error), error);
        RegisterRequest request =
            ShortcutStarts.Register(Item.TakeNative(*(nint*)found, "the object is not a valid item"));
        request.Attributes = Attributes.FromNative(list);
        return request;
    }

    private static ImportRequest Imported(Id id, RegisterRequest made, uint wrapType)
    {
        ShortcutStarts.RequireId(id);
        return new ImportRequest
        {
            UniqueIdentifier = id,
            ObjectType = made.ObjectType,
            KeyWrapType = wrapType,
            Attributes = made.Attributes,
            Object = made.Object,
        };
    }

    internal static RegisterRequest RegisterWrapped(
        uint algorithm, int length, byte[] wrapped, Id wrappingKey, uint usage, WrapMode how)
    {
        ArgumentNullException.ThrowIfNull(wrapped);
        ShortcutStarts.RequireId(wrappingKey);
        return Registered((list, found, arena, error) =>
        {
            KmipBytes data = arena.WriteBytes(wrapped);
            return Native.kmip_register_request_set_wrapped_key(
                0, list, found, algorithm, length, data.Data, data.Len,
                arena.IdPointer(wrappingKey, nameof(wrappingKey)), usage, (uint)how, error);
        });
    }

    // The server unwraps it before it stores it, so that it can be used there.
    internal static ImportRequest ImportWrapped(
        Id id, uint algorithm, int length, byte[] wrapped, Id wrappingKey, uint usage, WrapMode how) =>
        Imported(id, RegisterWrapped(algorithm, length, wrapped, wrappingKey, usage, how), KeyWrapType.NotWrapped);

    internal static RegisterRequest RegisterSeed(uint algorithm, byte[] seed, uint usage)
    {
        ArgumentNullException.ThrowIfNull(seed);
        return Registered((list, found, arena, error) =>
        {
            KmipBytes data = arena.WriteBytes(seed);
            return Native.kmip_register_request_set_private_key_seed(
                0, list, found, algorithm, data.Data, data.Len, usage, error);
        });
    }

    internal static ImportRequest ImportSeed(Id id, uint algorithm, byte[] seed, uint usage) =>
        Imported(id, RegisterSeed(algorithm, seed, usage), 0);

    internal static GetRequest SeedOf(Id key)
    {
        ShortcutStarts.RequireId(key);
        return new GetRequest { UniqueIdentifier = key, KeyFormatType = KeyFormatType.SeedPrivateKey };
    }

    internal static byte[]? Seed(GetResponse answer)
    {
        // A seed has 32 bytes or more: an empty one is that there is none.
        try
        {
            byte[] seed = Kmip.Written(answer.Object!, Native.kmip_object_private_key_seed);
            return seed.Length == 0 ? null : seed;
        }
        finally
        {
            // It may have the whole private key too, and the program never sees it.
            answer.Object?.Wipe();
            answer.WipeRaw();
        }
    }

    private static readonly uint[] _protection = [Tag.ProtectionPeriod, Tag.ProtectionLevel, Tag.QuantumSafe];

    internal static GetAttributesRequest ProtectionOf(Id id)
    {
        ShortcutStarts.RequireId(id);
        return new GetAttributesRequest
        {
            UniqueIdentifier = id,
            AttributeReferences = [.. _protection.Select(ShortcutStarts.AttributeReference)],
        };
    }

    internal static Protection Protection(GetAttributesResponse answer) => new(
        answer.Attributes?.First(Tag.ProtectionPeriod)?.IntervalValue,
        answer.Attributes?.First(Tag.ProtectionLevel)?.EnumerationValue,
        answer.Attributes?.First(Tag.QuantumSafe)?.BooleanValue,
        // An empty array is always the same one, so that two with nothing unread are equal.
        answer.UnreadAttributes.Select(item => item.Tag).Where(_protection.Contains).ToArray());

    internal static CertifyRequest Csr(byte[] csr)
    {
        ArgumentNullException.ThrowIfNull(csr);
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        KmipBuffer* der = arena.AllocBuffer();
        nint error = arena.AllocPointer();
        KmipBytes data = arena.WriteBytes(csr);
        KmipException.Check(
            Native.kmip_certify_request_set_csr(0, (nint)der, data.Data, data.Len, error), error);
        try
        {
            return new CertifyRequest
            {
                CertificateRequestType = CertificateRequestType.Pkcs10,
                CertificateRequestValue = NativeRead.Buffer(der),
            };
        }
        finally
        {
            Native.kmip_buffer_free((nint)der);
        }
    }
}
