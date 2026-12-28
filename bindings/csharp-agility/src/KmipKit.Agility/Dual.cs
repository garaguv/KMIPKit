#nullable enable

using System;
using System.Collections.Generic;

namespace KmipKit.Agility;

/// <summary>
/// Data a key encrypted, and all that <i>Decrypt</i> needs: what a program keeps, whole. A field the data does not have
/// is null. The arrays are not copied.
/// </summary>
/// <param name="UniqueIdentifier">The identifier of the key, and not its name, which will lead to another.</param>
/// <param name="Data">The ciphertext.</param>
/// <param name="IvCounterNonce">Its <i>IV/Counter/Nonce</i>.</param>
/// <param name="AuthenticatedEncryptionTag">Its <i>Authenticated Encryption Tag</i>.</param>
/// <param name="AuthenticatedEncryptionAdditionalData">What was authenticated with it.</param>
/// <param name="CryptographicParameters">Those it was encrypted with; null for the key's own.</param>
public sealed unsafe record Encrypted(
    string UniqueIdentifier,
    byte[] Data,
    byte[]? IvCounterNonce = null,
    byte[]? AuthenticatedEncryptionTag = null,
    byte[]? AuthenticatedEncryptionAdditionalData = null,
    Item? CryptographicParameters = null)
{
    /// <summary>With a key that may be a reference. From 1.4.0 on.</summary>
    /// <param name="uniqueIdentifier"><see cref="Id.Of"/> or <see cref="Id.Reference"/>.</param>
    /// <param name="data">The ciphertext.</param>
    /// <param name="ivCounterNonce">Its <i>IV/Counter/Nonce</i>.</param>
    /// <param name="authenticatedEncryptionTag">Its <i>Authenticated Encryption Tag</i>.</param>
    /// <param name="authenticatedEncryptionAdditionalData">What was authenticated with it.</param>
    /// <param name="cryptographicParameters">Those it was encrypted with; null for the key's own.</param>
    public Encrypted(
        Id uniqueIdentifier,
        byte[] data,
        byte[]? ivCounterNonce = null,
        byte[]? authenticatedEncryptionTag = null,
        byte[]? authenticatedEncryptionAdditionalData = null,
        Item? cryptographicParameters = null)
        : this(
            uniqueIdentifier?.Text!,
            data,
            ivCounterNonce,
            authenticatedEncryptionTag,
            authenticatedEncryptionAdditionalData,
            cryptographicParameters)
    {
        Reference = AgilityNative.IsReference(uniqueIdentifier!);
    }

    /// <summary>
    /// Whether <see cref="UniqueIdentifier"/> is a <i>Reference</i> of KMIP 3.0, as a server that names its keys so gives it, and
    /// not an <i>Identifier</i>. From 1.4.0 on.
    /// </summary>
    public bool Reference { get; init; }

    /// <summary>The key as a request of the core takes it: the identifier, or the reference. From 1.4.0 on.</summary>
    public Id Id => Reference ? Id.Reference(UniqueIdentifier) : Id.Of(UniqueIdentifier);

    /// <summary>What <i>Encrypt</i> answered, with what an answer does not have.</summary>
    /// <param name="answer">
    /// The answer, which has to name the key with the identifier the server assigned, or a <i>Reference</i> of KMIP 3.0 to it: a
    /// <i>Name</i> will lead to another key, and is refused.
    /// </param>
    /// <param name="additionalData">
    /// The <i>Authenticated Encryption Additional Data</i> of the request, or null.
    /// </param>
    /// <param name="cryptographicParameters">Those of the request, or null.</param>
    public static Encrypted Of(
        EncryptResponse answer, byte[]? additionalData = null, Item? cryptographicParameters = null)
    {
        ArgumentNullException.ThrowIfNull(answer);
        return new Encrypted(
            Guard.Named(answer.UniqueIdentifier) ?? throw new ArgumentException("it does not name the key", nameof(answer)),
            answer.Data ?? throw new ArgumentException("it has no data", nameof(answer)),
            answer.IvCounterNonce,
            answer.AuthenticatedEncryptionTag,
            additionalData,
            cryptographicParameters);
    }

    internal static Encrypted Read(in KmipAgilityEncrypted lent) => new(
        NativeRead.Text(lent.UniqueIdentifier.Text)!,
        NativeRead.Bytes(lent.Data)!,
        NativeRead.Bytes(lent.IvCounterNonce),
        NativeRead.Bytes(lent.AuthenticatedEncryptionTag),
        NativeRead.Bytes(lent.AuthenticatedEncryptionAdditionalData),
        Steps.Parameters(lent.CryptographicParameters))
    {
        Reference = lent.UniqueIdentifier.Kind == (uint)IdKind.Reference,
    };

    internal nint Write(MarshalArena arena)
    {
        var made = (KmipAgilityEncrypted*)arena.Alloc((nuint)sizeof(KmipAgilityEncrypted));
        made->Size = (nuint)sizeof(KmipAgilityEncrypted);
        made->UniqueIdentifier = arena.WriteId(Id, nameof(UniqueIdentifier));
        made->Data = arena.WriteBytes(Data ?? throw new ArgumentNullException(nameof(Data)));
        made->IvCounterNonce = arena.WriteBytes(IvCounterNonce);
        made->AuthenticatedEncryptionTag = arena.WriteBytes(AuthenticatedEncryptionTag);
        made->AuthenticatedEncryptionAdditionalData = arena.WriteBytes(AuthenticatedEncryptionAdditionalData);
        made->CryptographicParameters = Steps.Parameters(arena, CryptographicParameters);
        return (nint)made;
    }

    /// <summary>Whether <paramref name="other"/> is the same data.</summary>
    public bool Equals(Encrypted? other) => other is not null
        && Id.Equals(other.Id)
        && Show.Same(Data, other.Data)
        && Show.Same(IvCounterNonce, other.IvCounterNonce)
        && Show.Same(AuthenticatedEncryptionTag, other.AuthenticatedEncryptionTag)
        && Show.Same(AuthenticatedEncryptionAdditionalData, other.AuthenticatedEncryptionAdditionalData)
        && Equals(CryptographicParameters, other.CryptographicParameters);

    /// <inheritdoc />
    public override int GetHashCode() => Show.Hash(UniqueIdentifier, Data, IvCounterNonce);

    /// <summary>The key, and how many bytes: never the bytes.</summary>
    public override string ToString() => $"Encrypted[{UniqueIdentifier}, <{Data.Length} bytes>]";
}

/// <summary>
/// An old key, and how the data under it was encrypted: what the program knows of it, and not what the data says
/// (<see cref="ReencryptOptions.OldKeys"/>). From 1.6.0 on.
/// </summary>
/// <param name="UniqueIdentifier"><see cref="Id.Of"/> or <see cref="Id.Reference"/>.</param>
/// <param name="CryptographicParameters">
/// Those the data under it has to say, all of them; null if it has to say none, and they are the key's own.
/// </param>
public sealed unsafe record OldKey(Id UniqueIdentifier, Item? CryptographicParameters = null)
{
    internal nint Write(MarshalArena arena)
    {
        _ = AgilityNative.IsReference(UniqueIdentifier);
        var made = (KmipAgilityOldKey*)arena.Alloc((nuint)sizeof(KmipAgilityOldKey));
        made->Size = (nuint)sizeof(KmipAgilityOldKey);
        made->UniqueIdentifier = arena.WriteId(UniqueIdentifier, nameof(UniqueIdentifier));
        made->CryptographicParameters = Steps.Parameters(arena, CryptographicParameters);
        return (nint)made;
    }
}

/// <summary>The options of <see cref="Guard.Reencrypt"/>.</summary>
public sealed record ReencryptOptions
{
    /// <summary>
    /// Whether the plaintext may come to this program and go back, if the server cannot do without it; false by default.
    /// </summary>
    public bool ThroughTheClient { get; init; }

    /// <summary>
    /// The <i>Cryptographic Parameters</i> of the new data; null for the key's own. For a mode with an IV, with
    /// <i>Random IV</i>.
    /// </summary>
    public Item? CryptographicParameters { get; init; }

    /// <summary>
    /// The old keys whose data is encrypted again, each with the parameters of its data: the key and the parameters that the
    /// data says have to be those of one of them. Null or empty, the key has to be the one in use, or one it replaced, as
    /// the server's links say, and the data has to have a tag that the server checks. From 1.6.0 on.
    /// </summary>
    public IReadOnlyList<OldKey>? OldKeys { get; init; }
}

/// <summary>One of the two keys of a <see cref="Guard.SignDual"/>: the one in use named <paramref name="Name"/>.</summary>
/// <param name="Recipe">A recipe that makes a pair.</param>
/// <param name="Name">The key's name.</param>
/// <param name="CryptographicParameters">Those to sign with; null for the key's own.</param>
public sealed unsafe record SignWith(string Recipe, string Name, Item? CryptographicParameters = null)
{
    internal nint Write(MarshalArena arena)
    {
        var made = (KmipAgilitySignWith*)arena.Alloc((nuint)sizeof(KmipAgilitySignWith));
        made->Size = (nuint)sizeof(KmipAgilitySignWith);
        made->Recipe = arena.Required(Recipe);
        made->Name = arena.Required(Name);
        made->CryptographicParameters = Steps.Parameters(arena, CryptographicParameters);
        return (nint)made;
    }
}

/// <summary>A signature, and what verifies it. The array is not copied.</summary>
/// <param name="PublicKey">The identifier of the public key of the one that signed.</param>
/// <param name="Signature">The signature.</param>
/// <param name="CryptographicParameters">
/// Those it was made with; null for the key's own. If they come with the data, trust them as little as
/// <paramref name="PublicKey"/>: somebody else may choose a weak hash.
/// </param>
public sealed unsafe record KeySignature(string PublicKey, byte[] Signature, Item? CryptographicParameters = null)
{
    /// <summary>With a public key that may be a reference. From 1.4.0 on.</summary>
    /// <param name="publicKey"><see cref="Id.Of"/> or <see cref="Id.Reference"/>.</param>
    /// <param name="signature">The signature.</param>
    /// <param name="cryptographicParameters">Those it was made with; null for the key's own.</param>
    public KeySignature(Id publicKey, byte[] signature, Item? cryptographicParameters = null)
        : this(publicKey?.Text!, signature, cryptographicParameters)
    {
        Reference = AgilityNative.IsReference(publicKey!);
    }

    /// <summary>
    /// Whether <see cref="PublicKey"/> is a <i>Reference</i> of KMIP 3.0, as a server that names its keys so gives it, and
    /// not an <i>Identifier</i>. From 1.4.0 on.
    /// </summary>
    public bool Reference { get; init; }

    /// <summary>The key as a request of the core takes it: the identifier, or the reference. From 1.4.0 on.</summary>
    public Id Id => Reference ? Id.Reference(PublicKey) : Id.Of(PublicKey);

    internal static KeySignature Read(in KmipAgilitySignature lent) => new(
        NativeRead.Text(lent.PublicKey.Text)!, NativeRead.Bytes(lent.Signature)!, Steps.Parameters(lent.CryptographicParameters))
    {
        Reference = lent.PublicKey.Kind == (uint)IdKind.Reference,
    };

    internal nint Write(MarshalArena arena)
    {
        var made = (KmipAgilitySignature*)arena.Alloc((nuint)sizeof(KmipAgilitySignature));
        made->Size = (nuint)sizeof(KmipAgilitySignature);
        made->PublicKey = arena.WriteId(Id, nameof(PublicKey));
        made->Signature = arena.WriteBytes(Signature ?? throw new ArgumentNullException(nameof(Signature)));
        made->CryptographicParameters = Steps.Parameters(arena, CryptographicParameters);
        return (nint)made;
    }

    /// <summary>Whether <paramref name="other"/> is the same signature.</summary>
    public bool Equals(KeySignature? other) => other is not null
        && Id.Equals(other.Id)
        && Show.Same(Signature, other.Signature)
        && Equals(CryptographicParameters, other.CryptographicParameters);

    /// <inheritdoc />
    public override int GetHashCode() => Show.Hash(PublicKey, Signature);

    /// <inheritdoc />
    public override string ToString() => $"KeySignature[{PublicKey}, <{Signature.Length} bytes>]";
}

/// <summary>
/// The options of <see cref="Guard.VerifyDual"/>, all false by default: both signatures are valid, of keys the policies
/// allow. What each accepts is less than two good signatures of two sound keys.
/// </summary>
public sealed record VerifyOptions
{
    /// <summary>
    /// For a verifier that does not know one of the algorithms; who can forge either can forge the whole.
    /// </summary>
    public bool OneIsEnough { get; init; }

    /// <summary>
    /// A signature counts although the policies refuse its key or its parameters today, or none is in force.
    /// </summary>
    public bool AcceptDenied { get; init; }

    /// <summary>
    /// Also if the server does not say the private key, as of a public key imported alone; then nobody says that it is
    /// <i>Compromised</i>.
    /// </summary>
    public bool WithoutPrivateKey { get; init; }
}

/// <summary>What a signature is. Only <see cref="Valid"/> is good.</summary>
public enum SignatureState
{
    /// <summary>
    /// Not known: the server did not say, no policy is in force, a key of the pair is <i>Compromised</i>; or an answer of
    /// a newer library that this package does not know.
    /// </summary>
    Unknown,

    /// <summary>The server says it is valid.</summary>
    Valid,

    /// <summary>The server says it is not.</summary>
    Invalid,

    /// <summary>The policies refuse its key or its parameters; the server was not asked.</summary>
    Denied,
}

/// <summary>What <see cref="Guard.VerifyDual"/> found of one signature.</summary>
/// <param name="State">What it is.</param>
/// <param name="Why">
/// If it is denied or unknown, why, or ""; it may have text of a server: escape its control characters before a terminal
/// sees it.
/// </param>
public sealed record SignatureCheck(SignatureState State, string Why)
{
    /// <summary>The check the library numbers <paramref name="number"/>, with its reason at <paramref name="why"/>.</summary>
    internal static SignatureCheck Of(uint number, nint why) => new(
        number switch
        {
            1 => SignatureState.Valid,
            2 => SignatureState.Invalid,
            3 => SignatureState.Denied,
            _ => SignatureState.Unknown,
        },
        NativeRead.Text(why) ?? string.Empty);
}
