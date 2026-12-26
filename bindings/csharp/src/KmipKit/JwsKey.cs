#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;

namespace KmipKit;

/// <summary>
/// The public key of a pair of the KMS that signs JSON Web Tokens (<c>kmip_jws_key</c> in C): it says the algorithm,
/// asks the KMS for the signature as JWS writes it, and is what the program publishes in its JWK Set.
/// </summary>
/// <remarks>
/// It is not a JWT library, and it goes with the one a program has: docs/csharp/jwt.md has the signer for
/// Microsoft.IdentityModel. docs/jwt.md has the change of a key, how long a JWKS may be cached and what each token
/// costs. A key does not change and is used by many threads at once; it has nothing secret and nothing to dispose of.
/// It throws <see cref="NotSupportedException"/> with a kmipkit_c older than 1.3.0.
/// </remarks>
public sealed unsafe class JwsKey
{
    private readonly nint _handle;

    private JwsKey(nint handle)
    {
        _handle = handle;
        Algorithm = NativeRead.Text(Native.kmip_jws_key_algorithm(handle))!;
        Kid = NativeRead.Text(Native.kmip_jws_key_kid(handle))!;
        Jwk = NativeRead.Text(Native.kmip_jws_key_jwk(handle))!;
    }

    ~JwsKey() => Native.kmip_jws_key_free(_handle);

    /// <summary>
    /// The key, with one <em>Get</em>. Throws <see cref="KmipException"/> of kind <see cref="ErrorKind.Configuration"/>
    /// if it is not a public key, JOSE has no algorithm for it, it is not of <paramref name="algorithm"/>, or it is an
    /// RSA key of less than 2048 bits.
    /// </summary>
    /// <param name="client">The client.</param>
    /// <param name="publicKey">The <em>Unique Identifier</em> of the public key.</param>
    /// <param name="algorithm">Null, or the one wanted of the keys that have several: of RSA, <c>RS256</c> (what null
    /// is), <c>RS384</c>, <c>RS512</c>, <c>PS256</c>, <c>PS384</c> or <c>PS512</c>; of Ed25519 and Ed448, <c>EdDSA</c>
    /// (what null is) or the name of the key. It is a setting of the program, never what a token says.</param>
    public static JwsKey Read(Client client, string publicKey, string? algorithm = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(publicKey);
        Library.Require("kmip_jws_key_read", "kmipkit_c 1.3.0");
        return client.WithHandle(handle =>
        {
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer(), error = arena.AllocPointer();
            KmipException.Check(
                Native.kmip_jws_key_read(handle, arena.WriteText(publicKey, "publicKey"),
                    arena.WriteText(algorithm, "algorithm"), outPtr, error),
                error);
            return new JwsKey(*(nint*)outPtr);
        });
    }

    /// <summary>The <c>alg</c> of the header of its tokens: <c>ES256</c>.</summary>
    public string Algorithm { get; }

    /// <summary>The <c>kid</c> of the header of its tokens and of its JWK: the thumbprint of the public key (RFC 7638,
    /// SHA-256), which does not say how the KMS names it.</summary>
    public string Kid { get; }

    /// <summary>The public key as a JSON Web Key, with <c>kid</c>, <c>alg</c> and <c>"use":"sig"</c>.</summary>
    public string Jwk { get; }

    /// <summary>
    /// The signature of a token, with one <em>Sign</em>, as JWS writes it before base64url: of ECDSA, R and S, each of
    /// the size of the curve. It is checked here with the public key before it is given: one that is not right throws
    /// <see cref="KmipException"/> of kind <see cref="ErrorKind.InvalidResponse"/> (the private key is of another pair,
    /// or the server signs in another way).
    /// </summary>
    /// <param name="client">The client, its own or one of a pool.</param>
    /// <param name="privateKey">The <em>Unique Identifier</em> of the private key of the pair.</param>
    /// <param name="signingInput">The header and the claims, each in base64url, with a <c>.</c> between them.</param>
    public byte[] Sign(Client client, string privateKey, ReadOnlySpan<byte> signingInput)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(privateKey);
        fixed (byte* i = signingInput)
        {
            nint input = (nint)i;
            int length = signingInput.Length;
            byte[] signature = client.WithHandle(handle =>
            {
                using var arena = new MarshalArena();
                nint error = arena.AllocPointer();
                KmipBuffer* buffer = arena.AllocBuffer();
                KmipException.Check(
                    Native.kmip_jws_key_sign(_handle, handle, arena.WriteText(privateKey, "privateKey"), input,
                        (nuint)length, (nint)buffer, error),
                    error);
                return Envelope.TakeBuffer(buffer, wipe: false);
            });
            GC.KeepAlive(this);
            return signature;
        }
    }

    /// <inheritdoc cref="Sign(Client, string, ReadOnlySpan{byte})"/>
    /// <exception cref="ArgumentNullException"><paramref name="signingInput"/> is null: what is missing is not empty.</exception>
    public byte[] Sign(Client client, string privateKey, byte[] signingInput)
    {
        ArgumentNullException.ThrowIfNull(signingInput);
        return Sign(client, privateKey, signingInput.AsSpan());
    }

    /// <summary>
    /// The JWK Set (RFC 7517), <c>{"keys":[...]}</c>, a program answers with at the address its verifiers read: the key
    /// that signs, the one that will and those whose tokens have not expired. The same one twice is there once. It has
    /// public keys only.
    /// </summary>
    public static string JwkSet(IEnumerable<JwsKey> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        Library.Require("kmip_jws_jwk_set", "kmipkit_c 1.3.0");
        JwsKey[] all = keys.ToArray();
        using var arena = new MarshalArena();
        nint* pointers = arena.AllocArray<nint>(all.Length);
        for (int index = 0; index < all.Length; index++)
        {
            JwsKey key = all[index] ?? throw new ArgumentNullException(nameof(keys), "a key of the set is null");
            pointers[index] = key._handle;
        }
        nint outPtr = arena.AllocPointer(), error = arena.AllocPointer();
        KmipException.Check(Native.kmip_jws_jwk_set((nint)pointers, (nuint)all.Length, outPtr, error), error);
        GC.KeepAlive(all);
        return NativeRead.OwnedText(*(nint*)outPtr)!;
    }
}
