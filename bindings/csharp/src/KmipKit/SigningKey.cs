#nullable enable

using System;
using System.IO;
using System.Security.Cryptography;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>What <see cref="KmipRsa"/>, <see cref="KmipECDsa"/> and <see cref="KmipEd25519"/> share: a pair of the KMS (<c>kmip_signing_key</c>
/// in C) and the pool that signs with it.</summary>
internal sealed unsafe class SigningKey
{
    private readonly nint _handle;

    private SigningKey(Pool pool, string privateKey, nint handle)
    {
        Pool = pool;
        PrivateKey = privateKey;
        _handle = handle;
        nuint length;
        nint der = Native.kmip_signing_key_public_key(handle, (nint)(&length));
        PublicKey = new ReadOnlySpan<byte>((void*)der, checked((int)length)).ToArray();
    }

    ~SigningKey() => Native.kmip_signing_key_free(_handle);

    internal Pool Pool { get; }

    internal string PrivateKey { get; }

    /// <summary>The public key, as a SubjectPublicKeyInfo.</summary>
    internal byte[] PublicKey { get; }

    internal static SigningKey Read(Pool pool, string privateKey, string publicKey)
    {
        ArgumentNullException.ThrowIfNull(pool);
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(publicKey);
        Library.Require("kmip_signing_key_read", "kmipkit_c 1.3.0");
        using Client client = pool.Get();
        return client.WithHandle(handle =>
        {
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer(), error = arena.AllocPointer();
            KmipException.Check(
                Native.kmip_signing_key_read(handle, arena.WriteText(privateKey, "privateKey"),
                    arena.WriteText(publicKey, "publicKey"), outPtr, error),
                error);
            return new SigningKey(pool, privateKey, *(nint*)outPtr);
        });
    }

    /// <summary>The signature of a message, or of its digest; <paramref name="padding"/> is 0 for ECDSA.</summary>
    internal byte[] Sign(HashAlgorithmName hash, uint padding, bool digested, ReadOnlySpan<byte> data) =>
        Sign(Hash(hash), padding, digested, data);

    /// <summary>The same with KMIP's number of the hash: 0 for Ed25519, which takes none.</summary>
    internal byte[] Sign(uint hashing, uint padding, bool digested, ReadOnlySpan<byte> data)
    {
        using Client client = Pool.Get();
        fixed (byte* d = data)
        {
            nint input = (nint)d;
            int length = data.Length;
            byte[] signature = client.WithHandle(handle =>
            {
                using var arena = new MarshalArena();
                nint error = arena.AllocPointer();
                KmipBuffer* buffer = arena.AllocBuffer();
                KmipException.Check(
                    Native.kmip_signing_key_sign(_handle, handle, hashing, padding, digested, input, (nuint)length,
                        (nint)buffer, error),
                    error);
                return Envelope.TakeBuffer(buffer, wipe: false);
            });
            GC.KeepAlive(this);
            return signature;
        }
    }

    /// <summary>The signature of the message a stream gives. One longer than what is sent whole is not kept: it is hashed
    /// here, as the C library does with one in memory.</summary>
    internal byte[] Sign(HashAlgorithmName hash, uint padding, Stream data)
    {
        ArgumentNullException.ThrowIfNull(data);
        Hash(hash); // Before it is read.
        const int Whole = 1 << 20;
        byte[] part = new byte[Whole + 1];
        int length = data.ReadAtLeast(part, part.Length, throwOnEndOfStream: false);
        if (length <= Whole)
        {
            return Sign(hash, padding, digested: false, part.AsSpan(0, length));
        }
        using IncrementalHash digest = IncrementalHash.CreateHash(hash);
        for (; length > 0; length = data.Read(part))
        {
            digest.AppendData(part, 0, length);
        }
        return Sign(hash, padding, digested: true, digest.GetHashAndReset());
    }

    private static uint Hash(HashAlgorithmName hash) => hash.Name switch
    {
        "SHA256" => HashingAlgorithm.Sha256,
        "SHA384" => HashingAlgorithm.Sha384,
        "SHA512" => HashingAlgorithm.Sha512,
        _ => throw Refused($"a signature with {hash.Name ?? "no hash"}: only SHA256, SHA384 and SHA512"),
    };

    internal static KmipLibraryException Refused(string what) => new(ErrorKind.Configuration, "KMIPKit: " + what);

    /// <summary>Why the parameters of the private key are not given, which is also why CopyWithPrivateKey fails.</summary>
    internal static CryptographicException NoMaterial() => new(
        "The private key stays in the KMS and cannot be exported. CopyWithPrivateKey, and so SslStream, need it: "
        + "docs/csharp/platform-keys.md says what to use then.");
}
