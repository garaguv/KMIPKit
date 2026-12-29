#nullable enable

using System;
using System.Formats.Asn1;
using System.IO;
using System.Security.Cryptography;

namespace KmipKit;

/// <summary>
/// An ECDSA private key that stays in the KMS, as .NET wants one: what takes an <see cref="ECDsa"/> to sign uses it
/// without knowing KMIP.
/// </summary>
/// <remarks>
/// <para>It signs with P-256, P-384 and P-521, and SHA-256, SHA-384 or SHA-512: each is one <em>Sign</em> of the KMS with a
/// client of the pool, checked here with the public key before it is given. The signature is R and S, as
/// <see cref="ECDsa"/> has it, or the ASN.1 of <see cref="DSASignatureFormat"/> if that is asked. Verifying is done
/// here.</para>
/// <para>What needs the key itself fails with <see cref="CryptographicException"/>: exporting it, and
/// <c>CopyWithPrivateKey</c>, so <c>SslStream</c> cannot use it. docs/csharp/platform-keys.md says what works and what
/// to use then. What the KMS or the connection refuses is a <see cref="KmipException"/>.</para>
/// <para>Many threads use one at once. Disposing of it leaves the pool open.</para>
/// </remarks>
public sealed class KmipECDsa : ECDsa
{
    private readonly SigningKey _key;
    private readonly ECDsa _public;
    private bool _disposed;

    private KmipECDsa(SigningKey key, ECDsa publicKey)
    {
        _key = key;
        _public = publicKey;
        KeySizeValue = publicKey.KeySize;
        LegalKeySizesValue = [new KeySizes(KeySizeValue, KeySizeValue, 0)];
    }

    /// <summary>
    /// The pair of <paramref name="privateKey"/> and <paramref name="publicKey"/>. The public key is read with one
    /// <em>Get</em>; nothing is asked of the private one, which the first signature shows to be of the pair. Throws
    /// <see cref="KmipException"/> of kind <see cref="ErrorKind.Configuration"/> if it is not a public key of P-256,
    /// P-384 or P-521.
    /// </summary>
    /// <param name="pool">Where each signature takes a client.</param>
    /// <param name="privateKey">The <em>Unique Identifier</em> of the private key.</param>
    /// <param name="publicKey">The <em>Unique Identifier</em> of its public key.</param>
    public static KmipECDsa Read(Pool pool, Id privateKey, Id publicKey)
    {
        SigningKey key = SigningKey.Read(pool, privateKey, publicKey);
        ECDsa read = ECDsa.Create();
        try
        {
            read.ImportSubjectPublicKeyInfo(key.PublicKey, out _);
        }
        catch (CryptographicException)
        {
            read.Dispose();
            throw SigningKey.Refused("the public key is not of P-256, P-384 or P-521");
        }
        return new KmipECDsa(key, read);
    }

    /// <summary>The <em>Unique Identifier</em> of the private key, as <see cref="Read"/> was given it.</summary>
    public Id PrivateKeyId => _key.PrivateKey;

    /// <summary>The pair, for what asks the KMS: not once it is disposed of.</summary>
    private SigningKey Key
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _key;
        }
    }

    /// <summary>The signature of the message whose digest is <paramref name="hash"/>; its length says which of the three
    /// hashes it is of. The KMS is sent the digest, which some servers hash again: that fails with
    /// <see cref="ErrorKind.InvalidResponse"/>, and SignData does not.</summary>
    public override byte[] SignHash(byte[] hash)
    {
        ArgumentNullException.ThrowIfNull(hash);
        HashAlgorithmName name = hash.Length switch
        {
            32 => HashAlgorithmName.SHA256,
            48 => HashAlgorithmName.SHA384,
            64 => HashAlgorithmName.SHA512,
            _ => throw SigningKey.Refused($"a digest of {hash.Length} bytes: only SHA256, SHA384 and SHA512"),
        };
        return Fixed(Key.Sign(name, 0, digested: true, hash));
    }

    /// <summary>The signature of a message, which the KMS hashes. One of more than 1 MiB is hashed here.</summary>
    public override byte[] SignData(byte[] data, int offset, int count, HashAlgorithmName hashAlgorithm)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Fixed(Key.Sign(hashAlgorithm, 0, digested: false, new ReadOnlySpan<byte>(data, offset, count)));
    }

    /// <summary>As SignData, of what <paramref name="data"/> gives until its end.</summary>
    public override byte[] SignData(Stream data, HashAlgorithmName hashAlgorithm) =>
        Fixed(Key.Sign(hashAlgorithm, 0, data));

    /// <summary>As SignData, into <paramref name="destination"/>.</summary>
    public override bool TrySignData(ReadOnlySpan<byte> data, Span<byte> destination, HashAlgorithmName hashAlgorithm,
        out int bytesWritten) =>
        TrySignDataCore(data, destination, hashAlgorithm, DSASignatureFormat.IeeeP1363FixedFieldConcatenation, out bytesWritten);

    /// <summary>SignData with a format.</summary>
    protected override byte[] SignDataCore(ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm,
        DSASignatureFormat signatureFormat) =>
        In(signatureFormat, Key.Sign(hashAlgorithm, 0, digested: false, data));

    /// <summary>SignData of a stream with a format.</summary>
    protected override byte[] SignDataCore(Stream data, HashAlgorithmName hashAlgorithm,
        DSASignatureFormat signatureFormat) =>
        In(signatureFormat, Key.Sign(hashAlgorithm, 0, data));

    /// <summary>TrySignData with a format, and SignData into a span.</summary>
    protected override bool TrySignDataCore(ReadOnlySpan<byte> data, Span<byte> destination, HashAlgorithmName hashAlgorithm,
        DSASignatureFormat signatureFormat, out int bytesWritten)
    {
        bytesWritten = 0;
        _ = Key; // It throws if it is disposed of.
        // Before the KMS signs in vain; the size of the ASN.1 is known only after.
        if (signatureFormat != DSASignatureFormat.Rfc3279DerSequence && destination.Length < 2 * ((KeySize + 7) / 8))
        {
            return false;
        }
        byte[] signature = SignDataCore(data, hashAlgorithm, signatureFormat);
        if (!signature.AsSpan().TryCopyTo(destination))
        {
            return false;
        }
        bytesWritten = signature.Length;
        return true;
    }

    private byte[] In(DSASignatureFormat format, byte[] der) =>
        format == DSASignatureFormat.Rfc3279DerSequence ? der : Fixed(der);

    /// <summary>Whether a signature is right, which is seen here with the public key.</summary>
    public override bool VerifyHash(byte[] hash, byte[] signature) => _public.VerifyHash(hash, signature);

    /// <summary>The public key; <see cref="CryptographicException"/> for the private one.</summary>
    public override ECParameters ExportParameters(bool includePrivateParameters) =>
        includePrivateParameters ? throw SigningKey.NoMaterial() : _public.ExportParameters(false);

    /// <summary>
    /// As ExportParameters, with the curve written whole. Not on macOS, where .NET knows curves only by their names:
    /// <see cref="PlatformNotSupportedException"/>.
    /// </summary>
    public override ECParameters ExportExplicitParameters(bool includePrivateParameters) =>
        includePrivateParameters ? throw SigningKey.NoMaterial() : _public.ExportExplicitParameters(false);

    /// <summary>It is a key of the KMS, and takes no other.</summary>
    public override void ImportParameters(ECParameters parameters) => throw new NotSupportedException();

    /// <summary>It is a key of the KMS, and makes no other.</summary>
    public override void GenerateKey(ECCurve curve) => throw new NotSupportedException();

    /// <summary>R and S, each of the size of the curve, of the ASN.1 the KMS gives.</summary>
    private byte[] Fixed(byte[] der)
    {
        int size = (KeySize + 7) / 8;
        byte[] signature = new byte[2 * size];
        AsnReader numbers = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
        for (int end = size; end <= 2 * size; end += size)
        {
            // Of the size of the curve or less: the core has verified it.
            byte[] number = numbers.ReadInteger().ToByteArray(isUnsigned: true, isBigEndian: true);
            number.CopyTo(signature, end - number.Length);
        }
        return signature;
    }

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        _disposed = true;
        if (disposing)
        {
            _public.Dispose();
        }
        base.Dispose(disposing);
    }
}
