#nullable enable

using System;
using System.IO;
using System.Security.Cryptography;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>
/// An RSA private key that stays in the KMS, as .NET wants one: what takes an <see cref="RSA"/> to sign or to decrypt
/// uses it without knowing KMIP.
/// </summary>
/// <remarks>
/// <para>It signs with PKCS#1 v1.5 and with PSS (whose salt is as long as the hash), with SHA-256, SHA-384 or SHA-512,
/// and decrypts with OAEP: each is one operation of the KMS with a client of the pool. A signature is checked here with
/// the public key before it is given. Encrypting and verifying are done here.</para>
/// <para>What needs the key itself fails with <see cref="CryptographicException"/>: exporting it, and
/// <c>CopyWithPrivateKey</c>, so <c>SslStream</c> cannot use it. docs/csharp/platform-keys.md says what works and what
/// to use then. What the KMS or the connection refuses is a <see cref="KmipException"/>.</para>
/// <para>Many threads use one at once. Disposing of it leaves the pool open. It throws
/// <see cref="NotSupportedException"/> with a kmipkit_c older than 1.3.0.</para>
/// </remarks>
public sealed class KmipRsa : RSA
{
    private readonly SigningKey _key;
    private readonly RSA _public;
    private bool _disposed;

    private KmipRsa(SigningKey key, RSA publicKey)
    {
        _key = key;
        _public = publicKey;
        KeySizeValue = publicKey.KeySize;
        LegalKeySizesValue = [new KeySizes(KeySizeValue, KeySizeValue, 0)];
    }

    /// <summary>
    /// The pair of <paramref name="privateKey"/> and <paramref name="publicKey"/>. The public key is read with one
    /// <em>Get</em>; nothing is asked of the private one, which the first signature shows to be of the pair. Throws
    /// <see cref="KmipException"/> of kind <see cref="ErrorKind.Configuration"/> if it is not a public key of RSA, of
    /// 2048 bits or more.
    /// </summary>
    /// <param name="pool">Where each operation takes a client.</param>
    /// <param name="privateKey">The <em>Unique Identifier</em> of the private key.</param>
    /// <param name="publicKey">The <em>Unique Identifier</em> of its public key.</param>
    public static KmipRsa Read(Pool pool, string privateKey, string publicKey)
    {
        SigningKey key = SigningKey.Read(pool, privateKey, publicKey);
        RSA read = RSA.Create();
        try
        {
            read.ImportSubjectPublicKeyInfo(key.PublicKey, out _);
        }
        catch (CryptographicException)
        {
            read.Dispose();
            throw SigningKey.Refused("the public key is not of RSA");
        }
        return new KmipRsa(key, read);
    }

    /// <summary>The <em>Unique Identifier</em> of the private key, as <see cref="Read"/> was given it.</summary>
    public string PrivateKeyId => _key.PrivateKey;

    /// <summary>The pair, for what asks the KMS: not once it is disposed of.</summary>
    private SigningKey Key
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _key;
        }
    }

    private static uint Padding(RSASignaturePadding padding)
    {
        ArgumentNullException.ThrowIfNull(padding);
        return padding.Mode == RSASignaturePaddingMode.Pss ? PaddingMethod.Pss : PaddingMethod.Pkcs1V1_5;
    }

    /// <summary>The signature of the message whose digest is <paramref name="hash"/>. The KMS is sent the digest, which
    /// some servers hash again: that fails with <see cref="ErrorKind.InvalidResponse"/>, and SignData does not.</summary>
    public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
    {
        ArgumentNullException.ThrowIfNull(hash);
        return Key.Sign(hashAlgorithm, Padding(padding), digested: true, hash);
    }

    /// <summary>The signature of a message, which the KMS hashes. One of more than 1 MiB is hashed here.</summary>
    public override byte[] SignData(byte[] data, int offset, int count, HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Key.Sign(hashAlgorithm, Padding(padding), digested: false, new ReadOnlySpan<byte>(data, offset, count));
    }

    /// <summary>As SignData, of what <paramref name="data"/> gives until its end.</summary>
    public override byte[] SignData(Stream data, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding) =>
        Key.Sign(hashAlgorithm, Padding(padding), data);

    /// <summary>As SignData, into <paramref name="destination"/>.</summary>
    public override bool TrySignData(ReadOnlySpan<byte> data, Span<byte> destination, HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding, out int bytesWritten)
    {
        bytesWritten = 0;
        SigningKey key = Key;
        uint method = Padding(padding);
        // Before the KMS signs in vain.
        if (destination.Length < (KeySize + 7) / 8)
        {
            return false;
        }
        byte[] signature = key.Sign(hashAlgorithm, method, digested: false, data);
        signature.CopyTo(destination);
        bytesWritten = signature.Length;
        return true;
    }

    /// <summary>Whether a signature is right, which is seen here with the public key.</summary>
    public override bool VerifyHash(byte[] hash, byte[] signature, HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding) => _public.VerifyHash(hash, signature, hashAlgorithm, padding);

    /// <summary>Encrypts here, with the public key.</summary>
    public override byte[] Encrypt(byte[] data, RSAEncryptionPadding padding) => _public.Encrypt(data, padding);

    /// <summary>
    /// Decrypts with one <em>Decrypt</em> of the KMS, only with OAEP. The private key must have that in its
    /// <em>Cryptographic Usage Mask</em>. PKCS#1 v1.5 fails with <see cref="ErrorKind.Configuration"/>: who can see
    /// whether it failed can find what others encrypted. .NET's padding has one hash for both; for another in the mask,
    /// <see cref="DecryptOaep"/>.
    /// </summary>
    public override byte[] Decrypt(byte[] data, RSAEncryptionPadding padding)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(padding);
        if (padding.Mode != RSAEncryptionPaddingMode.Oaep)
        {
            throw SigningKey.Refused("only RSA-OAEP decrypts");
        }
        return DecryptOaep(data, padding.OaepHashAlgorithm, padding.OaepHashAlgorithm);
    }

    /// <summary>
    /// As Decrypt, of what was encrypted with OAEP and <paramref name="hash"/>, and another hash,
    /// <paramref name="maskHash"/>, in its mask (MGF1): what Java does with <c>OAEPWithSHA-256AndMGF1Padding</c>, whose
    /// mask has SHA-1. Each is SHA1, SHA256, SHA384 or SHA512.
    /// </summary>
    public byte[] DecryptOaep(byte[] data, HashAlgorithmName hash, HashAlgorithmName maskHash)
    {
        ArgumentNullException.ThrowIfNull(data);
        static uint Number(HashAlgorithmName name) => name.Name switch
        {
            "SHA1" => HashingAlgorithm.Sha1,
            "SHA256" => HashingAlgorithm.Sha256,
            "SHA384" => HashingAlgorithm.Sha384,
            "SHA512" => HashingAlgorithm.Sha512,
            _ => throw SigningKey.Refused("RSA-OAEP with another hash than SHA1, SHA256, SHA384 and SHA512"),
        };
        uint hashing = Number(hash), mask = Number(maskHash);
        using Client client = Key.Pool.Get();
        return PlaintextOf(client.Decrypt(new DecryptRequest()
            .WithUniqueIdentifier(_key.PrivateKey)
            .WithCryptographicParameters(new CryptographicParameters
            {
                PaddingMethod = PaddingMethod.Oaep,
                HashingAlgorithm = hashing,
                CryptographicAlgorithm = CryptographicAlgorithm.Rsa,
                MaskGenerator = MaskGenerator.Mgf1,
                MaskGeneratorHashingAlgorithm = mask,
            }.ToItem())
            .WithData(data)));
    }

    /// <summary>As Decrypt, into <paramref name="destination"/>: the copy made on the way is erased.</summary>
    public override bool TryDecrypt(ReadOnlySpan<byte> data, Span<byte> destination, RSAEncryptionPadding padding,
        out int bytesWritten)
    {
        byte[] plaintext = Decrypt(data.ToArray(), padding);
        try
        {
            bytesWritten = 0;
            if (plaintext.Length > destination.Length)
            {
                return false;
            }
            plaintext.CopyTo(destination);
            bytesWritten = plaintext.Length;
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>The plaintext of an answer, whose message as it arrived has it too and is erased: the program never
    /// sees it.</summary>
    internal static byte[] PlaintextOf(DecryptResponse response)
    {
        response.WipeRaw();
        return response.Data
            ?? throw new KmipLibraryException(ErrorKind.InvalidResponse, "KMIPKit: the answer to Decrypt has no Data");
    }

    /// <summary>The public key; <see cref="CryptographicException"/> for the private one.</summary>
    public override RSAParameters ExportParameters(bool includePrivateParameters) =>
        includePrivateParameters ? throw SigningKey.NoMaterial() : _public.ExportParameters(false);

    /// <summary>It is a key of the KMS, and takes no other.</summary>
    public override void ImportParameters(RSAParameters parameters) => throw new NotSupportedException();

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
