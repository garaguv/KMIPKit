#nullable enable

using System;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace KmipKit;

/// <summary>
/// An Ed25519 private key that stays in the KMS. .NET has no class for such a key, so this is one of KMIPKit: it signs data
/// and, with <see cref="CreateSignatureGenerator"/>, the requests, certificates and revocation lists of .NET.
/// </summary>
/// <remarks>
/// <para>Each signature is one <em>Sign</em> of the KMS with a client of the pool, checked here with the public key before it
/// is given. What takes an <see cref="RSA"/> or an <see cref="ECDsa"/> by its type has no place for it:
/// docs/csharp/platform-keys.md says what works. For a JSON Web Token there is <see cref="JwsKey"/>. What the KMS or the
/// connection refuses is a <see cref="KmipException"/>.</para>
/// <para>Many threads use one at once, and it has nothing to dispose of. It throws <see cref="NotSupportedException"/> with
/// a kmipkit_c older than 1.3.0.</para>
/// </remarks>
public sealed class KmipEd25519
{
    private const string Oid = "1.3.101.112"; // id-Ed25519, RFC 8410

    private readonly SigningKey _key;
    private readonly byte[] _public;

    private KmipEd25519(SigningKey key, byte[] publicKey)
    {
        _key = key;
        _public = publicKey;
    }

    /// <summary>
    /// The pair of <paramref name="privateKey"/> and <paramref name="publicKey"/>. The public key is read with one
    /// <em>Get</em>; nothing is asked of the private one, which the first signature shows to be of the pair. Throws
    /// <see cref="KmipException"/> of kind <see cref="ErrorKind.Configuration"/> if it is not a public key of Ed25519.
    /// </summary>
    /// <param name="pool">Where each signature takes a client.</param>
    /// <param name="privateKey">The <em>Unique Identifier</em> of the private key.</param>
    /// <param name="publicKey">The <em>Unique Identifier</em> of its public key.</param>
    public static KmipEd25519 Read(Pool pool, string privateKey, string publicKey)
    {
        SigningKey key = SigningKey.Read(pool, privateKey, publicKey);
        // The core has read it: it is a SubjectPublicKeyInfo.
        AsnReader info = new AsnReader(key.PublicKey, AsnEncodingRules.DER).ReadSequence();
        if (info.ReadSequence().ReadObjectIdentifier() != Oid)
        {
            throw SigningKey.Refused("the public key is not of Ed25519");
        }
        return new KmipEd25519(key, info.ReadBitString(out _));
    }

    /// <summary>The <em>Unique Identifier</em> of the private key, as <see cref="Read"/> was given it.</summary>
    public string PrivateKeyId => _key.PrivateKey;

    /// <summary>The signature of a message, of 64 bytes, as RFC 8032 has it. The message is sent whole, whatever its size:
    /// Ed25519 signs no digest.</summary>
    public byte[] SignData(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return _key.Sign(0, 0, digested: false, data);
    }

    /// <summary>The public key: its 32 bytes, as RFC 8032 has them.</summary>
    public byte[] ExportPublicKey() => (byte[])_public.Clone();

    /// <summary>The public key as a SubjectPublicKeyInfo, in DER.</summary>
    public byte[] ExportSubjectPublicKeyInfo() => (byte[])_key.PublicKey.Clone();

    /// <summary>
    /// What <see cref="CertificateRequest"/> and <see cref="CertificateRevocationListBuilder"/> sign with. Its
    /// <c>PublicKey</c> is what a <see cref="CertificateRequest"/> of this key is made with, from .NET 10 on: before, it
    /// throws <see cref="NotSupportedException"/>.
    /// </summary>
    /// <remarks>Where .NET asks for a hash, give <see cref="HashAlgorithmName.SHA512"/>, the one inside Ed25519. Another is
    /// an <see cref="ArgumentException"/>.</remarks>
    public X509SignatureGenerator CreateSignatureGenerator() => new Generator(this);

    private sealed class Generator(KmipEd25519 key) : X509SignatureGenerator
    {
        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm)
        {
            Check(hashAlgorithm);
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(Oid); // And no parameters: RFC 8410, section 3.
            }
            return writer.Encode();
        }

        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm)
        {
            Check(hashAlgorithm);
            return key.SignData(data);
        }

        protected override PublicKey BuildPublicKey()
        {
            // Before .NET 10, CertificateRequest cannot write a key without parameters: "ASN1 corrupted data".
            if (Environment.Version.Major < 10)
            {
                throw new NotSupportedException(
                    "a request or a certificate of an Ed25519 key needs .NET 10 or later: docs/csharp/platform-keys.md");
            }
            return System.Security.Cryptography.X509Certificates.PublicKey.CreateFromSubjectPublicKeyInfo(
                key._key.PublicKey, out _);
        }

        private static void Check(HashAlgorithmName hashAlgorithm)
        {
            if (!string.IsNullOrEmpty(hashAlgorithm.Name) && hashAlgorithm != HashAlgorithmName.SHA512)
            {
                throw new ArgumentException(
                    $"Ed25519 hashes with SHA512, and not with {hashAlgorithm.Name}", nameof(hashAlgorithm));
            }
        }
    }
}
