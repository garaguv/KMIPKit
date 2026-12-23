#nullable enable

using System;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

/// <summary>The keys of the KMS as .NET wants one (docs/csharp/platform-keys.md), verified by .NET itself.</summary>
[Collection("signing server")] // ExamplesTest says why
public sealed class SigningKeyTest : IDisposable
{
    private static readonly HashAlgorithmName[] Hashes =
        [HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512];

    private readonly Pool _pool;

    public SigningKeyTest()
    {
        TestServer server = TestServer.Get();
        int port = int.Parse(server.Ask("signing").Split(' ')[1], CultureInfo.InvariantCulture);
        _pool = Pool.Open(server.Options().WithPort(port), 4);
    }

    public void Dispose() => _pool.Dispose();

    private (string Private, string Public) Pair(uint algorithm, int length)
    {
        using Client client = _pool.Get();
        CreateKeyPairResponse pair = client.CreateKeyPair(algorithm, length)
            .WithUsage(CryptographicUsageMask.Sign | CryptographicUsageMask.Decrypt,
                CryptographicUsageMask.Verify | CryptographicUsageMask.Encrypt).Send();
        client.Activate(pair.PrivateKeyUniqueIdentifier!).Send();
        return (pair.PrivateKeyUniqueIdentifier!.Text!, pair.PublicKeyUniqueIdentifier!.Text!);
    }

    private KmipRsa Rsa()
    {
        var pair = Pair(CryptographicAlgorithm.Rsa, 2048);
        return KmipRsa.Read(_pool, pair.Private, pair.Public);
    }

    private KmipECDsa EC(int size)
    {
        var pair = Pair(CryptographicAlgorithm.Ec, size);
        return KmipECDsa.Read(_pool, pair.Private, pair.Public);
    }

    private static byte[] Digest(HashAlgorithmName name, byte[] message)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(name);
        hash.AppendData(message);
        return hash.GetHashAndReset();
    }

    private static ErrorKind Kind(Action action) => Assert.ThrowsAny<KmipException>(action).Kind;

    [Fact]
    public void RsaSignsMessagesAndDigests()
    {
        using KmipRsa key = Rsa();
        using RSA other = RSA.Create();
        other.ImportSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfo(), out _);
        Assert.Equal(2048, key.KeySize);
        foreach (byte[] message in new[] { [], "a message"u8.ToArray(), new byte[(1 << 20) + 1] })
        {
            foreach (HashAlgorithmName hash in Hashes)
            {
                foreach (RSASignaturePadding padding in new[] { RSASignaturePadding.Pkcs1, RSASignaturePadding.Pss })
                {
                    byte[] digest = Digest(hash, message);
                    Assert.True(other.VerifyData(message, key.SignData(message, hash, padding), hash, padding));
                    Assert.True(other.VerifyData(message, key.SignData(message.AsSpan(), hash, padding), hash, padding));
                    byte[] signature = key.SignHash(digest, hash, padding);
                    Assert.True(other.VerifyHash(digest, signature, hash, padding));
                    Assert.True(key.VerifyData(message, signature, hash, padding));
                }
            }
        }
        Assert.False(key.TrySignData([1], new byte[255], HashAlgorithmName.SHA256, RSASignaturePadding.Pss, out _));
    }

    [Fact]
    public void ECDsaSignsMessagesAndDigests()
    {
        foreach (int size in new[] { 256, 384, 521 })
        {
            using KmipECDsa key = EC(size);
            using ECDsa other = ECDsa.Create();
            other.ImportSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfo(), out _);
            Assert.Equal(size, key.KeySize);
            // R and S are short once in 128 times or so.
            foreach (byte[] message in Enumerable.Range(0, 100).Select(BitConverter.GetBytes).Append(new byte[(1 << 20) + 1]))
            {
                byte[] signature = key.SignData(message, HashAlgorithmName.SHA256);
                Assert.Equal(2 * ((size + 7) / 8), signature.Length);
                Assert.True(other.VerifyData(message, signature, HashAlgorithmName.SHA256));
            }
            byte[] data = [1, 2, 3];
            foreach (HashAlgorithmName hash in Hashes)
            {
                byte[] digest = Digest(hash, data);
                Assert.True(other.VerifyHash(digest, key.SignHash(digest)));
                Assert.True(key.VerifyData(data, key.SignData(data.AsSpan(), hash), hash));
                const DSASignatureFormat Der = DSASignatureFormat.Rfc3279DerSequence;
                Assert.True(other.VerifyData(data, key.SignData(data, hash, Der), hash, Der));
                Assert.True(other.VerifyHash(digest, key.SignHash(digest, Der), Der));
            }
            Assert.False(key.TrySignData([1], new byte[10], HashAlgorithmName.SHA256, out _));
        }
    }

    [Fact]
    public void RsaDecryptsWithOaepOnly()
    {
        using KmipRsa key = Rsa();
        byte[] secret = "a data key"u8.ToArray();
        foreach (RSAEncryptionPadding padding in new[] { RSAEncryptionPadding.OaepSHA1, RSAEncryptionPadding.OaepSHA256 })
        {
            Assert.Equal(secret, key.Decrypt(key.Encrypt(secret, padding), padding));
        }
        byte[] old = key.Encrypt(secret, RSAEncryptionPadding.Pkcs1);
        Assert.Equal(ErrorKind.Configuration, Kind(() => key.Decrypt(old, RSAEncryptionPadding.Pkcs1)));
    }

    [Fact]
    public void WhatWouldNotVerifyIsRefused()
    {
        var pair = Pair(CryptographicAlgorithm.Ec, 256);
        var other = Pair(CryptographicAlgorithm.Ec, 256);
        Assert.Equal(ErrorKind.Configuration, Kind(() => KmipECDsa.Read(_pool, pair.Private, pair.Private)));
        Assert.Equal(ErrorKind.Configuration, Kind(() => KmipRsa.Read(_pool, pair.Private, pair.Public)));
        using KmipECDsa wrong = KmipECDsa.Read(_pool, other.Private, pair.Public);
        Assert.Equal(ErrorKind.InvalidResponse, Kind(() => wrong.SignData([1], HashAlgorithmName.SHA256)));
        Assert.Equal(ErrorKind.Configuration, Kind(() => wrong.SignData([1], HashAlgorithmName.SHA1)));
        Assert.Equal(ErrorKind.Configuration, Kind(() => wrong.SignHash(new byte[20])));
    }

    /// <summary>Requests and certificates, which is what works.</summary>
    [Fact]
    public void RequestsAndCertificatesAreSignedByTheKms()
    {
        using KmipECDsa ec = EC(256);
        using KmipRsa rsa = Rsa();
        var requests = new[]
        {
            new CertificateRequest("CN=web.example.com", ec, HashAlgorithmName.SHA256),
            new CertificateRequest("CN=web.example.com", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            new CertificateRequest("CN=web.example.com", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
        };
        X509SignatureGenerator authority = X509SignatureGenerator.CreateForECDsa(ec);
        foreach (CertificateRequest request in requests)
        {
            // It verifies the signature of the request.
            CertificateRequest read = CertificateRequest.LoadSigningRequest(
                request.CreateSigningRequest(), HashAlgorithmName.SHA256, signerSignaturePadding: RSASignaturePadding.Pkcs1);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            using X509Certificate2 certificate = read.Create(
                new X500DistinguishedName("CN=Example CA"), authority, now, now.AddDays(1), [1]);
            Assert.False(certificate.HasPrivateKey);
            byte[] all = certificate.RawData;
            var outer = new System.Formats.Asn1.AsnReader(all, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
            byte[] signed = outer.ReadEncodedValue().ToArray();
            outer.ReadEncodedValue();
            Assert.True(ec.VerifyData(signed, outer.ReadBitString(out _), HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence));
        }
    }

    /// <summary>What docs/csharp/platform-keys.md says that does not work: if .NET changes it, this fails.</summary>
    [Fact]
    public void DotNetDoesNotJoinTheKeyToACertificate()
    {
        using KmipECDsa ec = EC(256);
        using KmipRsa rsa = Rsa();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var name = new X500DistinguishedName("CN=localhost");
        using X509Certificate2 ofEC = new CertificateRequest("CN=localhost", ec, HashAlgorithmName.SHA256)
            .Create(name, X509SignatureGenerator.CreateForECDsa(ec), now, now.AddDays(1), [1]);
        using X509Certificate2 ofRsa =
            new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .Create(name, X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1), now, now.AddDays(1), [1]);
        foreach (Action join in new Action[] { () => ofEC.CopyWithPrivateKey(ec), () => ofRsa.CopyWithPrivateKey(rsa) })
        {
            var error = Assert.ThrowsAny<CryptographicException>(join);
            Assert.Contains("stays in the KMS", error.Message, StringComparison.Ordinal);
        }
        Assert.ThrowsAny<CryptographicException>(() => rsa.ExportPkcs8PrivateKey());
        Assert.ThrowsAny<CryptographicException>(() => ec.ExportECPrivateKey());
    }

    [Fact]
    public void ManyThreadsSignWithOneKey()
    {
        using KmipECDsa key = EC(256);
        Parallel.For(0, 40, number =>
        {
            byte[] message = BitConverter.GetBytes(number);
            Assert.True(key.VerifyData(message, key.SignData(message, HashAlgorithmName.SHA256), HashAlgorithmName.SHA256));
        });
    }
}
