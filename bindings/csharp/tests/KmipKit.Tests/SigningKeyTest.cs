#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using KmipKit.Spec;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Xunit;

namespace KmipKit.Tests;

/// <summary>The keys of the KMS as .NET wants one (docs/csharp/platform-keys.md), verified by .NET itself; those of
/// Ed25519, which it does not have, by BouncyCastle.</summary>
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
        using Client client = _pool.Acquire();
        CreateKeyPairResponse pair = client.CreateKeyPair(algorithm, length)
            .WithUsage(CryptographicUsageMask.Sign | CryptographicUsageMask.Decrypt,
                CryptographicUsageMask.Verify | CryptographicUsageMask.Encrypt).Send();
        client.Activate(pair.PrivateKeyUniqueIdentifier!).Send();
        return (pair.PrivateKeyUniqueIdentifier!.Text!, pair.PublicKeyUniqueIdentifier!.Text!);
    }

    private KmipRsa Rsa()
    {
        var pair = Pair(CryptographicAlgorithm.Rsa, 2048);
        KmipRsa key = KmipRsa.Read(_pool, pair.Private, pair.Public);
        Assert.Equal(pair.Private, key.PrivateKeyId);
        return key;
    }

    private KmipECDsa EC(int size)
    {
        var pair = Pair(CryptographicAlgorithm.Ec, size);
        KmipECDsa key = KmipECDsa.Read(_pool, pair.Private, pair.Public);
        Assert.Equal(pair.Private, key.PrivateKeyId);
        return key;
    }

    private KmipEd25519 Ed25519(out string publicKey)
    {
        using Client client = _pool.Acquire();
        CreateKeyPairResponse pair = client.CreateKeyPair(new CreateKeyPairRequest()
            .WithCommonAttributes(new Attributes()
                .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Ed25519))
            .WithPrivateKeyAttributes(new Attributes().AddUsage(CryptographicUsageMask.Sign))
            .WithPublicKeyAttributes(new Attributes().AddUsage(CryptographicUsageMask.Verify)));
        client.Activate(pair.PrivateKeyUniqueIdentifier!).Send();
        publicKey = pair.PublicKeyUniqueIdentifier!.Text!;
        KmipEd25519 key = KmipEd25519.Read(_pool, pair.PrivateKeyUniqueIdentifier!.Text!, publicKey);
        Assert.Equal(pair.PrivateKeyUniqueIdentifier!.Text!, key.PrivateKeyId);
        return key;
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
        Assert.Throws<NotSupportedException>(() => key.ImportParameters(other.ExportParameters(false)));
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
            // It is a key of the KMS: it takes no other, makes no other, and gives only its public part.
            Assert.Throws<NotSupportedException>(() => key.ImportParameters(other.ExportParameters(false)));
            Assert.Throws<NotSupportedException>(() => key.GenerateKey(ECCurve.NamedCurves.nistP256));
            Assert.Throws<CryptographicException>(() => key.ExportExplicitParameters(true));
            if (OperatingSystem.IsMacOS())
            {
                Assert.Throws<PlatformNotSupportedException>(() => key.ExportExplicitParameters(false));
            }
            else
            {
                Assert.Equal(other.ExportParameters(false).Q.X, key.ExportExplicitParameters(false).Q.X);
            }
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

    /// <summary>Some servers hash a digest again: every way .NET has to sign a message sends the message.</summary>
    [Fact]
    public void EverySignDataSendsTheMessage()
    {
        var ofEC = Pair(CryptographicAlgorithm.Ec, 256);
        var ofRsa = Pair(CryptographicAlgorithm.Rsa, 2048);
        var sent = new ConcurrentQueue<string>();
        TestServer server = TestServer.Get();
        int port = int.Parse(server.Ask("signing").Split(' ')[1], CultureInfo.InvariantCulture);
        using Pool pool = Pool.Open(
            server.Options().WithPort(port).WithTrace(each =>
            {
                if (each.Kind == EventKind.Request)
                {
                    sent.Enqueue(each.Text!);
                }
            }), 1);
        using KmipECDsa ec = KmipECDsa.Read(pool, ofEC.Private, ofEC.Public);
        using KmipRsa rsa = KmipRsa.Read(pool, ofRsa.Private, ofRsa.Public);
        HashAlgorithmName hash = HashAlgorithmName.SHA256;
        byte[] data = [1, 2, 3];
        byte[] into = new byte[256];
        byte[] Written(int length) => into[..length];
        byte[] Tried(bool done, int length) => done ? into[..length] : [];
        RSASignaturePadding pss = RSASignaturePadding.Pss;
        var ways = new List<(string Way, Func<byte[]> Sign, Func<byte[], byte[], bool> Verify)>();
        foreach (DSASignatureFormat format in Enum.GetValues<DSASignatureFormat>())
        {
            bool Verify(byte[] message, byte[] signature) => ec.VerifyData(message, signature, hash, format);
            ways.Add(($"bytes, {format}", () => ec.SignData(data, hash, format), Verify));
            ways.Add(($"part, {format}", () => ec.SignData(data, 0, 3, hash, format), Verify));
            ways.Add(($"span, {format}", () => ec.SignData(data.AsSpan(), hash, format), Verify));
            ways.Add(($"into, {format}", () => Written(ec.SignData(data, into, hash, format)), Verify));
            ways.Add(($"try, {format}", () => Tried(ec.TrySignData(data, into, hash, format, out int n), n), Verify));
            ways.Add(($"stream, {format}", () => ec.SignData(new MemoryStream(data), hash, format), Verify));
        }
        bool OfEC(byte[] message, byte[] signature) => ec.VerifyData(message, signature, hash);
        ways.Add(("bytes", () => ec.SignData(data, hash), OfEC));
        ways.Add(("span", () => ec.SignData(data.AsSpan(), hash), OfEC));
        ways.Add(("into", () => Written(ec.SignData(data, into, hash)), OfEC));
        ways.Add(("try", () => Tried(ec.TrySignData(data, into, hash, out int n), n), OfEC));
        ways.Add(("stream", () => ec.SignData(new MemoryStream(data), hash), OfEC));
        bool OfRsa(byte[] message, byte[] signature) => rsa.VerifyData(message, signature, hash, pss);
        ways.Add(("RSA, bytes", () => rsa.SignData(data, hash, pss), OfRsa));
        ways.Add(("RSA, part", () => rsa.SignData(data, 0, 3, hash, pss), OfRsa));
        ways.Add(("RSA, span", () => rsa.SignData(data.AsSpan(), hash, pss), OfRsa));
        ways.Add(("RSA, into", () => Written(rsa.SignData(data, into, hash, pss)), OfRsa));
        ways.Add(("RSA, try", () => Tried(rsa.TrySignData(data, into, hash, pss, out int n), n), OfRsa));
        ways.Add(("RSA, stream", () => rsa.SignData(new MemoryStream(data), hash, pss), OfRsa));

        var digests = new List<string>();
        foreach ((string way, Func<byte[]> sign, Func<byte[], byte[], bool> verify) in ways)
        {
            sent.Clear();
            Assert.True(verify(data, sign()), way);
            string request = Assert.Single(sent);
            if (request.Contains("DigestedData", StringComparison.Ordinal))
            {
                digests.Add(way);
            }
        }
        Assert.Empty(digests);
        sent.Clear();
        ec.SignHash(Digest(hash, data));
        Assert.Contains("DigestedData", Assert.Single(sent), StringComparison.Ordinal);
        Assert.False(ec.TrySignData(data, new byte[63], hash, DSASignatureFormat.Rfc3279DerSequence, out _));
    }

    /// <summary>A stream of more than 1 MiB is not kept: its digest is sent.</summary>
    [Fact]
    public void ALongStreamIsSigned()
    {
        using KmipECDsa ec = EC(256);
        using KmipRsa rsa = Rsa();
        foreach (int size in new[] { 0, 1 << 20, (1 << 20) + 1, 3 << 20 })
        {
            byte[] data = new byte[size];
            Assert.True(ec.VerifyData(data, ec.SignData(new MemoryStream(data), HashAlgorithmName.SHA384), HashAlgorithmName.SHA384));
            Assert.True(rsa.VerifyData(data, rsa.SignData(new MemoryStream(data), HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1),
                HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1));
        }
        Assert.Equal(ErrorKind.Configuration, Kind(() => ec.SignData(new MemoryStream(), HashAlgorithmName.SHA1)));
    }

    [Fact]
    public void RsaDecryptsWithOaepOnly()
    {
        using KmipRsa key = Rsa();
        byte[] secret = "a data key"u8.ToArray();
        foreach (RSAEncryptionPadding padding in new[] { RSAEncryptionPadding.OaepSHA1, RSAEncryptionPadding.OaepSHA256 })
        {
            Assert.Equal(secret, key.Decrypt(key.Encrypt(secret, padding), padding));
            // Into what the caller gives, if it fits.
            byte[] sealedSecret = key.Encrypt(secret, padding), into = new byte[secret.Length];
            Assert.True(key.TryDecrypt(sealedSecret, into, padding, out int written));
            Assert.Equal(secret, into[..written]);
            Assert.False(key.TryDecrypt(sealedSecret, new byte[secret.Length - 1], padding, out written));
            Assert.Equal(0, written);
        }
        // The message the plaintext came in is not left behind.
        using (Client client = _pool.Acquire())
        {
            Id id = client.CreateAesKey(256)
                .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt).Send().UniqueIdentifier!;
            client.Activate(id).Send();
            EncryptResponse sealedData = client.Encrypt(id, secret)
                .With(r => r.IvCounterNonce = new byte[12]).Send();
            DecryptResponse answer = client.Decrypt(id, sealedData.Data!)
                .With(r => (r.IvCounterNonce, r.AuthenticatedEncryptionTag) =
                    (sealedData.IvCounterNonce, sealedData.AuthenticatedEncryptionTag)).Send();
            Assert.Contains(answer.RawTtlv!, one => one != 0);
            Assert.Equal(secret, KmipRsa.PlaintextOf(answer));
            Assert.DoesNotContain(answer.RawTtlv!, one => one != 0);
        }
        byte[] old = key.Encrypt(secret, RSAEncryptionPadding.Pkcs1);
        Assert.Equal(ErrorKind.Configuration, Kind(() => key.Decrypt(old, RSAEncryptionPadding.Pkcs1)));
    }

    [Fact]
    public void RsaDecryptsWithAnotherHashInTheMask()
    {
        using KmipRsa key = Rsa();
        byte[] secret = "a data key"u8.ToArray();
        HashAlgorithmName sha1 = HashAlgorithmName.SHA1, sha256 = HashAlgorithmName.SHA256;
        // .NET does not encrypt with two hashes.
        RSAParameters of = key.ExportParameters(false);
        var oaep = new OaepEncoding(new RsaEngine(), new Sha256Digest(), new Sha1Digest(), null);
        oaep.Init(true, new RsaKeyParameters(false, new BigInteger(1, of.Modulus), new BigInteger(1, of.Exponent)));
        byte[] mixed = oaep.ProcessBlock(secret, 0, secret.Length);
        Assert.Equal(secret, key.DecryptOaep(mixed, sha256, sha1));
        Assert.ThrowsAny<KmipException>(() => key.DecryptOaep(mixed, sha256, sha256));
        Assert.Equal(ErrorKind.Configuration, Kind(() => key.DecryptOaep(mixed, sha256, HashAlgorithmName.MD5)));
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

    /// <summary>As every RSA and ECDsa of .NET, which the KMS is not asked for then.</summary>
    [Fact]
    public void WhatIsDisposedOfDoesNotSignAndNoDataIsNotEmptyData()
    {
        KmipRsa rsa = Rsa();
        KmipECDsa ec = EC(256);
        HashAlgorithmName hash = HashAlgorithmName.SHA256;
        RSASignaturePadding pss = RSASignaturePadding.Pss;
        Assert.Throws<ArgumentNullException>(() => rsa.SignData(null!, 0, 0, hash, pss));
        Assert.Throws<ArgumentNullException>(() => ec.SignData(null!, 0, 0, hash));
        Assert.Throws<ArgumentNullException>(() => rsa.TrySignData([1], [], hash, null!, out _));
        byte[] sealedKey = rsa.Encrypt([1], RSAEncryptionPadding.OaepSHA256);
        rsa.Dispose();
        ec.Dispose();
        byte[] into = new byte[256];
        foreach (Action use in new Action[]
        {
            () => rsa.SignHash(new byte[32], hash, pss),
            () => rsa.SignData([1], hash, pss),
            () => rsa.SignData(new MemoryStream([1]), hash, pss),
            () => rsa.TrySignData([1], into, hash, pss, out _),
            () => rsa.TrySignData([1], [], hash, pss, out _),
            () => rsa.Decrypt(sealedKey, RSAEncryptionPadding.OaepSHA256),
            () => ec.SignHash(new byte[32]),
            () => ec.SignData([1], hash),
            () => ec.SignData(new MemoryStream([1]), hash),
            () => ec.SignData([1], hash, DSASignatureFormat.Rfc3279DerSequence),
            () => ec.TrySignData([1], into, hash, out _),
            () => ec.TrySignData([1], [], hash, out _),
        })
        {
            Assert.Throws<ObjectDisposedException>(use);
        }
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

    [Fact]
    public void Ed25519SignsMessages()
    {
        KmipEd25519 key = Ed25519(out _);
        foreach (byte[] message in new[] { [], "a message"u8.ToArray(), new byte[(1 << 20) + 1] })
        {
            byte[] signature = key.SignData(message);
            Assert.Equal(64, signature.Length);
            var other = new Ed25519Signer();
            other.Init(false, new Ed25519PublicKeyParameters(key.ExportPublicKey()));
            other.BlockUpdate(message, 0, message.Length);
            Assert.True(other.VerifySignature(signature));
        }
        Assert.Throws<ArgumentNullException>(() => key.SignData(null!));
    }

    /// <summary>Those of its own key, from .NET 10 on: CI runs these tests with it too.</summary>
    [Fact]
    public void Ed25519SignsRequestsCertificatesAndRevocationLists()
    {
        KmipEd25519 key = Ed25519(out _);
        var expected = new Ed25519PublicKeyParameters(key.ExportPublicKey());
        Assert.Equal(expected,
            Org.BouncyCastle.Security.PublicKeyFactory.CreateKey(key.ExportSubjectPublicKeyInfo()));
        X509SignatureGenerator generator = key.CreateSignatureGenerator();
        var name = new X500DistinguishedName("CN=Example CA");
        HashAlgorithmName hash = HashAlgorithmName.SHA512;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        Org.BouncyCastle.X509.X509Certificate Issue(CertificateRequest request)
        {
            using X509Certificate2 certificate = request.Create(name, generator, now, now.AddDays(1), [1]);
            var read = new Org.BouncyCastle.X509.X509Certificate(certificate.RawData);
            read.Verify(expected); // It throws if the signature is not right.
            return read;
        }
        using KmipECDsa web = EC(256);
        Issue(new CertificateRequest("CN=web.example.com", web, hash));

        if (Environment.Version.Major < 10)
        {
            Assert.Throws<NotSupportedException>(() => generator.PublicKey);
        }
        else
        {
            var own = new CertificateRequest(name, generator.PublicKey, hash);
            var pkcs10 = new Org.BouncyCastle.Pkcs.Pkcs10CertificationRequest(own.CreateSigningRequest(generator));
            Assert.True(pkcs10.Verify());
            Assert.Equal(expected, pkcs10.GetPublicKey());
            Assert.Equal(expected, Issue(own).GetPublicKey());
        }

        var revoked = new CertificateRevocationListBuilder();
        revoked.AddEntry([2]);
        byte[] list = revoked.Build(name, generator, 1, now.AddDays(1), hash,
            X509AuthorityKeyIdentifierExtension.CreateFromIssuerNameAndSerialNumber(name, [1]));
        new Org.BouncyCastle.X509.X509Crl(list).Verify(expected);
    }

    /// <summary>And nothing is sent to sign, but for a key of another pair.</summary>
    [Fact]
    public void WhatIsNotOfEd25519IsRefused()
    {
        KmipEd25519 key = Ed25519(out string publicKey);
        var other = Pair(CryptographicAlgorithm.Ec, 256);
        Assert.Equal(ErrorKind.Configuration, Kind(() => KmipEd25519.Read(_pool, other.Private, other.Public)));
        Assert.Equal(ErrorKind.Configuration, Kind(() => KmipECDsa.Read(_pool, key.PrivateKeyId, publicKey)));
        KmipEd25519 wrong = KmipEd25519.Read(_pool, Ed25519(out _).PrivateKeyId, publicKey);
        Assert.Equal(ErrorKind.InvalidResponse, Kind(() => wrong.SignData([1])));
        X509SignatureGenerator generator = key.CreateSignatureGenerator();
        Assert.Throws<ArgumentException>(() => generator.SignData([1], HashAlgorithmName.SHA256));
        Assert.Throws<ArgumentException>(() => generator.GetSignatureAlgorithmIdentifier(HashAlgorithmName.SHA384));
        Assert.Equal(64, generator.SignData([1], default).Length);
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
