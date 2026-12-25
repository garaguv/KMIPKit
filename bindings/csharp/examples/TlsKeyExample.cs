#nullable enable

using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
using KmipKit.Spec;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using Bc = Org.BouncyCastle.Tls;

namespace KmipKit.Examples;

/// <summary>
/// A TLS server whose private key never leaves the KMS: the TLS of Bouncy Castle asks <see cref="KmsSigner"/> for the
/// signature of each handshake, and the KMS makes it.
/// </summary>
/// <remarks>
/// <c>KmsSigner</c> and <c>Server</c> are what a program needs, to copy. <c>SslStream</c>, Kestrel and
/// <c>HttpClient</c> cannot do it: they take a key of the system only (docs/csharp/platform-keys.md). The client that
/// connects here is an <c>SslStream</c>, and knows nothing of the KMS. It needs the package BouncyCastle.Cryptography.
/// </remarks>
internal static class TlsKeyExample
{
    internal static int Run() => Common.Run(client =>
    {
        // A real program has the identifiers of its key in its settings.
        CreateKeyPairResponse pair = client.CreateKeyPair(CryptographicAlgorithm.Ec, 256)
            .WithAttribute(Structures.CryptographicDomainParameters(RecommendedCurve.P256))
            .WithUsage(CryptographicUsageMask.Sign, CryptographicUsageMask.Verify).Send();
        try
        {
            client.Activate(pair.PrivateKeyUniqueIdentifier!).Send();
            using var pool = Pool.Open(Common.Options(), 4);
            using KmipECDsa key = KmipECDsa.Read(pool, pair.PrivateKeyUniqueIdentifier!.Text!,
                pair.PublicKeyUniqueIdentifier!.Text!);
            Example(key);
        }
        finally
        {
            Common.Remove(client, pair.PrivateKeyUniqueIdentifier);
            Common.Remove(client, pair.PublicKeyUniqueIdentifier);
        }
    });

    /// <summary>
    /// The key as the TLS of Bouncy Castle wants one. A handshake gives it the whole message, so the KMS hashes it:
    /// one <em>Sign</em> for each handshake, with a client of the pool of the key.
    /// </summary>
    private sealed class KmsSigner(KmipECDsa key, Bc.Certificate certificate) : Bc.TlsCredentialedSigner
    {
        public Bc.Certificate Certificate => certificate;

        // ecdsa_secp256r1_sha256: what a P-256 key signs a handshake with, in TLS 1.3 and in 1.2.
        public Bc.SignatureAndHashAlgorithm SignatureAndHashAlgorithm =>
            Bc.SignatureAndHashAlgorithm.GetInstance(Bc.HashAlgorithm.sha256, Bc.SignatureAlgorithm.ecdsa);

        public TlsStreamSigner GetStreamSigner() => new Message(key);

        // Never called: the message is asked for above.
        public byte[] GenerateRawSignature(byte[] hash) => throw new Bc.TlsFatalAlert(Bc.AlertDescription.internal_error);
    }

    /// <summary>What a handshake has to sign, and its signature in DER, as TLS wants it.</summary>
    private sealed class Message(KmipECDsa key) : TlsStreamSigner
    {
        private readonly MemoryStream _message = new();

        public Stream Stream => _message;

        // If the KMS refuses, the peer sees a failed handshake, and this program why.
        public byte[] GetSignature() =>
            key.SignData(_message.ToArray(), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
    }

    /// <summary>A server of TLS 1.3 and 1.2 with that key.</summary>
    private sealed class Server(TlsCrypto crypto, KmipECDsa key, byte[] certificate) : Bc.DefaultTlsServer(crypto)
    {
        // Those of TLS 1.3, and those of 1.2 whose handshake an EC key signs.
        protected override int[] GetSupportedCipherSuites() => Bc.TlsUtilities.GetSupportedCipherSuites(Crypto,
        [
            Bc.CipherSuite.TLS_AES_256_GCM_SHA384,
            Bc.CipherSuite.TLS_AES_128_GCM_SHA256,
            Bc.CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            Bc.CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ]);

        public override Bc.TlsCredentials GetCredentials()
        {
            TlsCertificate own = Crypto.CreateCertificate(certificate);
            Bc.Certificate chain = Bc.TlsUtilities.IsTlsV13(m_context)
                ? new Bc.Certificate(Bc.TlsUtilities.EmptyBytes, [new Bc.CertificateEntry(own, null)])
                : new Bc.Certificate([own]);
            return new KmsSigner(key, chain);
        }
    }

    private static void Example(KmipECDsa key)
    {
        using X509Certificate2 certificate = CertificateOf(key);
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            Task server = Task.Run(() => Serve(listener, key, certificate.RawData));
            (string version, string answer) = Ask(((IPEndPoint)listener.LocalEndpoint).Port, certificate);
            server.GetAwaiter().GetResult();
            Console.WriteLine($"{version}, and the server says: {answer}");
        }
        finally
        {
            listener.Stop();
        }
    }

    /// <summary>The server: it answers one connection.</summary>
    private static void Serve(TcpListener listener, KmipECDsa key, byte[] certificate)
    {
        using TcpClient connection = listener.AcceptTcpClient();
        var protocol = new Bc.TlsServerProtocol(connection.GetStream());
        protocol.Accept(new Server(new BcTlsCrypto(new SecureRandom()), key, certificate));
        protocol.Stream.Write("hello, signed by the KMS"u8);
        protocol.Close();
    }

    /// <summary>A client that trusts the certificate, and what the server says to it.</summary>
    private static (string Version, string Answer) Ask(int port, X509Certificate2 trusted)
    {
        using var connection = new TcpClient();
        connection.Connect(IPAddress.Loopback, port);
        using var tls = new SslStream(connection.GetStream(), false,
            (_, presented, _, _) => presented is not null && presented.GetRawCertData().AsSpan().SequenceEqual(trusted.RawData));
        tls.AuthenticateAsClient("localhost");
        using var reader = new StreamReader(tls, Encoding.UTF8);
        string answer = reader.ReadToEnd();
        // TLS 1.2 where the SslStream of the system has no 1.3, as on macOS.
        return (tls.SslProtocol == SslProtocols.Tls13 ? "TLSv1.3" : "TLSv1.2", answer);
    }

    /// <summary>
    /// The certificate of the key for <c>localhost</c>, which a real program gets from its authority. Here the
    /// authority is a key made for this run, and the client trusts this certificate alone.
    /// </summary>
    private static X509Certificate2 CertificateOf(KmipECDsa key)
    {
        using ECDsa authority = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        var wanted = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        wanted.CertificateExtensions.Add(names.Build());
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return wanted.Create(new X500DistinguishedName("CN=Example CA"),
            X509SignatureGenerator.CreateForECDsa(authority), now.AddMinutes(-5), now.AddDays(1),
            RandomNumberGenerator.GetBytes(16));
    }
}
