#nullable enable

using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Verify.Checks;

/// <summary>
/// A key of the KMS as the RSA and the ECDsa of .NET (docs/platform-keys.md), and
/// the keys of tokens over a change (docs/jwt.md). The library verifies each
/// signature with the public key before it gives it, so one that arrives is right.
///
/// The counterpart of verifications/rust/src/checks/signing.rs.
/// </summary>
public static class Signing
{
    private static readonly byte[] Message = Kit.Text("signed by a key that never leaves the KMS");
    private static readonly string[] Needs = ["Create Key Pair", "Get", "Sign"];

    public static void Run(Session s)
    {
        // [signing-tokens/the-old-key-and-the-new-one-after]
        // Of two pairs, before and after a change, both public keys are in one JWK Set, each with
        // its own `kid`, and verify the tokens of theirs.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(41 bytes)"/>
        //   </RequestPayload>
        s.CheckIf(Area.Tokens, "JWK Set: the old key and the new one after a change", "two pairs of P-256, ES256",
            "Create Key Pair; Activate; Get the public key; Sign (for each pair)", Needs, ChangedKeys);
        Signatures(s, "Platform key: RSA, PKCS#1 v1.5 and PSS", RsaSignatures);
        Signatures(s, "Platform key: EC P-256", EcSignatures);
        // [signing-platform-keys/ed25519]
        // An Ed25519 key of the KMS signs as a private key of the platform does: OpenSSL verifies
        // the signature with the public key.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <Data type="ByteString" value="(41 bytes)"/>
        //   </RequestPayload>
        s.CheckIf(Area.PlatformKeys, "Platform key: Ed25519", "a message",
            "Create Key Pair; Activate; Get the public key; Sign (Data)", Needs, Ed25519);
        // [signing-platform-keys/decrypts-rsa-oaep]
        // A key of the KMS decrypts, as a private key of the platform does, what OpenSSL encrypted
        // with the public one.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Decrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="OAEP"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <MaskGenerator type="Enumeration" value="MGF1"/>
        //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(bytes)"/>
        //   </RequestPayload>
        s.CheckIf(Area.PlatformKeys, "Platform key: decrypts RSA-OAEP",
            "SHA-256, of what OpenSSL encrypted here with the public key",
            "Create Key Pair (RSA-2048); Activate; Get the public key; Decrypt",
            ["Create Key Pair", "Get", "Decrypt"], Decrypts);
        // [signing-platform-keys/a-certificate-request]
        // A key of the KMS signs a certificate request, and OpenSSL verifies it.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(bytes)"/>
        //   </RequestPayload>
        s.CheckIf(Area.PlatformKeys, "Platform key: a certificate request", "PKCS#10 of a P-256 key, with SHA-256",
            "Create Key Pair; Activate; Get the public key; Sign (what the request signs)", Needs, Request);
        // docs/csharp/platform-keys.md, TLS.
        // [signing-platform-keys/a-tls-server]
        // A TLS server on this machine, whose key does not leave the KMS, ends its handshake with a
        // client.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(bytes)"/>
        //   </RequestPayload>
        s.NotRun(Area.PlatformKeys, "Platform key: a TLS server", "TLS 1.3 on this machine, with a P-256 key",
            "Create Key Pair; Activate; Get the public key; Sign (in the handshake)",
            "SslStream takes no such key in .NET 8, and this program does not have the TLS of Bouncy Castle");
    }

    private static Kit.Pair Pair(Session s, uint algorithm, int bits, uint privateUsage, uint publicUsage) =>
        Kit.KeyPair(s, algorithm, bits, algorithm == CryptographicAlgorithm.Ec ? RecommendedCurve.P256 : 0,
            privateUsage, publicUsage);

    /// <summary>A pair that signs, as <paramref name="read"/> gives it.</summary>
    private static void WithKey<T>(Session s, uint algorithm, int bits, Func<Pool, Id, Id, T> read,
        Action<T> body)
    {
        Kit.Pair pair = Pair(s, algorithm, bits, CryptographicUsageMask.Sign, CryptographicUsageMask.Verify);
        using Pool pool = ClientChecks.Named("connect", () => Pool.Open(s.ConnectOptions(), 1));
        T key = ClientChecks.Named("Read the public key", () => read(pool, pair.PrivateId, pair.PublicId));
        using (key as IDisposable)
        {
            body(key);
        }
    }

    private static void ChangedKeys(Session s)
    {
        var keys = new JwsKey[2];
        for (int index = 0; index < keys.Length; index++)
        {
            Kit.Pair pair = Pair(s, CryptographicAlgorithm.Ec, 256, CryptographicUsageMask.Sign,
                CryptographicUsageMask.Verify);
            JwsKey key = Envelopes.Step(s, "Read the public key", c => JwsKey.Read(c, pair.PublicId, "ES256"));
            Envelopes.Step(s, "Sign", c => key.Sign(c, pair.PrivateId, Message));
            keys[index] = key;
        }
        (JwsKey old, JwsKey next) = (keys[0], keys[1]);
        Session.Ensure(old.Kid != next.Kid, "the two keys have the same kid");
        // Who verifies finds each by its kid, and the same one twice is there once.
        Session.Ensure(JwsKey.JwkSet([old, next, old]) == $"{{\"keys\":[{old.Jwk},{next.Jwk}]}}",
            "the set has not the two keys, once each");
    }

    /// <summary>The two rows of a kind of key: the KMS hashes, and the program does.</summary>
    private static void Signatures(Session s, string row, Action<Session, bool> sign)
    {
        // [signing-platform-keys/a-message]
        // A key of the KMS signs as a private key of the platform does: OpenSSL verifies the
        // signature with the public key.
        // It makes 2 checks: Platform key: RSA, PKCS#1 v1.5 and PSS | Platform key: EC P-256.
        // It sends, in KMIP 2.1, for Platform key: RSA, PKCS#1 v1.5 and PSS (in the others change
        // CryptographicAlgorithm, DigitalSignatureAlgorithm, PaddingMethod):
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(41 bytes)"/>
        //   </RequestPayload>
        s.CheckIf(Area.PlatformKeys, row, "a message, with SHA-256",
            "Create Key Pair; Activate; Get the public key; Sign (Data)", Needs, s1 => sign(s1, false));
        // [signing-platform-keys/a-digest]
        // The same with a digest that the program computed: the server does not hash it again.
        // It makes 2 checks: Platform key: RSA, PKCS#1 v1.5 and PSS | Platform key: EC P-256.
        // It sends, in KMIP 2.1, for Platform key: RSA, PKCS#1 v1.5 and PSS (in the others change
        // CryptographicAlgorithm, DigitalSignatureAlgorithm, PaddingMethod):
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //     </CryptographicParameters>
        //     <DigestedData type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
        s.CheckIf(Area.PlatformKeys, row, "a digest made here, of SHA-256",
            "Create Key Pair; Activate; Get the public key; Sign (Digested Data)", Needs, s1 => sign(s1, true));
    }

    private static void RsaSignatures(Session s, bool digested) =>
        WithKey(s, CryptographicAlgorithm.Rsa, 2048, KmipRsa.Read, key =>
        {
            foreach (RSASignaturePadding padding in new[] { RSASignaturePadding.Pkcs1, RSASignaturePadding.Pss })
            {
                _ = digested
                    ? ClientChecks.Named("Sign a digest",
                        () => key.SignHash(SHA256.HashData(Message), HashAlgorithmName.SHA256, padding))
                    : ClientChecks.Named("Sign", () => key.SignData(Message, HashAlgorithmName.SHA256, padding));
            }
        });

    private static void EcSignatures(Session s, bool digested) =>
        WithKey(s, CryptographicAlgorithm.Ec, 256, KmipECDsa.Read, key => _ = digested
            ? ClientChecks.Named("Sign a digest", () => key.SignHash(SHA256.HashData(Message)))
            : ClientChecks.Named("Sign", () => key.SignData(Message, HashAlgorithmName.SHA256)));

    private static void Ed25519(Session s) =>
        WithKey(s, CryptographicAlgorithm.Ed25519, 256, KmipEd25519.Read,
            key => ClientChecks.Named("Sign", () => key.SignData(Message)));

    private static void Decrypts(Session s)
    {
        Kit.Pair pair = Pair(s, CryptographicAlgorithm.Rsa, 2048, CryptographicUsageMask.Decrypt,
            CryptographicUsageMask.Encrypt);
        using Pool pool = ClientChecks.Named("connect", () => Pool.Open(s.ConnectOptions(), 1));
        using KmipRsa key = ClientChecks.Named("Read the public key",
            () => KmipRsa.Read(pool, pair.PrivateId, pair.PublicId));
        byte[] encrypted = key.Encrypt(Message, RSAEncryptionPadding.OaepSHA256);
        byte[] opened = ClientChecks.Named("Decrypt", () => key.Decrypt(encrypted, RSAEncryptionPadding.OaepSHA256));
        Session.Ensure(opened.AsSpan().SequenceEqual(Message),
            "Decrypt gave something else than what was encrypted");
    }

    private static void Request(Session s) =>
        WithKey(s, CryptographicAlgorithm.Ec, 256, KmipECDsa.Read, key =>
        {
            var wanted = new CertificateRequest(new X500DistinguishedName(Local.SubjectDer(s.Name())), key,
                HashAlgorithmName.SHA256);
            byte[] request = ClientChecks.Named("Sign", wanted.CreateSigningRequest);
            try
            {
                // It verifies the signature of the request.
                CertificateRequest.LoadSigningRequest(request, HashAlgorithmName.SHA256);
            }
            catch (CryptographicException)
            {
                throw Fail.Wrong("OpenSSL does not accept the request");
            }
        });
}
