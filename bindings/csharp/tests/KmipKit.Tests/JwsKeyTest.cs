#nullable enable

using System;
using System.Globalization;
using System.IO;
using System.Linq;
using KmipKit.Spec;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Xunit;

namespace KmipKit.Tests;

/// <summary>Signing tokens (docs/jwt.md), verified by Microsoft.IdentityModel from the JWK Set alone; it has no
/// EdDSA, which Bouncy Castle verifies.</summary>
[Collection("signing server")] // ExamplesTest says why
public class JwsKeyTest
{
    private static Client Connect()
    {
        TestServer server = TestServer.Get();
        int port = int.Parse(server.Ask("signing").Split(' ')[1], CultureInfo.InvariantCulture);
        return Client.Connect(server.Options().WithPort(port));
    }

    private static (string Private, string Public) Pair(Client client, uint algorithm, int length)
    {
        var common = new Attributes().AddEnumeration(Tag.CryptographicAlgorithm, algorithm);
        if (length > 0)
        {
            common.AddInteger(Tag.CryptographicLength, length);
        }
        CreateKeyPairResponse pair = client.CreateKeyPair(new CreateKeyPairRequest()
            .WithCommonAttributes(common)
            .WithPrivateKeyAttributes(new Attributes().AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.Sign))
            .WithPublicKeyAttributes(new Attributes().AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.Verify)));
        client.Activate(pair.PrivateKeyUniqueIdentifier!).Send();
        return (pair.PrivateKeyUniqueIdentifier!.Text!, pair.PublicKeyUniqueIdentifier!.Text!);
    }

    private static string Token(Client client, JwsKey key, string privateKey)
    {
        string input = Base64UrlEncoder.Encode($"{{\"alg\":\"{key.Algorithm}\",\"kid\":\"{key.Kid}\"}}") + "."
            + Base64UrlEncoder.Encode("{\"sub\":\"ana\"}");
        return input + "." + Base64UrlEncoder.Encode(key.Sign(client, privateKey, System.Text.Encoding.ASCII.GetBytes(input)));
    }

    private static bool Verified(string jwks, string token)
    {
        var set = new JsonWebKeySet(jwks);
        JsonWebKey key = Assert.Single(set.Keys, key => key.Kid == new JsonWebToken(token).Kid);
        Assert.Equal("sig", key.Use);
        if (key.Alg == "EdDSA")
        {
            string[] parts = token.Split('.');
            byte[] x = Base64UrlEncoder.DecodeBytes(key.X);
            ISigner signer = key.Crv == "Ed25519" ? new Ed25519Signer() : new Ed448Signer([]);
            signer.Init(false, key.Crv == "Ed25519" ? new Ed25519PublicKeyParameters(x) : new Ed448PublicKeyParameters(x));
            byte[] input = System.Text.Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
            signer.BlockUpdate(input, 0, input.Length);
            return signer.VerifySignature(Base64UrlEncoder.DecodeBytes(parts[2]));
        }
        return new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            IssuerSigningKeys = set.GetSigningKeys(),
            ValidAlgorithms = [key.Alg],
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false,
        }).GetAwaiter().GetResult().IsValid;
    }

    private static string Register(Client client, uint type, Item made, uint use)
    {
        string identifier = client.Register(new RegisterRequest
        {
            ObjectType = type,
            Object = made,
            Attributes = new Attributes().AddMask(Tag.CryptographicUsageMask, use),
        }).UniqueIdentifier!.Text!;
        client.Activate(identifier).Send();
        return identifier;
    }

    [Fact]
    public void CommonJwtVectors()
    {
        using Client client = Connect();
        int signed = 0;
        foreach (string line in File.ReadAllLines(
            Path.Combine(TestServer.RepositoryRoot(), "docs", "jwt", "vectors.txt")))
        {
            string[] words = line.Split(' ');
            if (line.Length == 0 || line[0] == '#' || words[3] == "-")
            {
                continue;
            }
            uint kind = words[1][..2] switch
            {
                "RS" => CryptographicAlgorithm.Rsa,
                "ES" => CryptographicAlgorithm.Ecdsa,
                _ => CryptographicAlgorithm.Ed25519,
            };
            Item shown = Structures.PublicKey(
                Structures.KeyBlock(KeyFormatType.X509, Cases.Unhex(words[4]), kind, 256));
            Item kept = Structures.PrivateKey(
                Structures.KeyBlock(KeyFormatType.Pkcs8, Cases.Unhex(words[3]), kind, 256));
            JwsKey key = JwsKey.Read(
                client, Register(client, ObjectType.PublicKey, shown, CryptographicUsageMask.Verify));
            Assert.Equal((words[1], words[2]), (key.Algorithm, key.Kid));
            string own = Register(client, ObjectType.PrivateKey, kept, CryptographicUsageMask.Sign);
            string made = Base64UrlEncoder.Encode(key.Sign(client, own, System.Text.Encoding.ASCII.GetBytes(words[5])));
            // ECDSA signs with a random number.
            Assert.Equal(!words[1].StartsWith("ES", StringComparison.Ordinal), made == words[6]);
            signed++;
        }
        Assert.Equal(4, signed);
    }

    [Theory]
    [InlineData(CryptographicAlgorithm.Ec, 256, "ES256")]
    [InlineData(CryptographicAlgorithm.Ec, 384, "ES384")]
    [InlineData(CryptographicAlgorithm.Ec, 521, "ES512")]
    [InlineData(CryptographicAlgorithm.Ed25519, 0, "EdDSA")]
    [InlineData(CryptographicAlgorithm.Ed448, 0, "EdDSA")]
    [InlineData(CryptographicAlgorithm.Rsa, 2048, "RS256", "RS384", "RS512", "PS256", "PS384", "PS512")]
    public void AnotherLibraryVerifiesEveryAlgorithm(uint algorithm, int length, params string[] names)
    {
        using Client client = Connect();
        var pair = Pair(client, algorithm, length);
        Assert.Equal(names[0], JwsKey.Read(client, pair.Public).Algorithm);
        foreach (string name in names)
        {
            JwsKey key = JwsKey.Read(client, pair.Public, name);
            Assert.Equal(name, key.Algorithm);
            string jwks = JwsKey.JwkSet([key, key]);
            Assert.Equal($"{{\"keys\":[{key.Jwk}]}}", jwks);
            string token = Token(client, key, pair.Private);
            Assert.True(Verified(jwks, token), $"{name}: {token}");
            string[] parts = token.Split('.');
            Assert.False(Verified(jwks, $"{parts[0]}.{Base64UrlEncoder.Encode("{\"sub\":\"eva\"}")}.{parts[2]}"), name);
        }
    }

    [Fact]
    public void WhatWouldNotVerifyIsRefused()
    {
        using Client client = Connect();
        var pair = Pair(client, CryptographicAlgorithm.Ec, 256);
        var other = Pair(client, CryptographicAlgorithm.Ec, 256);
        var weak = Pair(client, CryptographicAlgorithm.Rsa, 1024);
        var error = Assert.ThrowsAny<KmipException>(() => JwsKey.Read(client, pair.Private));
        Assert.Equal(ErrorKind.Configuration, error.Kind);
        Assert.Contains("Private Key", error.Message, StringComparison.Ordinal);
        Assert.Equal(ErrorKind.Configuration, Assert.ThrowsAny<KmipException>(() => JwsKey.Read(client, weak.Public)).Kind);
        Assert.Equal(ErrorKind.Configuration,
            Assert.ThrowsAny<KmipException>(() => JwsKey.Read(client, pair.Public, "HS256")).Kind);
        JwsKey key = JwsKey.Read(client, pair.Public);
        Assert.Equal(ErrorKind.InvalidResponse,
            Assert.ThrowsAny<KmipException>(() => key.Sign(client, other.Private, "a.b"u8)).Kind);
        Assert.Throws<ArgumentNullException>(() => JwsKey.JwkSet([key, null!]));
        Assert.Equal("{\"keys\":[]}", JwsKey.JwkSet(Enumerable.Empty<JwsKey>()));
    }
}
