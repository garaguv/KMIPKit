#nullable enable

using System;
using System.Collections.Generic;
using KmipKit;
using KmipKit.Spec;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace KmipKit.Examples;

// [signer]
/// <summary>Signs the tokens of Microsoft.IdentityModel with a private key of the KMS: one Sign for each.</summary>
internal sealed class KmsSigner(Client client, string privateKey, JwsKey key) : ICryptoProvider
{
    internal JwsKey Key { get; } = key;

    /// <summary>What a SecurityTokenDescriptor signs with.</summary>
    internal SigningCredentials Credentials => new(
        new JsonWebKey(Key.Jwk)
        {
            CryptoProviderFactory = new CryptoProviderFactory { CustomCryptoProvider = this, CacheSignatureProviders = false },
        },
        Key.Algorithm);

    public bool IsSupportedAlgorithm(string algorithm, params object[] args) => algorithm == Key.Algorithm;

    public object Create(string algorithm, params object[] args) => new Provider(this, (SecurityKey)args[0]);

    public void Release(object cryptoInstance) => ((IDisposable)cryptoInstance).Dispose();

    private sealed class Provider(KmsSigner signer, SecurityKey key) : SignatureProvider(key, signer.Key.Algorithm)
    {
        public override byte[] Sign(byte[] input) => signer.Sign(input);

        public override bool Sign(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
        {
            byte[] signature = signer.Sign(data);
            bytesWritten = signature.Length;
            return signature.AsSpan().TryCopyTo(destination);
        }

        public override bool Verify(byte[] input, byte[] signature) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
        }
    }

    private byte[] Sign(ReadOnlySpan<byte> input) => Key.Sign(client, privateKey, input);
}
// [/signer]

/// <summary>
/// JSON Web Tokens signed with a private key that never leaves the KMS, and the JWK Set with which others verify them,
/// through the change of the key.
///
/// The tokens are of Microsoft.IdentityModel.JsonWebTokens, whose signer is KmsSigner. docs/jwt.md says how long to
/// wait at each step of the change. From 1.3.0 on.
/// </summary>
internal static class JwtExample
{
    /// <summary>What was made, the last first, to remove it at the end whatever happens.</summary>
    private static readonly Stack<Id> Created = new();

    internal static int Run() => Common.Run(client =>
    {
        try
        {
            Example(client);
        }
        finally
        {
            foreach (Id id in Created) Common.Remove(client, id);
        }
    });

    /// <summary>A new P-256 pair. A real program has the identifiers of its keys in its settings.</summary>
    private static KmsSigner NewSigner(Client client)
    {
        CreateKeyPairResponse pair = client.CreateKeyPair(CryptographicAlgorithm.Ec, 256)
            .WithAttribute(Structures.CryptographicDomainParameters(RecommendedCurve.P256))
            .WithUsage(CryptographicUsageMask.Sign, CryptographicUsageMask.Verify).Send();
        Id privateKey = pair.PrivateKeyUniqueIdentifier!, publicKey = pair.PublicKeyUniqueIdentifier!;
        Created.Push(privateKey);
        Created.Push(publicKey);
        client.Activate(privateKey).Send();
        return new KmsSigner(client, privateKey.Text!, JwsKey.Read(client, publicKey.Text!));
    }

    private static string Token(KmsSigner signer, string subject) => new JsonWebTokenHandler().CreateToken(
        new SecurityTokenDescriptor
        {
            Claims = new Dictionary<string, object> { ["sub"] = subject },
            Expires = DateTime.UtcNow.AddMinutes(10),
            SigningCredentials = signer.Credentials,
        });

    /// <summary>A receiver of tokens: it has read the set from the program that signs them, and takes only ES256 and
    /// the keys that are there.</summary>
    private static string Receive(string jwks, string token)
    {
        TokenValidationResult result = new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            IssuerSigningKeys = new JsonWebKeySet(jwks).GetSigningKeys(),
            ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256],
            // A real receiver checks who signs the tokens and whom they are for.
            ValidateIssuer = false,
            ValidateAudience = false,
        }).GetAwaiter().GetResult();
        return result.IsValid ? (string)result.Claims["sub"] : "refused";
    }

    private static void Example(Client client)
    {
        KmsSigner current = NewSigner(client);
        // What the program answers at /.well-known/jwks.json.
        string jwks = JwsKey.JwkSet([current.Key]);
        Console.WriteLine($"signs with {current.Key.Algorithm}");

        string token = Token(current, "ana");
        Console.WriteLine($"the receiver reads: {Receive(jwks, token)}");
        string[] parts = token.Split('.');
        string forged = $"{parts[0]}.{Base64UrlEncoder.Encode("{\"sub\":\"eva\",\"exp\":4102444800}")}.{parts[2]}";
        Console.WriteLine($"an altered token: {Receive(jwks, forged)}");

        // Another key: first it is published, and it does not sign until every receiver has read the set again.
        KmsSigner next = NewSigner(client);
        jwks = JwsKey.JwkSet([current.Key, next.Key]);
        Console.WriteLine($"both are published: {Receive(jwks, token)}");
        // Then it signs, and the old key stays there until its last token expires.
        Console.WriteLine($"the new key signs: {Receive(jwks, Token(next, "luis"))}");
        jwks = JwsKey.JwkSet([next.Key]);
        Console.WriteLine($"without the old key, its token: {Receive(jwks, token)}");
    }
}
