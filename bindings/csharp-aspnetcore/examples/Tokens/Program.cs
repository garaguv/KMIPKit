using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using KmipKit;
using KmipKit.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

// Tokens signed with a key that never leaves the KMS, and /.well-known/jwks.json, with which others verify them.
// docs/jwt.md says how the key is changed: that is a change of these two settings, one step at a time.
//
//   --Tokens:PrivateKey=...                               the key that signs
//   --Tokens:PublicKeys:0=... --Tokens:PublicKeys:1=...   its public key, and then the others that are published
//
// and those of the connection (--KmipKit:Host=...).
WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"));
builder.Services.AddSingleton<TokenKeys>();
WebApplication app = builder.Build();
app.MapGet("/.well-known/jwks.json", (TokenKeys keys, HttpResponse response) =>
{
    // Less than the time a new key is published before it signs.
    response.Headers.CacheControl = "public, max-age=600";
    return Results.Text(keys.Jwks, "application/jwk-set+json");
});
await app.StartAsync();

// What a real application does when somebody has signed in.
string token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
{
    Issuer = "https://login.example.com",
    Audience = "orders",
    Claims = new Dictionary<string, object> { ["sub"] = "ana" },
    Expires = DateTime.UtcNow.AddMinutes(10),
    SigningCredentials = app.Services.GetRequiredService<TokenKeys>().Credentials,
});
// What the application that gets the token does.
using var http = new HttpClient();
string jwks = await http.GetStringAsync(new Uri(new Uri(app.Urls.First()), "/.well-known/jwks.json"));
TokenValidationResult result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
{
    ValidIssuer = "https://login.example.com",
    ValidAudience = "orders",
    ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256],
    IssuerSigningKeys = new JsonWebKeySet(jwks).GetSigningKeys(),
});
Console.WriteLine(result.IsValid ? $"the receiver reads: {result.Claims["sub"]}" : $"refused: {result.Exception.Message}");
await app.StopAsync();
return result.IsValid ? 0 : 1;

/// <summary>The keys of the settings, read once from the KMS.</summary>
internal sealed class TokenKeys : ICryptoProvider
{
    private readonly Pool _pool;
    private readonly string _privateKey;
    private readonly JwsKey _current;

    public TokenKeys(Pool pool, IConfiguration configuration)
    {
        _pool = pool;
        _privateKey = configuration["Tokens:PrivateKey"] ?? throw new InvalidOperationException("Tokens:PrivateKey is not set");
        string[] published = configuration.GetSection("Tokens:PublicKeys").Get<string[]>()
            ?? throw new InvalidOperationException("Tokens:PublicKeys is not set");
        using Client client = pool.Acquire();
        JwsKey[] keys = published.Select(id => JwsKey.Read(client, id)).ToArray();
        _current = keys[0];
        Jwks = JwsKey.JwkSet(keys);
    }

    internal string Jwks { get; }

    /// <summary>What a SecurityTokenDescriptor signs with: one Sign of the KMS for each token.</summary>
    internal SigningCredentials Credentials => new(
        new JsonWebKey(_current.Jwk)
        {
            CryptoProviderFactory = new CryptoProviderFactory { CustomCryptoProvider = this, CacheSignatureProviders = false },
        },
        _current.Algorithm);

    public bool IsSupportedAlgorithm(string algorithm, params object[] args) => algorithm == _current.Algorithm;

    public object Create(string algorithm, params object[] args) => new Signer(this, (SecurityKey)args[0]);

    public void Release(object cryptoInstance) => ((IDisposable)cryptoInstance).Dispose();

    private byte[] Sign(ReadOnlySpan<byte> input)
    {
        using Client client = _pool.Acquire();
        return _current.Sign(client, _privateKey, input);
    }

    private sealed class Signer(TokenKeys keys, SecurityKey key) : SignatureProvider(key, keys._current.Algorithm)
    {
        public override byte[] Sign(byte[] input) => keys.Sign(input);

        public override bool Sign(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
        {
            byte[] signature = keys.Sign(data);
            bytesWritten = signature.Length;
            return signature.AsSpan().TryCopyTo(destination);
        }

        public override bool Verify(byte[] input, byte[] signature) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
        }
    }
}
