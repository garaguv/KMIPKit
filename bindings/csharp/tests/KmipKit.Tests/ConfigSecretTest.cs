using System;
using System.IO;
using System.Linq;
using KmipKit.Examples;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

/// <summary>
/// The function that a program copies to read a secret of its configuration
/// (docs/csharp/keys.md#a-secret-for-the-programs-settings).
/// </summary>
public sealed class ConfigSecretTest
{
    private static string Named(string what) => $"config-secret-{what}-{Environment.ProcessId}";

    private static string Password(Client client, string what, byte[] value) =>
        client.Register(Structures.SecretData(SecretDataType.Password, Structures.KeyBlock(KeyFormatType.Opaque, value)))
            .WithName(Named(what)).Send().UniqueIdentifier!.Text!;

    [Fact]
    public void ASecretIsReadAndWhatIsNotOneIsRefused()
    {
        // The test server adds an attribute that is not as KMIP defines it, as Cosmian KMS does.
        // It takes a name twice, as that one too.
        using var client = Client.Connect(TestServer.Get().Options().WithPort(TestServer.Get().RepeatsPort)
            .WithProfile(Profile.Find("Cosmian KMS", "5.30.0")));
        string good = Password(client, "good", "contraseña"u8.ToArray());
        Assert.Equal("contraseña", ConfigSecretExample.Secret(client, "name=" + Named("good")));
        Assert.Equal("contraseña", ConfigSecretExample.Secret(client, good));
        client.Activate(good).Send();
        Assert.Equal("contraseña", ConfigSecretExample.Secret(client, good));

        Password(client, "empty", []);
        Password(client, "binary", [.. "hidden"u8, 0xff]);
        Password(client, "two", "hidden"u8.ToArray());
        Password(client, "two", "hidden"u8.ToArray());
        client.CreateAesKey(256, KeyPurpose.Encrypt).WithName(Named("key")).Send();
        string revoked = Password(client, "revoked", "hidden"u8.ToArray());
        client.Activate(revoked).Send();
        client.Revoke(revoked, Structures.RevocationReason(RevocationReasonCode.CessationOfOperation)).Send();
        foreach ((string reference, string why) in new[]
        {
            ("name=" + Named("empty"), "it is empty"),
            ("name=" + Named("binary"), "it is not text in UTF-8"),
            ("name=" + Named("two"), "the KMS has 2 objects with that name"),
            ("name=" + Named("none"), "the KMS has 0 objects with that name"),
            ("name=" + Named("revoked"), "it was revoked or destroyed"),
            (revoked, "it was revoked or destroyed"),
            ("name=" + Named("key"), "it is not a Secret Data"),
        })
        {
            var error = Assert.Throws<InvalidOperationException>(() => ConfigSecretExample.Secret(client, reference));
            Assert.Equal($"{reference}: {why}", error.Message);
            Assert.Null(error.InnerException);
        }

        // The first alone, and how many there are.
        string port = TestServer.Get().Ask("first-alone").Split(' ')[1];
        using var alone = Client.Connect(TestServer.Get().Options()
            .WithPort(int.Parse(port, System.Globalization.CultureInfo.InvariantCulture)));
        Password(alone, "two", "hidden"u8.ToArray());
        Password(alone, "two", "hidden"u8.ToArray());
        Assert.EndsWith("the KMS has 2 objects with that name", Assert.Throws<InvalidOperationException>(
            () => ConfigSecretExample.Secret(alone, "name=" + Named("two"))).Message);
    }

    /// <summary>The page has the function as the example has it.</summary>
    [Fact]
    public void ThePageHasTheFunction()
    {
        string Read(params string[] path) => File.ReadAllText(Path.Combine([TestServer.RepositoryRoot(), .. path]))
            .Replace("\r\n", "\n", StringComparison.Ordinal);
        string example = Read("bindings", "csharp", "examples", "ConfigSecretExample.cs");
        int from = example.IndexOf("    /// <summary>\n    /// The text of the secret", StringComparison.Ordinal);
        int to = example.IndexOf("    internal static int Run()", StringComparison.Ordinal);
        string function = string.Join('\n', example[from..to].TrimEnd().Split('\n')
            .Select(line => line.StartsWith("    ", StringComparison.Ordinal) ? line[4..] : line));
        Assert.Contains(function, Read("docs", "csharp", "keys.md"), StringComparison.Ordinal);
    }
}
