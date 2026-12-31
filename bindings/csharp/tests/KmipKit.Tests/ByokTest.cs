#nullable enable

using System;
using System.Globalization;
using System.IO;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

/// <summary>A key wrapped for a cloud (docs/byok.md), by a server that wraps for real.</summary>
public class ByokTest
{
    private const string KekId = "https://v.vault.azure.net/keys/kek/1";

    /// <summary>The port of a server that wraps as <paramref name="how"/> says (docs/testing.md).</summary>
    internal static int Server(string how) =>
        int.Parse(TestServer.Get().Ask($"wraps {how}").Split(' ')[1], CultureInfo.InvariantCulture);

    private static byte[] WrappingKey() =>
        File.ReadAllBytes(TestServer.Get().FilePath("wrapping-key.pem"));

    private static string Key(Client client) => client.CreateAesKey(256, KeyPurpose.Encrypt).Send().UniqueIdentifier!.Text!;

    [Fact]
    public void EachCloudOpensTheKey()
    {
        TestServer test = TestServer.Get();
        int port = Server("well");
        using Client client = Client.Connect(test.Options().WithPort(port));
        string key = Key(client);
        foreach (Cloud cloud in Enum.GetValues<Cloud>())
        {
            byte[] wrapped = Byok.Wrap(client, key, cloud, WrappingKey(), cloud == Cloud.Azure ? KekId : null);
            string name = cloud.ToString().ToLowerInvariant();
            Assert.Equal("opens yes 1", test.Ask($"opens {port} {name} {key} {Convert.ToHexString(wrapped)}"));
        }
        Assert.Equal(ErrorKind.InvalidArgument,
            Assert.ThrowsAny<KmipException>(() => Byok.Wrap(client, key, Cloud.Azure, WrappingKey())).Kind);
        Assert.Equal(ErrorKind.InvalidArgument,
            Assert.ThrowsAny<KmipException>(() => Byok.Wrap(client, key, Cloud.Aws, WrappingKey(), KekId)).Kind);
        Assert.Equal(ErrorKind.Configuration,
            Assert.ThrowsAny<KmipException>(() => Byok.Wrap(client, key, Cloud.Google, [1])).Kind);
    }

    [Theory]
    [InlineData("only-with-aes", ErrorKind.Server, "RSA public key")]
    [InlineData("in-clear", ErrorKind.InvalidResponse, "the key is not given")]
    public void AKmsThatDoesNotWrapIsAnErrorThatSaysWhatItLacks(string how, ErrorKind kind, string hint)
    {
        int port = Server(how);
        using Client client = Client.Connect(TestServer.Get().Options().WithPort(port));
        string key = Key(client);
        KmipException error = Assert.ThrowsAny<KmipException>(() => Byok.Wrap(client, key, Cloud.Aws, WrappingKey()));
        Assert.Equal(kind, error.Kind);
        Assert.Contains(hint, error.Hint, StringComparison.Ordinal);
        if (kind == ErrorKind.Server)
        {
            Assert.Equal(ResultReason.CryptographicFailure, error.ResultReason);
        }
    }
}
