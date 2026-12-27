#nullable enable

using System;
using System.IO;
using System.Text;
using Xunit;

namespace KmipKit.Tests;

/// <summary>The blind index (docs/blind-index.md), with the vectors every language checks.</summary>
public sealed class BlindIndexTest
{
    private static byte[] Hex(string digits) => digits == "-" ? [] : Convert.FromHexString(digits);

    [Fact]
    public void CommonBlindIndexVectors()
    {
        using var client = Client.Connect(EnvelopeTest.Options());
        using var envelope = new Envelope(EnvelopeTest.KmsKey(client));
        byte[] key = [];
        int read = 0;
        foreach (string line in File.ReadAllLines(
            Path.Combine(TestServer.RepositoryRoot(), "docs", "blind-index", "vectors.txt")))
        {
            string[] words = line.Split(' ');
            if (words[0] == "#")
            {
                continue;
            }
            if (words[0] == "key")
            {
                key = envelope.Seal(client, Hex(words[1]), "kmipkit blind index key 1"u8);
                continue;
            }
            using var index = new BlindIndex(envelope, client, key, Hex(words[1]));
            Assert.Equal(words[3], index.Fingerprint(Hex(words[2])));
            if (words[0] == "text")
            {
                Assert.Equal(words[3], index.Fingerprint(System.Text.Encoding.UTF8.GetString(Hex(words[2]))));
            }
            read++;
        }
        Assert.Equal(15, read);
    }

    [Fact]
    public void ANewKeyOutlivesItsKmsKeyAndWhatIsNoKeyDoesNotOpen()
    {
        using var client = Client.Connect(EnvelopeTest.Options());
        string old = EnvelopeTest.KmsKey(client), rotated = EnvelopeTest.KmsKey(client);
        using var first = new Envelope(old);
        using var second = new Envelope(rotated);
        byte[] key = BlindIndex.NewKey(first, client);
        var index = new BlindIndex(first, client, key, "t.c"u8);
        string fingerprint = index.Fingerprint("a value");
        Assert.Null(index.Fingerprint((string?)null));
        Assert.Null(index.Fingerprint((byte[]?)null));
        Assert.Equal(ErrorKind.InvalidArgument,
            Assert.ThrowsAny<KmipException>(() => index.Fingerprint("half \ud83d")).Kind);
        index.Dispose();
        Assert.Throws<ObjectDisposedException>(() => index.Fingerprint("a value"));
        using var moved = new BlindIndex(second, client, first.Rewrap(client, key, rotated), "t.c"u8);
        Assert.Equal(fingerprint, moved.Fingerprint("a value"));
        byte[] value = first.Seal(client, new byte[32], "t.c"u8);
        Assert.Equal(ErrorKind.Integrity,
            Assert.ThrowsAny<KmipException>(() => new BlindIndex(first, client, value, "t.c"u8)).Kind);
    }
}
