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
    public void CommonMadeByAnOlderVersion()
    {
        var server = TestServer.Get();
        ushort port = ushort.Parse(server.Ask("envelope").Split(' ')[1], System.Globalization.CultureInfo.InvariantCulture);
        using var client = Client.Connect(server.Options().WithPort(port));
        using var envelope = new Envelope("vector-kms-key");
        foreach (string[] row in Cases.Rows("made_by_an_older_version"))
        {
            byte[] column = Hex(row[1]), value = Hex(row[2]), made = Hex(row[3]);
            if (row[0] == "value")
            {
                Assert.Equal(value, envelope.Open(client, made, column));
                continue;
            }
            using var index = new BlindIndex(envelope, client, made, column);
            Assert.Equal(row[4], index.Fingerprint(value));
            if (row[0] == "any")
            {
                Assert.Equal(ErrorKind.Integrity, Assert.ThrowsAny<KmipException>(
                    () => BlindIndex.OpenBound(envelope, client, made, column)).Kind);
                continue;
            }
            using BlindIndex bound = BlindIndex.OpenBound(envelope, client, made, column);
            Assert.Equal(row[4], bound.Fingerprint(value));
        }
    }

    [Fact]
    public void CommonBlindIndexKeyOfAColumn()
    {
        using var client = Client.Connect(EnvelopeTest.Options());
        using var envelope = new Envelope(EnvelopeTest.KmsKey(client));
        const string Iban = "customers.iban", Email = "customers.email";

        // The fingerprint of `a`, or null if the key is not of the column.
        string? Made(byte[] key, string column, bool bound)
        {
            byte[] context = System.Text.Encoding.UTF8.GetBytes(column);
            try
            {
                using BlindIndex index = bound
                    ? BlindIndex.OpenBound(envelope, client, key, context)
                    : new BlindIndex(envelope, client, key, context);
                return index.Fingerprint("a");
            }
            catch (KmipException refused) when (refused.Kind == ErrorKind.Integrity)
            {
                return null;
            }
        }

        byte[] ofIban = BlindIndex.NewKey(envelope, client, "customers.iban"u8);
        Assert.NotNull(Made(ofIban, Iban, bound: false));
        Assert.Equal(Made(ofIban, Iban, bound: false), Made(ofIban, Iban, bound: true));
        Assert.Null(Made(ofIban, Email, bound: false));
        Assert.Null(Made(ofIban, Email, bound: true));

        byte[] ofAny = BlindIndex.NewKeyForAnyColumn(envelope, client);
        Assert.NotNull(Made(ofAny, Iban, bound: false));
        Assert.Null(Made(ofAny, Iban, bound: true));
        string? before = Made(ofAny, Email, bound: false);
        Assert.NotNull(before);

        byte[] ofEmail = BlindIndex.BindKey(envelope, client, ofAny, "customers.email"u8);
        Assert.Equal(before, Made(ofEmail, Email, bound: false));
        Assert.Equal(before, Made(ofEmail, Email, bound: true));
        Assert.Null(Made(ofEmail, Iban, bound: false));
        Assert.Null(Made(ofEmail, Iban, bound: true));

        foreach (Action unnamed in new Action[]
        {
            () => BlindIndex.NewKey(envelope, client, ""u8), () => BlindIndex.BindKey(envelope, client, ofAny, ""u8),
            () => BlindIndex.OpenBound(envelope, client, ofIban, ""u8),
        })
        {
            Assert.Equal(ErrorKind.Configuration, Assert.ThrowsAny<KmipException>(unnamed).Kind);
        }

        // A key that is missing is not an empty one.
        Assert.Throws<ArgumentNullException>(
            () => BlindIndex.OpenBound(envelope, client, (byte[])null!, "customers.iban"u8));
        Assert.Throws<ArgumentNullException>(
            () => BlindIndex.BindKey(envelope, client, (byte[])null!, "customers.iban"u8));

        byte[] sevens = new byte[32];
        Array.Fill(sevens, (byte)7);
        foreach (string[] row in Cases.Rows("blind_index_key_of_a_column"))
        {
            byte[] byHand = envelope.Seal(client, sevens, Hex(row[0]));
            Assert.Equal(row[1] == "-" ? null : row[2], Made(byHand, Iban, bound: false));
            Assert.Equal(row[1] == "bound" ? row[2] : null, Made(byHand, Iban, bound: true));
        }
    }

    [Fact]
    public void ANewKeyOutlivesItsKmsKeyAndWhatIsNoKeyDoesNotOpen()
    {
        using var client = Client.Connect(EnvelopeTest.Options());
        string old = EnvelopeTest.KmsKey(client), rotated = EnvelopeTest.KmsKey(client);
        using var first = new Envelope(old);
        using var second = new Envelope(rotated);
        byte[] key = BlindIndex.NewKeyForAnyColumn(first, client);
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
