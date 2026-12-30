#nullable enable

using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using KmipKit.Spec;
using KmipKit.Vendors;
using Xunit;

namespace KmipKit.Tests;

public sealed class ItemsStructuresSafetyTest
{
    [Fact]
    public void MetadataNamesAndItemsRoundTrip()
    {
        TestServer.EnsureLibraryLoaded();
        Assert.Equal(Abi.AbiVersion, Kmip.AbiVersion);
        Assert.False(string.IsNullOrEmpty(Kmip.LibraryVersion));
        Assert.Contains("kmipkit_c", System.IO.Path.GetFileName(Kmip.LibraryPath));

        Assert.Equal("Unique Identifier", Kmip.TagName(Tag.UniqueIdentifier));
        Assert.Equal("Symmetric Key", Kmip.ValueName(Tag.ObjectType, ObjectType.SymmetricKey));
        Assert.Contains("Encrypt", Kmip.MaskDescribe(Tag.CryptographicUsageMask, CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt) ?? "");
        Assert.True(Kmip.TagInVersion(Tag.UniqueIdentifier, KmipVersion.V2_1));
        Assert.Equal("Cosmian KMS", Kmip.VendorProduct("cosmian"));
        Assert.Contains("Cosmian KMS", Kmip.VendorProducts());
        var tag = Assert.Single(Kmip.VendorTags("cosmian"), e => e.WireName == "CertificateAttributes");
        Assert.Equal(Kmip.VendorTag("Cosmian KMS", "CertificateAttributes"), tag.Value);
        Assert.Equal((KmipKit.Spec.ItemType.Structure, "5.30.0", false), (tag.ItemType, tag.Since, tag.Introduced));
        Assert.Null(tag.Enumeration);
        var value = Assert.Single(Kmip.VendorValues("cosmian"), e => e.WireName == "GCMSIV");
        Assert.Equal("Block Cipher Mode", value.Enumeration);
        Assert.Equal([KmipKit.Spec.Tag.BlockCipherMode], value.Tags);
        Assert.Empty(Kmip.VendorTags("no such product"));
        Assert.Equal(Cosmian.Tag.CertificateAttributes, Kmip.VendorTag("Cosmian KMS", "CertificateAttributes"));
        Assert.NotNull(Kmip.StatusName((uint)ErrorKind.Server));

        Item structure = Item.Structure(
            Tag.Attribute,
            Item.Text(Tag.VendorIdentification, "acme"),
            Item.Integer(Tag.CryptographicLength, 256),
            Item.LongInteger(Tag.LeaseTime, 3600L),
            Item.Enumeration(Tag.State, State.Active),
            Item.Bool(Tag.Sensitive, true),
            Item.Bytes(Tag.Data, [1, 2, 3, 4]),
            Item.DateTime(Tag.InitialDate, 1_700_000_000L),
            Item.Interval(Tag.Fresh, 60u));

        foreach (var enc in new[] { Encoding.Ttlv, Encoding.Json, Encoding.Xml })
        {
            byte[] wire = structure.Encode(enc);
            Item decoded = Item.Decode(enc, wire);
            Assert.Equal(Tag.Attribute, decoded.Tag);
            Assert.Equal(structure.Children.Count, decoded.Children.Count);
            Assert.Equal("acme", decoded.Child(Tag.VendorIdentification)?.TextValue);
            Assert.Equal(256, decoded.Child(Tag.CryptographicLength)?.IntegerValue);
            Assert.Equal(true, decoded.Child(Tag.Sensitive)?.BooleanValue);
        }

        // Link helpers across KMIP 2.1 and 3.0
        Item link21 = Item.Link(LinkType.PublicKeyLink, "pub-1", KmipVersion.V2_1);
        var parsed21 = link21.AsLink();
        Assert.NotNull(parsed21);
        Assert.Equal(LinkType.PublicKeyLink, parsed21!.Value.LinkType);
        Assert.Equal("pub-1", parsed21.Value.LinkedObject);

        Item link30 = Item.Link(LinkType.PublicKeyLink, "pub-1", KmipVersion.V3_0);
        var parsed30 = link30.AsLink();
        Assert.NotNull(parsed30);
        Assert.Equal(LinkType.PublicKeyLink, parsed30!.Value.LinkType);
        Assert.Equal("pub-1", parsed30.Value.LinkedObject);
    }

    /// <summary>TTLV in memory has no limit of size: that of a connection is for what a server sends.</summary>
    [Fact]
    public void TtlvOfAnySizeIsDecoded()
    {
        TestServer.EnsureLibraryLoaded();
        byte[] data = new byte[17 << 20];
        byte[] whole = Item.Bytes(Tag.Data, data).Encode(Encoding.Ttlv);
        byte[] read = Item.Decode(Encoding.Ttlv, whole).BytesValue!;
        Assert.Equal(data.Length, read.Length);
        // Unless limits are given: 0 is the default one, 16 MiB.
        var large = Assert.Throws<KmipLibraryException>(() => Item.Decode(Encoding.Ttlv, whole, null, 0, 0));
        Assert.Equal(ErrorKind.InvalidArgument, large.Kind);
    }

    /// <summary>An item read within limits of the program's own: its size in bytes, and how deep it nests.</summary>
    [Fact]
    public void ATextWithANulIsWrittenAgain()
    {
        // An item that was read is written again, though C text cannot hold what is in it.
        foreach (Item text in new[]
                 {
                     Item.Text(Tag.Comment, "a\0b"), Item.Identifier(Tag.Comment, "a\0b"),
                     Item.Reference(Tag.Comment, "a\0b"), Item.NameReference(Tag.Comment, "\0"),
                 })
        {
            Item item = Item.Structure(Tag.Attributes, text);
            foreach (var encoding in new[] { Encoding.Ttlv, Encoding.Json })
            {
                byte[] bytes = item.Encode(encoding);
                Item read = Item.Decode(encoding, bytes);
                Assert.Equal(item, read);
                Assert.Equal(bytes, read.Encode(encoding));
            }
        }
    }

    [Fact]
    public void AnItemIsReadWithinLimits()
    {
        TestServer.EnsureLibraryLoaded();
        Item item = Item.Structure(Tag.Attributes, Item.Integer(Tag.CryptographicLength, 256));
        foreach (var enc in new[] { Encoding.Ttlv, Encoding.Json, Encoding.Xml })
        {
            byte[] whole = item.Encode(enc);
            Assert.Equal(item, Item.Decode(enc, whole, null, (nuint)whole.Length, 2));
            var large = Assert.Throws<KmipLibraryException>(() => Item.Decode(enc, whole, null, (nuint)whole.Length - 1, 0));
            Assert.Equal(ErrorKind.InvalidArgument, large.Kind);
            var deep = Assert.Throws<KmipLibraryException>(() => Item.Decode(enc, whole, null, 0, 1));
            Assert.Equal(ErrorKind.InvalidArgument, deep.Kind);
        }
    }

    /// <summary>What was read deeper than a message is sent is handed back to the library all the same.</summary>
    [Fact]
    public void AnItemReadDeepIsUsed()
    {
        TestServer.EnsureLibraryLoaded();
        string xml = "<SymmetricKey><KeyBlock><KeyFormatType type=\"Enumeration\" value=\"Raw\"/><KeyValue>"
            + "<KeyMaterial type=\"ByteString\" value=\"010203\"/><Attributes><Attribute>"
            + "<VendorIdentification type=\"TextString\" value=\"acme\"/>"
            + "<AttributeName type=\"TextString\" value=\"deep\"/>"
            + string.Concat(System.Linq.Enumerable.Repeat("<AttributeValue>", 70))
            + string.Concat(System.Linq.Enumerable.Repeat("</AttributeValue>", 70))
            + "</Attribute></Attributes></KeyValue></KeyBlock></SymmetricKey>";
        Item key = Item.Decode(Encoding.Xml, System.Text.Encoding.UTF8.GetBytes(xml), null, 0, 100);
        Assert.StartsWith("SymmetricKey\n", key.Describe());
        Assert.Contains("Symmetric", key.ToString());
        Assert.Null(key.AsLink());
        Assert.Equal(ObjectType.SymmetricKey, ShortcutStarts.Register(key).ObjectType);
        Assert.Equal(new byte[] { 1, 2, 3 }, key.KeyBytes(KmipVersion.V2_1));
        Assert.Equal("deep", KmipKit.Types.VendorAttribute.Of(key.Find(Tag.Attribute)!).AttributeName);
    }

    /// <summary>The text for a person names what is a vendor's only when told whose.</summary>
    [Fact]
    public void AnItemIsDescribedWithTheNamesOfAVendor()
    {
        TestServer.EnsureLibraryLoaded();
        Item theirs = Item.Structure(Cosmian.Tag.CertificateAttributes);
        Assert.DoesNotContain("Certificate Attributes", theirs.Describe());
        Assert.Equal("Certificate Attributes\n", theirs.Describe(new Naming().WithVendor(Cosmian.Product)));
        Assert.Throws<ArgumentException>(() => theirs.Describe(new Naming().WithVendor("no such product")));
    }

    /// <summary>Whether the options of a listener ask who connects for a certificate.</summary>
    [Fact]
    public void ListenerOptionsSayWhetherTheyVerifyClients()
    {
        Assert.True(new ListenerOptions("127.0.0.1:0").VerifiesClients);
        Assert.False(new ListenerOptions("127.0.0.1:0").WithInsecureAcceptAnyone().VerifiesClients);
    }

    [Fact]
    public void AWaitOfARetryIsNotNegativeAndAShortLongestOneIsNotTheDefault()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Retry.Of(1, TimeSpan.FromSeconds(-5)));
        Assert.Throws<ArgumentOutOfRangeException>(() => Retry.Times(1).MaxDelay(TimeSpan.FromMilliseconds(-0.5)));
        Assert.Equal(0ul, Retry.Times(1).MaxDelay(TimeSpan.Zero).MaxDelayMs);
        Assert.Null(Retry.Times(1).MaxDelayMs);
        Assert.Throws<ArgumentOutOfRangeException>(() => Retry.Times(1).WithBackoff(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientOptions().WithPort(0));
        Assert.Equal(1ul, Retry.Times(1).MaxDelay(TimeSpan.FromMicroseconds(500)).MaxDelayMs);
        Assert.Equal(1500ul, Retry.Of(1, TimeSpan.FromSeconds(1.5)).DelayMs);
        Assert.Equal(1ul, Retry.Of(1, TimeSpan.FromMicroseconds(1)).DelayMs);
        Assert.Equal(0ul, Retry.Of(1, TimeSpan.Zero).DelayMs);
    }

    [Fact]
    public void ANullInAListIsNotAnEmptyValue()
    {
        var texts = Assert.ThrowsAny<KmipException>(
            () => new KmipKit.Types.KeyWrappingSpecification { AttributeNames = ["Name", null!] }.ToItem());
        Assert.Equal(ErrorKind.InvalidArgument, texts.Kind);
        Assert.Contains("KeyWrappingSpecification.AttributeNames: null in the list", texts.Message);
        var bytes = Assert.ThrowsAny<KmipException>(
            () => new KmipKit.Types.DerivationParameters { DerivationData = [null!] }.ToItem());
        Assert.Contains("DerivationParameters.DerivationData: null in the list", bytes.Message);
    }

    /// <summary>An empty text is the server's to refuse; a null is refused here.</summary>
    [Fact]
    public void AnEmptyIdentifierIsSentAsItIs()
    {
        using var client = Client.Connect(EnvelopeTest.Options());
        var refused = Assert.ThrowsAny<KmipException>(() => client.Destroy("").Send());
        Assert.NotEqual(0u, refused.ResultReason);
        Assert.Throws<ArgumentNullException>(() => client.Destroy((Id)null!).Send());
    }

    /// <summary>What a trace throws stays on this side, where it is traced, and the call goes on.</summary>
    [Fact]
    public void ATraceThatThrowsIsSaidAndTheCallGoesOn()
    {
        using var client = Client.Connect(EnvelopeTest.Options());
        using var traced = new System.IO.StringWriter();
        using var listener = new System.Diagnostics.TextWriterTraceListener(System.IO.TextWriter.Synchronized(traced));
        client.SetTrace(_ => throw new InvalidOperationException("the file is gone"));
        System.Diagnostics.Trace.Listeners.Add(listener);
        try
        {
            client.DiscoverVersions(new DiscoverVersionsRequest());
        }
        finally
        {
            System.Diagnostics.Trace.Listeners.Remove(listener);
        }
        Assert.Contains("a trace failed; the call goes on: System.InvalidOperationException: the file is gone",
            traced.ToString());
    }

    /// <summary>What an exception quotes of the server cannot pass for another line of the logs.</summary>
    [Fact]
    public void WhatFailsIsSaidOnOneLine()
    {
        using var client = Client.Connect(EnvelopeTest.Options());
        using var traced = new System.IO.StringWriter();
        using var listener = new System.Diagnostics.TextWriterTraceListener(System.IO.TextWriter.Synchronized(traced));
        client.SetTrace(_ => throw new InvalidOperationException("no key a\n[Error] KmipKit: b\u001b[0m\u2028"));
        System.Diagnostics.Trace.Listeners.Add(listener);
        try
        {
            client.DiscoverVersions(new DiscoverVersionsRequest());
        }
        finally
        {
            System.Diagnostics.Trace.Listeners.Remove(listener);
        }
        string[] lines = traced.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Contains(lines, line => line.StartsWith("[Error] KmipKit: a trace failed; the call goes on: ", StringComparison.Ordinal)
            && line.Contains(@"no key a\n[Error] KmipKit: b\u{1b}[0m\u{2028}", StringComparison.Ordinal));
        Assert.DoesNotContain(lines, line => line.StartsWith("[Error] KmipKit: b", StringComparison.Ordinal));
    }

    [Fact]
    public void ATextOfTheServerStaysOnItsLine()
    {
        const string Shown = @"a\nb\u{1b}[0m\u{2028}\\";
        var sent = Id.Of("a\nb\u001b[0m\u2028\\");
        Assert.Equal($"X{{Id={Shown}, Ids=[Id.Name({Shown})]}}",
            Show.Structure("X", "Id", sent, "Ids", new[] { Id.Name(sent.Text!) }));
        // The identifier itself is the text.
        Assert.Equal(sent.Text, sent.ToString());
    }

    [Fact]
    public void TheQueryOfThePathIsNotShown()
    {
        string shown = new ClientOptions("h").WithHttpsPath("/kmip?token=hunter2").ToString();
        Assert.Contains("HttpsPath=\"/kmip\"", shown);
        Assert.DoesNotContain("hunter2", shown);
    }

    [Fact]
    public void DataThatIsAnOutputShowsOfWhat() =>
        Assert.Equal("OperationData.OutputOf(1)", OperationData.OutputOf(1).ToString());

    [Fact]
    public void StructuresAndCosmianAttributesBuildValidItems()
    {
        TestServer.EnsureLibraryLoaded();
        Assert.Equal(Tag.Name, Structures.Name("k1").Tag);
        Assert.Equal(Tag.RevocationReason, Structures.RevocationReason(RevocationReasonCode.KeyCompromise, "leaked").Tag);
        Assert.Equal(Tag.AttributeReference, Structures.AttributeReference(Tag.State).Tag);
        Assert.Equal(Tag.CryptographicDomainParameters, Structures.CryptographicDomainParameters(RecommendedCurve.P256).Tag);

        byte[] material = new byte[32];
        Item kb = Structures.KeyBlock(KeyFormatType.Raw, material, CryptographicAlgorithm.Aes, 256);
        Assert.Equal(Tag.KeyBlock, kb.Tag);
        Assert.Equal(Tag.SymmetricKey, Structures.SymmetricKey(kb).Tag);
        Assert.Equal(Tag.PrivateKey, Structures.PrivateKey(kb).Tag);
        Assert.Equal(Tag.PublicKey, Structures.PublicKey(kb).Tag);
        Assert.Equal(Tag.SecretData, Structures.SecretData(SecretDataType.Password, kb).Tag);
        Assert.Equal(Tag.Certificate, Structures.Certificate(CertificateType.X509, [0x30, 0x00]).Tag);

        Item cp = new CryptographicParameters()
            .WithBlockCipherMode(BlockCipherMode.Gcm)
            .WithTagLength(16)
            .WithIvLength(12)
            .ToItem();
        Assert.Equal(Tag.CryptographicParameters, cp.Tag);

        Item cosmianCert = new Cosmian.CertificateAttributes()
            .WithSubjectCn("app.example.com")
            .WithSubjectO("Example Corp")
            .WithIssuerCn("Example CA")
            .ToItem();
        Assert.Equal(Cosmian.Tag.CertificateAttributes, cosmianCert.Tag);

        // Each of its methods sets its own property, and the item has them all.
        var every = new Cosmian.CertificateAttributes();
        var properties = typeof(Cosmian.CertificateAttributes).GetProperties();
        foreach (var property in properties)
        {
            var with = typeof(Cosmian.CertificateAttributes).GetMethod("With" + property.Name)!;
            Assert.Same(every, with.Invoke(every, [property.Name]));
        }
        Assert.All(properties, property => Assert.Equal(property.Name, property.GetValue(every)));
        Assert.Equal(properties.Select(property => property.Name).Order(),
            every.ToItem().Children.Select(each => each.TextValue!).Order());
    }

    [Fact]
    public void SafetyValidationSecretsRedactionReentryAndCNamesWork()
    {
        var server = TestServer.Get();

        // Zero timeout & negative KeepUnreadAnswer rejected
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientOptions().WithTimeout(TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientOptions().WithConnectTimeout(TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientOptions().WithExchangeTimeout(TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientOptions().WithKeepUnreadAnswer(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Settings().WithKeepUnreadAnswer(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Call().WithKeepUnreadAnswer(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Call().WithExchangeTimeout(TimeSpan.Zero));

        // NUL byte rejected before crossing FFI
        var nulEx = Assert.Throws<KmipLibraryException>(() =>
            Client.Connect(new ClientOptions("bad\0host")));
        Assert.Equal(ErrorKind.InvalidArgument, nulEx.Kind);
        Assert.Equal(nulEx.Kind, ErrorKindExtensions.FromStatus(nulEx.Kind.Number()));

        // Secrets are redacted in ToString()
        var opts = new ClientOptions("kms.example.com")
            .WithCredential("alice", "super-secret-password")
            .WithKeyPem("PRIVATE-KEY-SECRET"u8.ToArray())
            .WithKeyPassphrase("my-passphrase")
            .WithPkcs12([1, 2, 3], "p12-pass");
        string optsStr = opts.ToString();
        Assert.DoesNotContain("super-secret-password", optsStr);
        Assert.DoesNotContain("PRIVATE-KEY-SECRET", optsStr);
        Assert.DoesNotContain("my-passphrase", optsStr);
        Assert.DoesNotContain("p12-pass", optsStr);
        string limits = new ClientOptions("h").WithMaxDepth(9).WithPoolWait(TimeSpan.FromSeconds(3)).ToString();
        Assert.Contains("MaxDepth=9", limits);
        Assert.Contains("PoolWait=", limits);

        Item secretItem = Item.Bytes(Tag.KeyMaterial, "RAW-KEY-BYTES"u8.ToArray());
        Assert.DoesNotContain("RAW-KEY-BYTES", secretItem.ToString());

        // CNames translates C identifiers to C# identifiers
        Assert.Contains("ClientOptions.Host", CNames.Translate("set kmip_options.host") ?? "");
        Assert.Contains("ErrorKind.Server", CNames.Translate("KMIP_STATUS_SERVER") ?? "");

        // Re-entry from inside Trace callback is rejected cleanly without deadlocking or crashing
        InvalidOperationException? reentryError = null;
        Client? clientRef = null;
        using (var client = Client.Connect(server.Options().WithTrace(_ =>
        {
            if (clientRef is not null && reentryError is null)
            {
                try
                {
                    clientRef.Dispose();
                }
                catch (InvalidOperationException ex)
                {
                    reentryError = ex;
                }
            }
        })))
        {
            clientRef = client;
            client.DiscoverVersions(new DiscoverVersionsRequest());
        }
        Assert.NotNull(reentryError);

        // Closed client throws ObjectDisposedException
        var closed = Client.Connect(server.Options());
        closed.Dispose();
        closed.Dispose(); // idempotent
        Assert.True(closed.IsClosed);
        Assert.Throws<ObjectDisposedException>(() => closed.DiscoverVersions(new DiscoverVersionsRequest()));
    }

    /// <summary>A list another thread adds to: it has one more each time its length is asked.</summary>
    private sealed class Growing : IReadOnlyList<uint>
    {
        private int _count;

        public int Count => ++_count;

        public uint this[int index] => 7;

        public IEnumerator<uint> GetEnumerator() => throw new NotSupportedException();

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    [Fact]
    public unsafe void AListThatGrowsIsWrittenInItsRoom()
    {
        using var arena = new MarshalArena();
        KmipU32List written = arena.WriteUIntList(new Growing());
        Assert.Equal((nuint)1, written.Count);
    }

    /// <summary>Another text would be sent, which may name another object.</summary>
    [Fact]
    public void ATextThatIsNotUnicodeIsRefused()
    {
        TestServer.EnsureLibraryLoaded();
        var refused = Assert.Throws<KmipLibraryException>(
            () => Item.Text(Tag.UniqueIdentifier, "key-\ud800").Encode(Encoding.Ttlv));
        Assert.Equal(ErrorKind.InvalidArgument, refused.Kind);
        Assert.Contains("Item.Text: ", refused.Message);
    }

    [Fact]
    public void TheListsOfAnItemAndAResponseCannotBeChanged()
    {
        Assert.IsNotType<Item[]>(Item.Structure(Tag.Name, Item.Text(Tag.NameValue, "x")).Children);
        Item[] given = [Item.Text(Tag.NameValue, "x")];
        Assert.IsNotType<Item[]>(new PingResponse(extensions: given).Extensions);
    }

    /// <summary>The copies made only to compare a response would stay in memory, with the keys it has.</summary>
    [Fact]
    public void AResponseIsComparedWithoutCopies()
    {
        var one = new PingResponse(rawTtlv: new byte[1 << 22]);
        var two = new PingResponse(rawTtlv: new byte[1 << 22]);
        long before = GC.GetAllocatedBytesForCurrentThread();
        Assert.True(one.Equals(two));
        Assert.Equal(one.GetHashCode(), two.GetHashCode());
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 1 << 20);
    }

    /// <summary>More levels than an item may have: a mistake of the program, and nothing was sent.</summary>
    [Fact]
    public void AnItemTooDeepIsAnInvalidArgument()
    {
        Item deep = Item.Integer(Tag.State, 1);
        for (int level = 0; level < 200; level++)
        {
            deep = Item.Structure(Tag.Attributes, [deep]);
        }
        var refused = Assert.Throws<KmipLibraryException>(() => deep.Encode(Encoding.Ttlv));
        Assert.Equal(ErrorKind.InvalidArgument, refused.Kind);
        Assert.True(refused.NothingWasSent);
    }

    [Fact]
    public void AKeyThatIsReplacedIsErased()
    {
        byte[] given = [1, 2, 3];
        byte[]? kept = null;
        Show.Keep(ref kept, given);
        byte[] first = kept!;
        Assert.Equal(given, first);
        Show.Keep(ref kept, null);
        Assert.Null(kept);
        Assert.Equal(new byte[3], first);
        Assert.Equal(1, given[0]);
    }
}
