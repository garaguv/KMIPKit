#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using KmipKit.Types;
using Xunit;
using static KmipKit.Tests.Cases;

namespace KmipKit.Tests;

/// <summary>The common tests: one for each case of tests/common/cases.txt, under the same name in every language
/// (docs/testing.md#the-common-tests). Those that were here before are in the other files.</summary>
public sealed class CommonCasesTest
{
    // Some cases use no server, and a server is what loads the library in the other tests.
    static CommonCasesTest() => TestServer.EnsureLibraryLoaded();

    /// <summary>A transport of the program, which keeps the messages it is given and answers as
    /// <c>answer</c> says.</summary>
    private sealed class InMemory(Func<byte[], byte[]>? answer = null) : ITransport, IAsyncTransport
    {
        internal List<Item> Sent { get; } = [];

        internal static byte[] Respond(byte[] request) => Kmip.Respond(new Handler(), request).Bytes;

        Encoding ITransport.Encoding => Encoding.Ttlv;

        public byte[] Exchange(byte[] request)
        {
            Sent.Add(Item.Decode(Encoding.Ttlv, request));
            return (answer ?? Respond)(request);
        }

        public Task<byte[]> ExchangeAsync(byte[] request) => Task.FromResult(Exchange(request));

        public void Dispose()
        {
        }
    }

    private static (Client Client, List<Item> Sent) Connected(
        Func<byte[], byte[]>? answer = null, KmipVersion? version = null)
    {
        var transport = new InMemory(answer);
        return (Client.Over(transport, version ?? KmipVersion.V2_1), transport.Sent);
    }

    private static KmipException Fails(ErrorKind kind, Action task)
    {
        KmipException failed = Assert.ThrowsAny<KmipException>(task);
        Assert.Equal(kind, failed.Kind);
        return failed;
    }

    private static string Utf8(string digits) => System.Text.Encoding.UTF8.GetString(Unhex(digits));

    /// <summary>The Unique Identifier of each request of a message; null if it has none.</summary>
    private static string?[] Identifiers(Item message) =>
        [.. message.ChildrenWith(Tag.BatchItem)
            .Select(each => each.Child(Tag.RequestPayload)!.Child(Tag.UniqueIdentifier)?.TextValue)];

    // Items, structures and requests.

    private static Item Make(string type, string value)
    {
        const uint tag = Tag.Comment;
        CultureInfo culture = CultureInfo.InvariantCulture;
        return type switch
        {
            "integer" => Item.Integer(tag, int.Parse(value, culture)),
            "long" => Item.LongInteger(tag, long.Parse(value, culture)),
            "big" => Item.BigInteger(tag, Unhex(value)),
            "number" => Item.BigInteger(
                tag, System.Numerics.BigInteger.Parse(value, culture).ToByteArray(isBigEndian: true)),
            "enumeration" => Item.Enumeration(tag, uint.Parse(value, culture)),
            "boolean" => Item.Bool(tag, bool.Parse(value)),
            "text" => Item.Text(tag, Utf8(value)),
            "bytes" => Item.Bytes(tag, Unhex(value)),
            "date" => Item.DateTime(tag, long.Parse(value, culture)),
            "interval" => Item.Interval(tag, uint.Parse(value, culture)),
            "date-micros" => Item.DateTimeExtended(tag, long.Parse(value, culture)),
            "identifier" => Item.Identifier(tag, Utf8(value)),
            "reference" => Item.Reference(tag, Utf8(value)),
            "name-reference" => Item.NameReference(tag, Utf8(value)),
            _ => throw new ArgumentException(type, nameof(type)),
        };
    }

    private static string? Value(string type, Item item)
    {
        CultureInfo culture = CultureInfo.InvariantCulture;
        switch (type)
        {
            case "integer": return item.IntegerValue?.ToString(culture);
            case "long": return item.LongValue?.ToString(culture);
            case "enumeration": return item.EnumerationValue?.ToString(culture);
            case "boolean": return item.BooleanValue == true ? "true" : "false";
            case "date" or "date-micros": return item.DateTimeValue?.ToString(culture);
            case "interval": return item.IntervalValue?.ToString(culture);
            default:
                byte[] bytes = item.BytesValue ?? System.Text.Encoding.UTF8.GetBytes(item.TextValue!);
                return bytes.Length == 0 ? "-" : Convert.ToHexString(bytes).ToLowerInvariant();
        }
    }

    [Fact]
    public void CommonItemWrittenAndRead()
    {
        foreach (string[] row in Rows("item_written_and_read"))
        {
            byte[] written = Unhex(row[2]);
            Assert.Equal(written, Make(row[0], row[1]).Encode(Encoding.Ttlv));
            Item read = Item.Decode(Encoding.Ttlv, written);
            Assert.Equal(row[1], Value(row[0], read));
            Assert.Equal(written, read.Encode(Encoding.Ttlv));
        }
    }

    [Fact]
    public void CommonItemEqualToAnother()
    {
        foreach (string[] row in Rows("item_equal_to_another"))
        {
            Item one = Make(row[0], row[1]), other = Make(row[2], row[3]);
            bool equal = row[4] == "equal";
            Assert.True(equal == one.Equals(other), string.Join(' ', row));
            Assert.True(
                equal == Item.Structure(Tag.Attributes, one).Equals(Item.Structure(Tag.Attributes, other)),
                string.Join(' ', row));
        }
    }

    [Fact]
    public void CommonItemReadWithinLimits()
    {
        foreach (string[] row in Rows("item_read_within_limits"))
        {
            Item Read() => Item.Decode(Encoding.Ttlv, Unhex(row[0]), null,
                nuint.Parse(row[1], CultureInfo.InvariantCulture), nuint.Parse(row[2], CultureInfo.InvariantCulture),
                nuint.Parse(row[3], CultureInfo.InvariantCulture));
            if (row[4] == "read")
            {
                Read();
            }
            else
            {
                Assert.Contains(row[4].Replace('_', ' '), Assert.ThrowsAny<KmipException>(Read).Message);
            }
        }
    }

    [Fact]
    public void CommonItemShownToAPerson()
    {
        List<Item> all = [.. Rows("item_shown_to_a_person").Select(row => Item.Decode(Encoding.Ttlv, Unhex(row[0])))];
        Item many = Item.Structure(
            Tag.Attributes, [.. Enumerable.Repeat(Item.Bytes(Tag.Data, []), 50_000), all[0]]);
        foreach (Item item in all.Append(many))
        {
            Assert.Contains("hidden", item.Describe());
            Assert.DoesNotContain("s3cr3t", item.Describe());
            Assert.DoesNotContain("s3cr3t", item.ToString());
        }
        string[] lines = many.Describe().TrimEnd('\n').Split('\n');
        Assert.Equal($"... (cut at 1 MiB, {50_002 - (lines.Length - 1)} items not shown whole)", lines[^1]);
    }

    /// <summary>A server that asks once, and what it is answered.</summary>
    private sealed class Asking(nuint most) : ITransport, IResponder
    {
        private byte[]? _request = Unhex(Rows("message_of_too_many_items")[0][0]);

        internal string Answer { get; private set; } = "";

        public nuint MaxMessageItems => most;

        public byte[] Exchange(byte[] request) => Kmip.Respond(new Handler(), request).Bytes;

        public byte[]? Receive()
        {
            byte[]? next = _request;
            _request = null;
            return next;
        }

        public void Reply(byte[] response) => Answer = System.Text.Encoding.Latin1.GetString(response);
    }

    [Fact]
    public void CommonMessageOfTooManyItems()
    {
        TestServer server = TestServer.Get();
        var refused = Assert.ThrowsAny<KmipException>(
            () => Client.Connect(server.Options().WithMaxMessageItems(2)));
        Assert.Equal(ErrorKind.InvalidResponse, refused.Kind);
        Assert.Equal(TtlvProblem.TooManyItems, refused.Values!.TtlvProblem);
        foreach (nuint most in new nuint[] { 0, 2 })
        {
            var asking = new Asking(most);
            using (var client = Client.Over(asking, KmipVersion.V2_1))
            {
                Assert.Equal(ServeEnd.Closed, client.Serve(new Handler()));
            }
            Assert.Equal(most == 2, asking.Answer.Contains("item limit", StringComparison.Ordinal));
        }
    }

    [Fact]
    public void CommonItemOfPkcs11ByItsName()
    {
        foreach (string[] row in Rows("item_of_pkcs11_by_its_name"))
        {
            Encoding encoding = row[0] == "xml" ? Encoding.Xml : Encoding.Json;
            byte[] text = Unhex(row[1]);
            if (row[3] == "refused")
            {
                Fails(ErrorKind.InvalidArgument, () => Item.Decode(encoding, text));
                continue;
            }
            Item item = Item.Decode(encoding, text);
            Assert.Equal(Unhex(row[2]), item.Encode(Encoding.Ttlv));
            Assert.Contains(row[3], System.Text.Encoding.UTF8.GetString(item.Encode(encoding)));
        }
    }

    [Fact]
    public void CommonItemTextThatIsNoText()
    {
        Fails(ErrorKind.InvalidArgument, () => Item.Text(Tag.Comment, "a\ud800").Encode(Encoding.Ttlv));
        (Client client, List<Item> sent) = Connected();
        using (client)
        {
            Fails(ErrorKind.InvalidArgument, () => client.Destroy("a\ud800").Send());
        }
        Assert.Empty(sent);
    }

    [Fact]
    public void CommonPayloadAsAnItem()
    {
        const KmipVersion version = KmipVersion.V2_1;
        foreach (string[] row in Rows("payload_as_an_item"))
        {
            Item item = Item.Decode(Encoding.Ttlv, Unhex(row[1]));
            (Id? id, Item made) = row[0] switch
            {
                "get-request" => Both(GetRequest.FromItem(item, version), r => r.UniqueIdentifier),
                "encrypt-request" => Both(EncryptRequest.FromItem(item, version), r => r.UniqueIdentifier),
                "get-response" => (GetResponse.FromItem(item, version).UniqueIdentifier,
                    GetResponse.FromItem(item, version).ToItem(version)),
                _ => (EncryptResponse.FromItem(item, version).UniqueIdentifier,
                    EncryptResponse.FromItem(item, version).ToItem(version)),
            };
            Assert.Equal(Id.Of("a-key"), id);
            Assert.Equal(row[1], Hex(made));
            if (row[0] == "get-request")
            {
                Fails(ErrorKind.InvalidArgument, () => CreateRequest.FromItem(item, version));
                Fails(ErrorKind.InvalidArgument, () => GetResponse.FromItem(item, version));
            }
        }
        GetRequest byName = new GetRequest().WithUniqueIdentifier(Id.Name("a name"));
        Assert.True(Fails(ErrorKind.InvalidRequest, () => byName.ToItem(version)).IsNotInVersion);

        static (Id?, Item) Both<T>(T read, Func<T, Id?> id) where T : Request => (id(read), read.ToItem(version));
    }

    [Fact]
    public void CommonNamesOfTheStandard()
    {
        (string, KmipVersion)[] versions =
            [("2.0", KmipVersion.V2_0), ("2.1", KmipVersion.V2_1), ("3.0", KmipVersion.V3_0)];
        foreach (string[] row in Rows("names_of_the_standard"))
        {
            string name = System.Text.Encoding.UTF8.GetString(Unhex(row[1]));
            uint? expected = row[2] == "-" ? null : Convert.ToUInt32(row[2], 16);
            if (row[0] == "tag")
            {
                Assert.Equal(expected ?? 0, Kmip.TagFromName(name));
                continue;
            }
            uint tag = Convert.ToUInt32(row[0], 16);
            Assert.Equal(expected, Kmip.ValueFromName(tag, name));
            foreach ((string written, KmipVersion version) in versions)
            {
                if (expected is uint value)
                {
                    Assert.Equal(row[3].Split(',').Contains(written), Kmip.ValueInVersion(tag, value, version));
                }
                Assert.False(Kmip.ValueInVersion(tag, 0x7777, version));
            }
        }
    }

    [Fact]
    public void CommonNamesInJsonAndXml()
    {
        foreach (string[] row in Rows("names_in_json_and_xml"))
        {
            uint number = Convert.ToUInt32(row[1], 16);
            if (row[0] == "list")
            {
                string values = string.Join(",", Kmip.ValuesOf(number).Select(value => value.ToString("x")));
                Assert.Equal(row[2], values.Length == 0 ? "-" : values);
                continue;
            }
            string? name = row[2] == "-" ? null : Utf8(row[2]);
            string? wireName = row[3] == "-" ? null : Utf8(row[3]);
            if (row[0] == "tag")
            {
                Assert.Equal(name, Kmip.TagName(number));
                Assert.Equal(wireName, Kmip.TagWireName(number));
            }
            else
            {
                uint tag = Convert.ToUInt32(row[0], 16);
                Assert.Equal(name, Kmip.ValueName(tag, number));
                Assert.Equal(wireName, Kmip.ValueWireName(tag, number));
            }
        }
        IReadOnlyList<uint> tags = Kmip.AllTags();
        Assert.NotEmpty(tags);
        Assert.Equal(tags.Distinct().Order(), tags);
        foreach (uint tag in tags)
        {
            Assert.Equal(tag, Kmip.TagFromName(Kmip.TagWireName(tag)!));
            foreach (uint value in Kmip.ValuesOf(tag))
            {
                Assert.Equal(value, Kmip.ValueFromName(tag, Kmip.ValueWireName(tag, value)!));
            }
        }
    }

    [Fact]
    public void CommonMessageWithItsHeader()
    {
        List<string[]> lines = [.. Rows("message_with_its_header")];
        var header = new RequestHeader
        {
            Version = KmipVersion.V2_1, MaximumResponseSize = 4096,
            ClientCorrelationValue = "a-call", ServerCorrelationValue = "a-log",
            AsynchronousIndicator = AsynchronousIndicator.Optional, AttestationCapableIndicator = true,
            AttestationTypes = [AttestationType.TpmQuote],
            Credentials = [new CredentialUsernameAndPassword { Username = "ana", Password = "a-word" }],
            BatchErrorContinuationOption = BatchErrorContinuationOption.Continue,
            BatchOrderOption = true, TimeStamp = 1_700_000_000,
        };
        var batch = new RequestBatchItem
        {
            Operation = Operation.Destroy, UniqueBatchItemId = [1],
            Payload = new DestroyRequest().WithUniqueIdentifier("a-key").ToItem(KmipVersion.V2_1).Children,
        };
        var request = new RequestMessage { Header = header, BatchItems = [batch] };
        Assert.Equal(lines[0][0], Hex(request.ToItem()));
        Assert.DoesNotContain("a-word", request.ToString());

        var answer = ResponseMessage.Of(Item.Decode(Encoding.Ttlv, Unhex(lines[1][0])));
        ResponseHeader said = answer.Header;
        Assert.Equal(KmipVersion.V2_1, said.Version);
        Assert.Equal(1_700_000_000L, said.TimeStamp);
        Assert.Equal(new Nonce { Id = [10], Value = [11] }, said.Nonce);
        Assert.Equal([12], said.ServerHashedPassword!);
        Assert.Equal(AttestationType.TpmQuote, Assert.Single(said.AttestationTypes));
        Assert.Equal("a-call", said.ClientCorrelationValue);
        Assert.Equal("a-log", said.ServerCorrelationValue);
        ResponseBatchItem result = Assert.Single(answer.BatchItems);
        Assert.Equal(Operation.Destroy, result.Operation);
        Assert.Equal([1], result.UniqueBatchItemId!);
        Assert.Equal(ResultStatus.Success, result.ResultStatus);
        Assert.Equal(Id.Of("a-key"),
            DestroyResponse.FromItem(result.Payload!, said.Version).UniqueIdentifier);
    }

    [Fact]
    public void CommonMessageAsItsType()
    {
        foreach (string[] row in Rows("message_as_its_type"))
        {
            Item Again(Item item) => row[0] switch
            {
                "request" => RequestMessage.Of(item).ToItem(),
                "response" => ResponseMessage.Of(item).ToItem(),
                "request_header" => RequestHeader.Of(item).ToItem(),
                _ => ResponseHeader.Of(item).ToItem(),
            };
            Item item = Item.Decode(Encoding.Ttlv, Unhex(row[1]));
            if (row[2] == "read_only")
            {
                ResponseMessage read = ResponseMessage.Of(item);
                Assert.Equal(ResultStatus.OperationFailed, read.BatchItems![0].ResultStatus);
                Assert.Equal(0u, read.BatchItems[0].ResultReason);
                Assert.Contains("Result Reason", Assert.ThrowsAny<KmipException>(() => read.ToItem()).Message);
                continue;
            }
            if (row[2] == "refused")
            {
                Assert.ThrowsAny<KmipException>(() => Again(item));
                continue;
            }
            Item made = Again(item);
            string expected = row[2] == "same" ? row[1] : row[2];
            Assert.Equal(expected, Hex(made));
            foreach (Encoding encoding in new[] { Encoding.Json, Encoding.Xml })
            {
                Assert.Equal(expected, Hex(Again(Item.Decode(encoding, made.Encode(encoding)))));
            }
        }
        var result = new ResponseBatchItem { Operation = Operation.Destroy };
        var header = new ResponseHeader { Version = KmipVersion.V2_1 };
        Item wrapper = new DestroyRequest().WithUniqueIdentifier("a-key").ToItem(KmipVersion.V2_1);
        var wrapped = new RequestBatchItem { Operation = Operation.Destroy, Payload = [wrapper] };
        Assert.Contains("ResultStatus", Assert.ThrowsAny<KmipException>(() => result.ToItem()).Message);
        Assert.Contains("TimeStamp", Assert.ThrowsAny<KmipException>(() => header.ToItem()).Message);
        Assert.ThrowsAny<KmipException>(() => wrapped.ToItem());
    }

    [Fact]
    public void CommonStructureMissingOrUnexpected()
    {
        foreach (string[] row in Rows("structure_missing_or_unexpected"))
        {
            Item item = Item.Decode(Encoding.Ttlv, Unhex(row[0]));
            ErrorValues values = Assert.ThrowsAny<KmipException>(() => Name.Of(item)).Values!;
            Assert.Equal(Convert.ToUInt32(row[1], 16), values.Tag);
            Assert.Equal((row[2] == "missing", row[2] == "unexpected"), (values.Missing, values.Unexpected));
        }
    }

    [Fact]
    public void CommonVendorAttributeByItsName()
    {
        VendorAttributeName name = ("example", "tier");
        var written = new Dictionary<string, string>();
        foreach (string[] row in Rows("vendor_attribute_by_its_name"))
        {
            written[row[0]] = row[2];
            if (row[0] == "reference")
            {
                continue;
            }
            CultureInfo culture = CultureInfo.InvariantCulture;
            VendorAttributeValue value = row[0] switch
            {
                "text" => Utf8(row[1]),
                "integer" => int.Parse(row[1], culture),
                "boolean" => bool.Parse(row[1]),
                "date" => DateTimeOffset.FromUnixTimeSeconds(long.Parse(row[1], culture)),
                "bytes" => Unhex(row[1]),
                _ => Item.LongInteger(Tag.AttributeValue, long.Parse(row[1], culture)),
            };
            Attributes list = new Attributes().AddVendorAttribute(("other", "tier"), "x")
                .AddItem(Item.Structure(Tag.Attribute,
                    Item.Text(Tag.VendorIdentification, "example"), Item.Text(Tag.AttributeName, "tier")))
                .AddVendorAttribute(name, value);
            Assert.Equal(row[2], Hex(list.At(2)));
            Assert.Equal(row[2], Hex(Item.VendorAttribute(name, value)));
            Assert.EndsWith(Hex(list.VendorAttribute(name)!), row[2], StringComparison.Ordinal);
            Assert.Null(list.VendorAttribute(("example", "other")));
        }
        (Client client, List<Item> sent) = Connected();
        using (client)
        {
            Assert.ThrowsAny<KmipException>(() =>
                client.CreateSymmetricKey(CryptographicAlgorithm.Aes, 256, KeyPurpose.Encrypt).WithVendorAttribute(name, 365).Send());
            Assert.ThrowsAny<KmipException>(() => client.GetAttributes("key").WithAttribute(("example", "tier")).Send());
            Assert.ThrowsAny<KmipException>(() => client.DeleteAttribute("key", name).Send());
        }
        Assert.Equal(3, sent.Count);
        Assert.Contains(written["integer"], Hex(sent[0]), StringComparison.Ordinal);
        Assert.Contains(written["reference"], Hex(sent[1]), StringComparison.Ordinal);
        Assert.Contains(written["reference"], Hex(sent[2]), StringComparison.Ordinal);
        Fails(ErrorKind.InvalidArgument, () => Item.VendorAttribute(name, Item.Integer(Tag.Comment, 1)));
    }

    private static string Hex(Item item) => Convert.ToHexString(item.Encode(Encoding.Ttlv)).ToLowerInvariant();

    [Fact]
    public void CommonStructureWhereAnItemIsAsked()
    {
        var sent = new List<string>();
        (Client client, _) = Connected(request =>
        {
            sent.Add(Convert.ToHexString(request).ToLowerInvariant());
            return [];
        });
        GetRequest get = new GetRequest()
            .WithUniqueIdentifier("a-key")
            .WithKeyFormatType(KeyFormatType.Raw)
            .WithKeyWrappingSpecification(new KeyWrappingSpecification()
                .WithWrappingMethod(WrappingMethod.Encrypt)
                .WithEncryptionKeyInformation(new KeyInformation().WithUniqueIdentifier("kek")));
        // What a program of before wrote goes on compiling: null is that of an item.
        Assert.Null(new GetRequest().WithKeyWrappingSpecification(null).KeyWrappingSpecification);
        Assert.Null((Item?)(KmipStructure?)null);
        RevocationReason reason = new RevocationReason().WithCode(RevocationReasonCode.Superseded).WithMessage("old");
        using (client)
        {
            Assert.ThrowsAny<KmipException>(() => client.Send(get));
            Assert.ThrowsAny<KmipException>(() => client.Revoke("a-key", reason).Send());
            Assert.ThrowsAny<KmipException>(() => client.Retire("a-key", reason).WithState(State.Active).Send());
            Name name = new Name().WithValue("b-key").WithNameType(NameType.UninterpretedTextString);
            Assert.ThrowsAny<KmipException>(() => client.AddAttribute("a-key", name).Send());
            Assert.ThrowsAny<KmipException>(() => client.CreateAesKey(128, KeyPurpose.Encrypt).WithAttribute(name).Send());
            Certificate certificate = new Certificate()
                .WithCertificateType(CertificateType.X509).WithCertificateValue([1, 2]);
            Assert.ThrowsAny<KmipException>(() => client.Send(new ValidateRequest().WithCertificates([certificate])));
            client.AddCredential(new CredentialUsernameAndPassword().WithUsername("user").WithPassword("pass"));
            Assert.ThrowsAny<KmipException>(() => client.Send(get));
        }
        string[] expected = Rows("structure_where_an_item_is_asked").Select(row => row[1]).ToArray();
        Assert.Equal(expected.Length, sent.Count);
        Assert.Contains(expected[^1], sent[^1], StringComparison.Ordinal);
        foreach ((string message, string end) in sent.Zip(expected[..^1]))
        {
            Assert.EndsWith(end, message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void CommonAdjustmentOfEachType()
    {
        var sent = new List<string>();
        (Client client, _) = Connected(request =>
        {
            sent.Add(Convert.ToHexString(request).ToLowerInvariant());
            return [];
        });
        string[] expected = Rows("adjustment_of_each_type").Select(row => row[1]).ToArray();
        using (client)
        {
            foreach (string amount in expected)
            {
                AdjustAttributeRequest adjust = new AdjustAttributeRequest()
                    .WithUniqueIdentifier("a-key")
                    .WithAttributeReference(Structures.AttributeReference(Tag.ActivationDate))
                    .WithAdjustmentType(AdjustmentType.Increment)
                    .WithAdjustmentValue(Item.Decode(Encoding.Ttlv, Unhex(amount)));
                Assert.ThrowsAny<KmipException>(() => client.Send(adjust));
            }
        }
        Assert.Equal(expected.Length, sent.Count);
        foreach ((string message, string end) in sent.Zip(expected))
        {
            Assert.EndsWith(end, message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void CommonStructureThatIsRegistered()
    {
        string sent = "";
        (Client client, _) = Connected(request =>
        {
            sent = Convert.ToHexString(request).ToLowerInvariant();
            return [];
        });
        SymmetricKey key = new SymmetricKey().WithKeyBlock(new KeyBlock()
            .WithKeyFormatType(KeyFormatType.Raw)
            .WithKeyMaterial(Enumerable.Range(0, 16).Select(each => (byte)each).ToArray())
            .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
            .WithCryptographicLength(128));
        using (client)
        {
            Assert.ThrowsAny<KmipException>(() => client.Register(key).Send());
        }
        Assert.EndsWith(Rows("structure_that_is_registered").Single()[0], sent, StringComparison.Ordinal);
    }

    [Fact]
    public void CommonMessageExtensions()
    {
        Dictionary<string, string> written = Rows("message_extensions").ToDictionary(row => row[0], row => row[1]);
        var gold = new MessageExtension
        {
            VendorIdentification = "example",
            VendorExtension = [Item.Text(0x540001, "gold")],
        };
        var seven = new MessageExtension
        {
            VendorIdentification = "acme",
            CriticalityIndicator = true,
            VendorExtension = [Item.Integer(0x540002, 7)],
        };
        DestroyRequest destroy = new DestroyRequest().WithUniqueIdentifier("key");
        foreach (string kind in new[] { "read", "critical" })
        {
            var messages = new List<string>();
            (Client client, _) = Connected(request =>
            {
                messages.Add(Convert.ToHexString(request).ToLowerInvariant());
                return Unhex(written[kind]);
            });
            using (client)
            using (Batch batch = client.Batch())
            {
                Call call = new Call().WithMessageExtension(gold).WithMessageExtension(seven);
                if (kind == "read")
                {
                    Assert.Equal(Hex(gold.ToItem()), Hex(Assert.Single(client.Send(destroy, call).MessageExtensions).ToItem()));
                }
                else
                {
                    Assert.ThrowsAny<KmipException>(() => client.Send(destroy, call));
                }
                batch.Add(destroy);
                batch.MessageExtensions(batch.Add(destroy), [gold, seven]);
                // The answer has one item: only what was sent matters.
                Record.Exception(() => batch.Send());
            }
            Assert.Equal(2, messages.Count);
            foreach (string message in messages)
            {
                Assert.Equal(message.Length - written["request"].Length,
                    message.IndexOf(written["request"], StringComparison.Ordinal));
            }
        }
    }

    [Fact]
    public void CommonRefusalInAnotherVersion()
    {
        DestroyRequest destroy = new DestroyRequest().WithUniqueIdentifier("key");
        foreach (string[] row in Rows("refusal_in_another_version"))
        {
            (Client client, _) = Connected(_ => Unhex(row[1]));
            using (client)
            using (Batch batch = client.Batch())
            {
                batch.Add(destroy);
                foreach (Action ask in new Action[] { () => client.Send(destroy), () => batch.Send() })
                {
                    if (row[0] == "done")
                    {
                        Fails(ErrorKind.InvalidResponse, ask);
                        continue;
                    }
                    KmipException refused = Fails(ErrorKind.Server, ask);
                    Assert.Equal(ResultReason.InvalidMessage, refused.ResultReason);
                    Assert.Equal("it cannot be read", refused.ResultMessage);
                    Assert.Contains("it cannot be read", refused.Message, StringComparison.Ordinal);
                    Assert.Contains("KMIP 1.4", refused.Message, StringComparison.Ordinal);
                }
            }
        }
    }

    [Fact]
    public void CommonVendorOfTheProgram()
    {
        string path = Path.Combine(TestServer.RepositoryRoot(), "vendors", "example.yaml");
        string acme = Kmip.LoadVendor(path);
        Assert.Equal("Acme KMS", acme);
        Assert.Contains(acme, Kmip.VendorProducts());
        Naming names = new Naming().WithVendor(acme).WithVendorNames(true);
        foreach (string[] row in Rows("vendor_of_the_program"))
        {
            byte[] json = Item.Decode(Encoding.Ttlv, Unhex(row[0])).Encode(Encoding.Json, names);
            Assert.Contains(row[1], System.Text.Encoding.UTF8.GetString(json), StringComparison.Ordinal);
            Assert.Equal(row[0], Hex(Item.Decode(Encoding.Json, json, names)));
        }
        string text = File.ReadAllText(path);
        Assert.Equal(acme, Kmip.LoadVendorText(text));
        KmipException refused = Assert.ThrowsAny<KmipException>(
            () => Kmip.LoadVendorText(text.Replace("name: Rack Position", "name: Rack Place", StringComparison.Ordinal)));
        Assert.Equal(ErrorKind.InvalidArgument, refused.Kind);
        Assert.Contains("something else", refused.Message, StringComparison.Ordinal);
        string wrong = text.Replace("\"54A001\"", "\"420001\"", StringComparison.Ordinal)
            .Replace("8000A002", "00000002", StringComparison.Ordinal);
        string all = Assert.ThrowsAny<KmipException>(() => Kmip.LoadVendorText(wrong)).Message;
        Assert.Contains("420001", all, StringComparison.Ordinal);
        Assert.Contains("00000002", all, StringComparison.Ordinal);
    }

    [Fact]
    public void CommonVendorFileThatIsChecked()
    {
        string text = File.ReadAllText(Path.Combine(TestServer.RepositoryRoot(), "vendors", "example.yaml"))
            .Replace("product: Acme KMS", "product: Acme KMS that is checked", StringComparison.Ordinal);
        Kmip.ValidateVendor(text);
        Assert.DoesNotContain(Kmip.VendorProducts(), product => product.Contains("checked", StringComparison.Ordinal));
        string wrong = text.Replace("\"54A001\"", "\"420001\"", StringComparison.Ordinal)
            .Replace("8000A002", "00000002", StringComparison.Ordinal);
        List<string[]> rows = Rows("vendor_file_that_is_checked").ToList();
        foreach (Action check in (Action[])[() => Kmip.ValidateVendor(wrong), () => Kmip.LoadVendorText(wrong)])
        {
            KmipException refused = Fails(ErrorKind.InvalidArgument, check);
            Assert.Equal(rows.Count, refused.Problems.Count);
            Assert.True(refused.Problems[0].Line < refused.Problems[1].Line);
            foreach ((LoadProblem problem, string[] row) in refused.Problems.Zip(rows))
            {
                Assert.True(problem.Line > 0 && problem.Column > 0);
                Assert.Equal(row[0], problem.Key);
                Assert.Contains(row[1], problem.Message, StringComparison.Ordinal);
            }
        }
        Assert.Empty(Fails(ErrorKind.InvalidArgument, () => Item.Decode(Encoding.Json, [])).Problems);
    }

    [Fact]
    public void CommonSettingsAsANaming()
    {
        Naming names = new Settings
        {
            TagNames = TagNames.Hexadecimal,
            EnumerationNames = EnumerationNames.Hexadecimal,
            MaskNames = MaskNames.Number,
            ExtensionNames = ExtensionNames.ByName,
            JsonNumbers = JsonNumbers.Hexadecimal,
            JsonDateTimes = JsonDateTimes.Hexadecimal,
            StructureTypes = StructureTypes.Written,
            XmlNamespace = XmlNamespace.Written,
            TextReading = TextReading.Strict,
        }.ToNaming("Cosmian KMS");
        Naming plain = new Settings().ToNaming();
        byte[] username = "{\"tag\":\"username\",\"type\":\"TextString\",\"value\":\"x\"}"u8.ToArray();
        foreach (string[] row in Rows("settings_as_a_naming"))
        {
            Item item = Item.Decode(Encoding.Ttlv, Unhex(row[0]));
            Assert.Equal(Unhex(row[1]), item.Encode(Encoding.Json, names));
            Assert.Equal(Unhex(row[2]), item.Encode(Encoding.Xml, names));
            Assert.Equal(item.Encode(Encoding.Json), item.Encode(Encoding.Json, plain));
        }
        Fails(ErrorKind.InvalidArgument, () => Item.Decode(Encoding.Json, username, names));
        Assert.Equal(Spec.Tag.Username, Item.Decode(Encoding.Json, username, plain).Tag);
    }

    [Fact]
    public void CommonProfileThatIsRefused()
    {
        foreach (string[] row in Rows("profile_that_is_refused"))
        {
            string text = System.Text.Encoding.UTF8.GetString(Unhex(row[0]));
            string message = Assert.ThrowsAny<KmipException>(() => Profile.LoadText(text)).Message;
            Assert.Contains(row[1], message, StringComparison.Ordinal);
            Assert.DoesNotContain(message, c => char.IsControl(c) || c == 0x2028);
        }
    }

    [Fact]
    public void CommonRequestWithAnEmptyIdentifier()
    {
        (Client client, List<Item> sent) = Connected();
        using (client)
        using (Batch batch = client.Batch())
        {
            batch.Add(new DestroyRequest().WithUniqueIdentifier(""));
            batch.Add(new DestroyRequest());
            batch.Send();
        }
        Assert.Equal(["", null], Identifiers(sent[0]));
    }

    [Fact]
    public void CommonRequestWithAnEmptyText()
    {
        (Client client, List<Item> sent) = Connected();
        using (client)
        {
            foreach (Call call in (Call[])[new Call().WithClientCorrelationValue(""), new Call()])
            {
                Fails(ErrorKind.Server, () => client.Send(new DestroyRequest().WithUniqueIdentifier("a-key"), call));
            }
        }
        Item? given = sent[0].Child(Tag.RequestHeader)!.Child(Tag.ClientCorrelationValue);
        Assert.Equal("", given!.TextValue);
        Assert.Null(sent[1].Child(Tag.RequestHeader)!.Child(Tag.ClientCorrelationValue));
    }

    [Fact]
    public void CommonRequestWithLimitsOfZero()
    {
        (Client client, List<Item> sent) = Connected();
        using (client)
        {
            var size = new HeaderFields { MaximumResponseSize = 0 };
            Assert.ThrowsAny<ArgumentException>(() => client.Send(
                new DestroyRequest().WithUniqueIdentifier("a-key"), new Call().WithHeaderFields(size)));
            Assert.ThrowsAny<ArgumentException>(() => client.Send(
                new DestroyRequest().WithUniqueIdentifier("a-key"), new Call().WithExchangeTimeout(TimeSpan.Zero)));
        }
        Assert.Empty(sent);
    }

    [Fact]
    public void CommonRequestOfReProvision()
    {
        (Client client, List<Item> sent) = Connected();
        Item certificate = Structures.Certificate(CertificateType.X509, "der"u8.ToArray());
        using (client)
        {
            Fails(ErrorKind.Server, () => client.Send(new ReProvisionRequest { Certificate = certificate }));
        }
        Assert.Equal(Operation.ReProvision, sent[0].Find(Tag.Operation)!.EnumerationValue);
        Assert.Equal(certificate, sent[0].Find(Tag.Certificate));
    }

    [Fact]
    public void CommonHelpersTakeAReference()
    {
        byte[] wrappingKey = Unhex(Rows("helpers_take_a_reference").First()[0]);
        Id key = Id.Reference("k1");
        using var envelope = new Envelope(key);
        Assert.Equal(key, envelope.Key);
        Item reason = Structures.RevocationReason(RevocationReasonCode.Superseded);
        foreach (Action<Client> helper in (Action<Client>[])[
            client => client.Retire(key, reason).Send(),
            client => Byok.Wrap(client, key, Cloud.Aws, wrappingKey),
            client => JwsKey.Read(client, key),
            client => envelope.Seal(client, [1], [2])])
        {
            (Client client, List<Item> sent) = Connected(version: KmipVersion.V3_0);
            using (client)
            {
                Fails(ErrorKind.Server, () => helper(client));
            }
            Assert.Equal(Item.Reference(Tag.UniqueIdentifier, "k1"), sent[0].Find(Tag.UniqueIdentifier));
        }
    }

    [Fact]
    public void CommonAttributeReferenceOfATag()
    {
        byte[][] lines = [.. Rows("attribute_reference_of_a_tag").Select(row => Unhex(row[0]))];
        Assert.Equal(lines[0], Structures.AttributeReference(Tag.State).Encode(Encoding.Ttlv));
        Assert.Equal(lines[1], Structures.AttributeReference(("example", "tier")).Encode(Encoding.Ttlv));
    }

    [Fact]
    public void CommonLinkToAName()
    {
        const uint type = LinkType.ReplacementObjectLink;
        Item named = Item.Link(type, Id.Name("new-key"), KmipVersion.V3_0);
        Assert.Equal(Unhex(Rows("link_to_a_name").First()[0]), named.Encode(Encoding.Ttlv));
        Assert.Equal(Id.Name("new-key"), named.LinkedId());
        Assert.Equal("new-key", named.AsLink()!.Value.LinkedObject);
        Assert.Equal(Id.Of("new-key"), Item.Link(type, "new-key", KmipVersion.V2_1).LinkedId());
        Assert.Null(Structures.Name("new-key").LinkedId());
        Fails(ErrorKind.InvalidArgument, () => Item.Link(type, Id.Name("new-key"), KmipVersion.V2_1));
    }

    [Fact]
    public void CommonObjectTypeOfAnItem()
    {
        Item block = new KeyBlock { KeyFormatType = KeyFormatType.Raw, KeyMaterial = new byte[] { 1 } }.ToItem();
        Assert.Equal(ObjectType.SymmetricKey, Structures.SymmetricKey(block).ObjectType());
        Assert.Null(Structures.Name("a-key").ObjectType());
    }

    [Fact]
    public void CommonHeaderFieldsOverOthers()
    {
        var first = new HeaderFields { MaximumResponseSize = 4096, TimeStamp = TimeStamp.Now };
        var others = new HeaderFields
        {
            MaximumResponseSize = 512,
            AttestationCapable = true,
            AttestationTypes = [AttestationType.TpmQuote],
            ServerCorrelationValue = "srv-1",
            TimeStamp = TimeStamp.At,
            TimeStampAt = DateTimeOffset.FromUnixTimeSeconds(7),
        };
        HeaderFields both = first.Or(others);
        Assert.Equal(4096, both.MaximumResponseSize);
        Assert.True(both.AttestationCapable);
        Assert.Equal([AttestationType.TpmQuote], both.AttestationTypes!);
        Assert.Equal("srv-1", both.ServerCorrelationValue);
        Assert.Equal(TimeStamp.Now, both.TimeStamp);
        HeaderFields same = new HeaderFields().Or(others);
        Assert.Equal((512, TimeStamp.At, others.TimeStampAt), (same.MaximumResponseSize, same.TimeStamp, same.TimeStampAt));
        Assert.Null(new HeaderFields().Or(first).AttestationCapable);
    }

    [Fact]
    public void CommonStructureWithAZero()
    {
        foreach (int? length in (int?[])[0, null])
        {
            Item block = new KeyBlock
            {
                KeyFormatType = KeyFormatType.Raw,
                KeyMaterial = [1],
                CryptographicLength = length,
            }.ToItem();
            Assert.Equal(length is null, block.Child(Tag.CryptographicLength) is null);
            Assert.Equal(length, KeyBlock.Of(block).CryptographicLength);
            Item domain = new CryptographicDomainParameters { Qlength = length }.ToItem();
            Assert.Equal(length is null, domain.Child(Tag.Qlength) is null);
            Assert.Equal(length, CryptographicDomainParameters.Of(domain).Qlength);
        }
    }

    [Fact]
    public void CommonRequestWithAZeroInAText()
    {
        (Client client, List<Item> sent) = Connected();
        using (client)
        {
            const string text = "a\0b";
            Fails(ErrorKind.InvalidArgument, () => client.Destroy(text).Send());
            Fails(ErrorKind.InvalidArgument, () => client.Send(
                new DestroyRequest { UniqueIdentifier = "a-key" }, new Call().WithClientCorrelationValue(text)));
            Fails(ErrorKind.InvalidArgument,
                () => Item.Link(LinkType.ReplacementObjectLink, text, KmipVersion.V2_1));
        }
        Assert.Empty(sent);
    }

    [Fact]
    public void CommonSecretsAreNotShown()
    {
        byte[] secret = "hunter2"u8.ToArray();
        var password = new CredentialUsernameAndPassword { Username = "ana", Password = "hunter2" };
        Item secretData = Structures.SecretData(
            SecretDataType.Password, Structures.KeyBlock(KeyFormatType.Opaque, secret));
        var request = new RegisterRequest { ObjectType = ObjectType.SecretData, Object = secretData };
        ClientOptions options = new ClientOptions("localhost").WithPort(1).WithCredential(password.ToItem());
        (Client client, _) = Connected();
        using (client)
        {
            client.AddCredential(password.ToItem());
            object[] shown =
                [client.PreviewRequest(request), password, password.ToItem(), secretData, request, options, client];
            foreach (string text in shown.Select(each => each.ToString()!))
            {
                foreach (string each in (string[])["hunter2", Convert.ToHexString(secret),
                    BitConverter.ToString(secret), Convert.ToBase64String(secret).TrimEnd('=')])
                {
                    Assert.DoesNotContain(each, text, StringComparison.OrdinalIgnoreCase);
                }
            }
        }
    }

    /// <summary>What a line asks for: its parameters in TTLV, or the value of its algorithm.</summary>
    private static string ReadyToUse(string name, string[] args)
    {
        CultureInfo culture = CultureInfo.InvariantCulture;
        bool Yes(int at) => bool.Parse(args[at]);
        int Number(int at) => int.Parse(args[at], culture);
        uint Value(int at) => uint.Parse(args[at], culture);
        byte[]? Bytes(int at) => args[at] == "-" ? null : Unhex(args[at]);
        string Written(CryptographicParameters made) =>
            Convert.ToHexString(made.ToItem().Encode(Encoding.Ttlv)).ToLowerInvariant();
        return name switch
        {
            "aes_gcm" => Written(Parameters.AesGcm(Yes(0))),
            "aes_ccm" => Written(Parameters.AesCcm(ulong.Parse(args[0], culture), Number(1), Number(2), Yes(3))),
            "aes_cbc_pkcs5" => Written(Parameters.AesCbcPkcs5(Yes(0))),
            "aes_ctr" => Written(Parameters.AesCtr(Number(0), args[1] == "-" ? null : Number(1), Yes(2))),
            "aes_key_wrap" => Written(Parameters.AesKeyWrap(Yes(0))),
            "chacha20_poly1305" => Written(Parameters.Chacha20Poly1305(Yes(0))),
            "rsa_oaep" => Written(Parameters.RsaOaep(Value(0), Value(1), Bytes(2))),
            "rsa_pss" => Written(Parameters.RsaPss(Value(0), Number(1))),
            "rsa_pkcs1_v15" => Written(Parameters.RsaPkcs1V15(Value(0))),
            "ecdsa" => Written(Parameters.Ecdsa(Value(0))),
            "hmac" => Written(Parameters.Hmac(Value(0))),
            "cmac" => Written(Parameters.Cmac(Value(0))),
            "ml_dsa" => Written(Parameters.MlDsa(Value(0), Bytes(1), Yes(2))),
            "hash_ml_dsa" => Written(Parameters.HashMlDsa(Value(0), Bytes(1), Yes(2))),
            "slh_dsa" => Written(Parameters.SlhDsa(Value(0), Bytes(1), Yes(2))),
            "ml_kem_algorithm" => Parameters.MlKemAlgorithm(Number(0)).ToString(culture),
            "ml_dsa_algorithm" => Parameters.MlDsaAlgorithm(Number(0), Yes(1)).ToString(culture),
            "slh_dsa_algorithm" => Parameters.SlhDsaAlgorithm(Number(0), Yes(1), Yes(2), Yes(3)).ToString(culture),
            _ => throw new ArgumentException(name, nameof(name)),
        };
    }

    [Fact]
    public void CommonParametersReadyToUse()
    {
        foreach (string[] row in Rows("parameters_ready_to_use"))
        {
            string[] args = row[1..^1];
            if (row[^1] == "refused")
            {
                Fails(ErrorKind.InvalidRequest, () => ReadyToUse(row[0], args));
            }
            else
            {
                Assert.Equal(row[^1], ReadyToUse(row[0], args));
            }
        }
        Fails(ErrorKind.InvalidArgument, () => Parameters.Hmac(0));
    }

    [Fact]
    public void CommonParametersInARequest()
    {
        foreach (string[] row in Rows("parameters_in_a_request"))
        {
            var version = Enum.Parse<KmipVersion>("V" + row[0].Replace('.', '_'));
            (Client client, List<Item> sent) = Connected(version: version);
            using Client open = client;
            byte[] data = [1];
            byte[]? context = row[1] == "ml_dsa" ? System.Text.Encoding.UTF8.GetBytes("payments") : null;
            // The first is the example of the class.
            Action send = row[1] == "aes_gcm"
                ? () => client.Encrypt("key-1", data).WithParameters(Parameters.AesGcm(true)).Send()
                : () => client.Sign("key-1", data)
                    .WithParameters(Parameters.MlDsa(CryptographicAlgorithm.MlDsa65, context)).Send();
            var failed = Assert.ThrowsAny<KmipException>(send);
            bool refused = row[2] == "refused";
            Assert.Equal(refused, failed.Kind == ErrorKind.InvalidRequest);
            Assert.Equal(refused ? 0 : 1, sent.Count);
            foreach (Item message in sent)
            {
                Item parameters = message.Child(Tag.BatchItem)!.Child(Tag.RequestPayload)!
                    .Child(Tag.CryptographicParameters)!;
                Assert.Equal(row[2], Convert.ToHexString(parameters.Encode(Encoding.Ttlv)).ToLowerInvariant());
            }
        }
    }

    private static Response MakeTheKey(Client client, string kind, string[] args)
    {
        uint first = args[0] == "-" ? 0 : uint.Parse(args[0], CultureInfo.InvariantCulture);
        uint second = args.Length > 1 ? uint.Parse(args[1], CultureInfo.InvariantCulture) : 0;
        var last = (KeyPurpose)uint.Parse(args[^1] == "-" ? "0" : args[^1], CultureInfo.InvariantCulture);
        return kind switch
        {
            "aes_key" => client.CreateAesKey((int)first, (KeyPurpose)second).WithActive().Send(),
            "symmetric_key" => client.CreateSymmetricKey(first, (int)second, last).WithActive().Send(),
            "algorithm" => client.CreateKeyPair(first, (int)second, last).WithActive().Send(),
            "hmac_key" => client.CreateHmacKey(first, (int)second).WithActive().Send(),
            "rsa" => client.CreateRsaKeyPair((int)first, (KeyPurpose)second).WithActive().Send(),
            "ec" => client.CreateEcKeyPair(first, (KeyPurpose)second).WithActive().Send(),
            "algorithm_of" => client.CreateKeyPairOf(first).WithActive().Send(),
            _ => client.Register(Structures.SymmetricKey(Structures.KeyBlock(
                KeyFormatType.Raw, new byte[16], CryptographicAlgorithm.Aes, 128))).WithActive().Send(),
        };
    }

    private static async Task MakeTheKey(AsyncPool pool, string kind, string[] args)
    {
        uint first = args[0] == "-" ? 0 : uint.Parse(args[0], CultureInfo.InvariantCulture);
        uint second = args.Length > 1 ? uint.Parse(args[1], CultureInfo.InvariantCulture) : 0;
        var last = (KeyPurpose)uint.Parse(args[^1] == "-" ? "0" : args[^1], CultureInfo.InvariantCulture);
        Task sent = kind switch
        {
            "aes_key" => pool.CreateAesKey((int)first, (KeyPurpose)second).WithActive().Send(),
            "symmetric_key" => pool.CreateSymmetricKey(first, (int)second, last).WithActive().Send(),
            "algorithm" => pool.CreateKeyPair(first, (int)second, last).WithActive().Send(),
            "hmac_key" => pool.CreateHmacKey(first, (int)second).WithActive().Send(),
            "rsa" => pool.CreateRsaKeyPair((int)first, (KeyPurpose)second).WithActive().Send(),
            "ec" => pool.CreateEcKeyPair(first, (KeyPurpose)second).WithActive().Send(),
            "algorithm_of" => pool.CreateKeyPairOf(first).WithActive().Send(),
            _ => pool.Register(Structures.SymmetricKey(Structures.KeyBlock(
                KeyFormatType.Raw, new byte[16], CryptographicAlgorithm.Aes, 128))).WithActive().Send(),
        };
        await sent;
    }

    /// <summary>The payload, with its Activation Date, which has to be of one hour ago, as 0.</summary>
    private static string WithoutItsDate(byte[] payload)
    {
        string written = Convert.ToHexString(payload).ToLowerInvariant();
        int at = written.IndexOf("4200010900000008", StringComparison.Ordinal) + 16;
        long date = long.Parse(written.AsSpan(at, 16), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        Assert.InRange(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - date, 3600, 3660);
        return written[..at] + new string('0', 16) + written[(at + 16)..];
    }

    [Fact]
    public async Task CommonKeysMadeForOneThing()
    {
        foreach (string[] row in Rows("keys_made_for_one_thing"))
        {
            var version = Enum.Parse<KmipVersion>("V" + row[0].Replace('.', '_'));
            (Client client, List<Item> sent) = Connected(version: version);
            using Client open = client;
            CheckTheKey(row, Assert.ThrowsAny<KmipException>(() => { MakeTheKey(client, row[1], row[2..^1]); }), sent);
            var transport = new InMemory();
            await using var pool = AsyncPool.Over(transport, version);
            CheckTheKey(
                row,
                await Assert.ThrowsAnyAsync<KmipException>(() => MakeTheKey(pool, row[1], row[2..^1])),
                transport.Sent);
        }
    }

    private static void CheckTheKey(string[] row, KmipException failed, List<Item> sent)
    {
        bool refused = row[^1] == "refused";
        Assert.True(refused == (failed.Kind == ErrorKind.InvalidRequest), string.Join(' ', row) + failed);
        Assert.Equal(refused ? 0 : 1, sent.Count);
        foreach (Item message in sent)
        {
            Item payload = message.Child(Tag.BatchItem)!.Child(Tag.RequestPayload)!;
            Assert.Equal(row[^1], WithoutItsDate(payload.Encode(Encoding.Ttlv)));
        }
    }

    private static async Task RegisterTheLine(AsyncPool pool, string[] row)
    {
        uint usage = uint.Parse(row[2], CultureInfo.InvariantCulture);
        byte[] data = Unhex(row[4]);
        string? passphrase = row[3] == "-" ? null : System.Text.Encoding.UTF8.GetString(Unhex(row[3]));
        await (row[0] switch
        {
            "symmetric_key" => pool.RegisterSymmetricKey(uint.Parse(row[1], CultureInfo.InvariantCulture), data, usage).Send(),
            "private_key" => pool.RegisterPrivateKey(data, usage, passphrase).Send(),
            "public_key" => pool.RegisterPublicKey(data, usage).Send(),
            _ => pool.RegisterCertificate(data, usage).Send(),
        });
    }

    private static void RegisterTheLine(Client client, string[] row)
    {
        uint usage = uint.Parse(row[2], CultureInfo.InvariantCulture);
        byte[] data = Unhex(row[4]);
        string? passphrase = row[3] == "-" ? null : System.Text.Encoding.UTF8.GetString(Unhex(row[3]));
        _ = row[0] switch
        {
            "symmetric_key" => client.RegisterSymmetricKey(uint.Parse(row[1], CultureInfo.InvariantCulture), data, usage).Send(),
            "private_key" => client.RegisterPrivateKey(data, usage, passphrase).Send(),
            "public_key" => client.RegisterPublicKey(data, usage).Send(),
            _ => client.RegisterCertificate(data, usage).Send(),
        };
    }

    private static void CheckTheFile(string[] row, KmipException failed, List<Item> sent)
    {
        Assert.DoesNotContain("another", failed.ToString(), StringComparison.Ordinal);
        if (row[5] is "unreadable" or "refused")
        {
            Assert.Equal(row[5] == "refused" ? ErrorKind.InvalidRequest : ErrorKind.Configuration, failed.Kind);
            Assert.Empty(sent);
            return;
        }
        Item payload = Assert.Single(sent).Child(Tag.BatchItem)!.Child(Tag.RequestPayload)!;
        Assert.Equal(row[5], Convert.ToHexString(payload.Encode(Encoding.Ttlv)), ignoreCase: true);
    }

    [Fact]
    public async Task CommonKeysAndCertificatesRegistered()
    {
        foreach (string[] row in Rows("keys_and_certificates_registered"))
        {
            (Client client, List<Item> sent) = Connected();
            using Client open = client;
            CheckTheFile(row, Assert.ThrowsAny<KmipException>(() => RegisterTheLine(client, row)), sent);
            var transport = new InMemory();
            await using var pool = AsyncPool.Over(transport, KmipVersion.V2_1);
            CheckTheFile(row, await Assert.ThrowsAnyAsync<KmipException>(() => RegisterTheLine(pool, row)), transport.Sent);
        }
    }

    [Fact]
    public void CommonObjectsAsFiles()
    {
        foreach (string[] row in Rows("objects_as_files"))
        {
            Item item = Item.Decode(Encoding.Ttlv, Unhex(row[0]));
            if (row[1] == "unreadable")
            {
                Assert.Contains(row[2], Fails(ErrorKind.Configuration, () => item.ToDer()).Message, StringComparison.Ordinal);
                Assert.Contains(row[2], Fails(ErrorKind.Configuration, () => item.ToPem()).Message, StringComparison.Ordinal);
                continue;
            }
            Assert.Equal(Unhex(row[1]), item.ToDer());
            Assert.Equal(System.Text.Encoding.ASCII.GetString(Unhex(row[2])), item.ToPem());
        }
    }

    [Fact]
    public void CommonUsageAndDateSaidAgain()
    {
        (Client client, List<Item> sent) = Connected();
        using Client open = client;
        static Item Date(long seconds) => Item.DateTime(Tag.ActivationDate, seconds);
        Assert.ThrowsAny<KmipException>(() => client.CreateAesKey(256, KeyPurpose.Encrypt).WithActive()
            .WithUsage(CryptographicUsageMask.Encrypt).WithAttribute(Date(1000)).Send());
        Assert.ThrowsAny<KmipException>(() => client.CreateRsaKeyPair(3072, KeyPurpose.Sign)
            .WithUsage(CryptographicUsageMask.Sign | CryptographicUsageMask.CertificateSign,
                CryptographicUsageMask.Verify).Send());
        Assert.ThrowsAny<KmipException>(() => client.Locate().WithAttribute(Date(1000)).WithAttribute(Date(2000)).Send());
        using (Batch batch = client.Batch())
        {
            batch.Add(client.CreateRsaKeyPair(3072, KeyPurpose.Sign).WithAttribute(Item.Integer(
                Tag.CryptographicUsageMask, (int)(CryptographicUsageMask.Sign | CryptographicUsageMask.Verify))).Request);
            batch.Send();
        }
        Item List(int at, uint tag) => sent[at].Child(Tag.BatchItem)!.Child(Tag.RequestPayload)!.Child(tag)!;
        static int?[] Masks(Item list) =>
            [.. list.ChildrenWith(Tag.CryptographicUsageMask).Select(each => each.IntegerValue)];
        static long?[] Dates(Item list) => [.. list.ChildrenWith(Tag.ActivationDate).Select(each => each.DateTimeValue)];
        Assert.Equal([4], Masks(List(0, Tag.Attributes)));
        Assert.Equal([1000], Dates(List(0, Tag.Attributes)));
        Assert.Equal([4097], Masks(List(1, Tag.PrivateKeyAttributes)));
        Assert.Equal([2], Masks(List(1, Tag.PublicKeyAttributes)));
        Assert.Equal([1000, 2000], Dates(List(2, Tag.Attributes)));
        Assert.Equal([3], Masks(List(3, Tag.CommonAttributes)));
        Assert.Null(List(3, Tag.PrivateKeyAttributes));
        Assert.Null(List(3, Tag.PublicKeyAttributes));
    }

    // Functions of the program.

    [Fact]
    public void CommonHookThatThrows()
    {
        (Client client, List<Item> sent) = Connected();
        using (client)
        {
            client.SetRequestHook(_ => throw new InvalidOperationException("the hook fails"));
            Fails(ErrorKind.Refused, () => client.Destroy("a-key").Send());
        }
        Assert.Empty(sent);
    }

    [Fact]
    public void CommonTraceThatThrows()
    {
        (Client client, List<Item> sent) = Connected();
        using (client)
        {
            client.SetTrace(_ => throw new InvalidOperationException("the trace fails"));
            client.Send(new DiscoverVersionsRequest());
        }
        Assert.Single(sent);
    }

    [Fact]
    public void CommonTransportThatThrows()
    {
        (Client client, _) = Connected(_ => throw new IOException("the tunnel is gone"));
        using (client)
        {
            KmipException failed =
                Fails(ErrorKind.Connection, () => client.Send(new DiscoverVersionsRequest()));
            Assert.Contains("the tunnel is gone", failed.ToString());
        }
    }

    [Fact]
    public async Task CommonTransportThatSaysItsError()
    {
        const string Said = "the tunnel is gone";
        var timedOut = new SocketException((int)SocketError.TimedOut, Said);
        foreach (string[] row in Rows("transport_that_says_its_error"))
        {
            var kind = Enum.Parse<ErrorKind>(row[0].Replace("_", "", StringComparison.Ordinal), ignoreCase: true);
            Exception[] failures = row is [_, "platform"]
                ? [new TimeoutException(Said), timedOut, new IOException(Said, timedOut), new TaskCanceledException(Said, new TimeoutException())]
                : [new KmipException(kind, Said)];
            foreach (Exception failure in failures)
            {
                byte[] Gone(byte[] request) => throw failure;
                (Client client, _) = Connected(Gone);
                using (client)
                {
                    KmipException failed = Fails(kind, () => client.Send(new DiscoverVersionsRequest()));
                    Assert.Contains(Said, failed.Message + failed.Detail);
                }
                await using AsyncPool pool = AsyncPool.Over(new InMemory(Gone), KmipVersion.V2_1);
                KmipException failedToo = await Assert.ThrowsAnyAsync<KmipException>(
                    () => pool.SendAsync(new DiscoverVersionsRequest()));
                Assert.Equal(kind, failedToo.Kind);
                Assert.Contains(Said, failedToo.Message + failedToo.Detail);
            }
        }
    }

    [Fact]
    public void CommonAnswersOfAHandler()
    {
        foreach (string[] row in Rows("answers_of_a_handler"))
        {
            string word = row[0];
            int calls = 0;
            Item[] tagOfKmip = [Item.Text(Tag.ApplicationNamespace, "ns")];
            void Refuses()
            {
                calls++;
                if (word == "refuses" || (word == "once" && calls > 1))
                {
                    throw new KmipRefusal(ResultReason.PermissionDenied, "not now");
                }
            }
            var handler = new Handler()
                .OnPut(_ => calls++)
                .OnQuery((_, _, answer) =>
                {
                    Refuses();
                    return word switch
                    {
                        "other" => answer.WithVendorIdentification("Example"),
                        "namespaces" => answer.WithApplicationNamespaces(["ns"]),
                        "defaults" => answer.WithDefaultsInformation(Item.Structure(Tag.DefaultsInformation)),
                        "masks" => answer.WithProtectionStorageMasks([1u]),
                        "credentials" => answer.WithCredentialInformation(
                            Item.Structure(Tag.CredentialInformation, Item.Enumeration(Tag.CredentialType, 1))),
                        "kmip-tag" => new QueryResponse(
                            null, null, null, null, null, null, null, null, null, null, null, null, null, null, null,
                            extensions: tagOfKmip),
                        _ => null,
                    };
                })
                .OnDiscoverVersions((_, _, answer) =>
                {
                    Refuses();
                    return word switch
                    {
                        "other" => answer.WithProtocolVersions([answer.ProtocolVersions![1]]),
                        "stranger" => answer.WithProtocolVersions([Item.Structure(
                            Tag.ProtocolVersion,
                            Item.Integer(Tag.ProtocolVersionMajor, 3),
                            Item.Integer(Tag.ProtocolVersionMinor, 0))]),
                        "kmip-tag" => new DiscoverVersionsResponse(answer.ProtocolVersions, extensions: tagOfKmip),
                        _ => answer,
                    };
                })
                .OnSetEndpointRole((_, _, answer) =>
                {
                    Refuses();
                    return word switch
                    {
                        "other" => answer.WithEndpointRole(EndpointRole.Server),
                        "unknown" => answer.WithEndpointRole(0x80000001),
                        "kmip-tag" => new SetEndpointRoleResponse(answer.EndpointRole, extensions: tagOfKmip),
                        _ => answer,
                    };
                });
            Reply reply = Kmip.Respond(handler, Unhex(row[1]), DateTimeOffset.FromUnixTimeSeconds(1_700_000_000));
            Assert.Equal(Unhex(row[2]), reply.Bytes);
            Assert.Equal(row[3] == "client" ? EndpointRole.Client : EndpointRole.Server, reply.Role);
            Assert.Equal(int.Parse(row[4], System.Globalization.CultureInfo.InvariantCulture), calls);
        }
    }

    [Fact]
    public void CommonRespondToSoManyItems()
    {
        foreach (string[] row in Rows("respond_to_so_many_items"))
        {
            foreach (nuint most in (nuint[])[2, 0])
            {
                Reply answer = Kmip.Respond(new Handler(), Unhex(row[0]), null, 0, 0, most);
                string text = Item.Decode(Encoding.Ttlv, answer.Bytes).ToString();
                Assert.Equal(most == 2, text.Contains("item limit", StringComparison.Ordinal));
                Assert.Equal(most == 2, text.Contains("OperationFailed", StringComparison.Ordinal));
            }
        }
    }

    [Fact]
    public void CommonProbeWithAConnectionForEachRequest()
    {
        ClientOptions connection = new ClientOptions("127.0.0.1").WithConnection(ConnectionMode.PerRequest);
        ProbeOptions options = new ProbeOptions().WithConnection(connection).WithTlsPort(1).WithHttpsPort(1);
        Assert.Equal(ProbeExit.Failed, Probe.Run(options).Exit);
        connection.WithMaskNames(MaskNames.Number);
        Assert.Contains("mask_names", Fails(ErrorKind.InvalidArgument, () => Probe.Run(options)).Message);
    }

    [Fact]
    public void CommonRetryWithoutAWait()
    {
        int retries = 0;
        ClientOptions options = new ClientOptions("127.0.0.1").WithPort(1)
            .WithConnectRetry(Retry.Of(3, TimeSpan.FromMinutes(1)).MaxDelay(TimeSpan.Zero))
            .WithTrace(each => retries += each.Kind == EventKind.Retrying ? 1 : 0);
        var clock = System.Diagnostics.Stopwatch.StartNew();
        Fails(ErrorKind.Connection, () => Client.Connect(options));
        Assert.Equal(3, retries);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(30));
        Retry never = Retry.Of(0, TimeSpan.Zero).WithBackoff(2).MaxDelay(TimeSpan.FromSeconds(30));
        Fails(ErrorKind.Connection, () => Client.Connect(options.WithConnectRetry(never)));
        Assert.Equal(3, retries);
    }

    [Fact]
    public void CommonTlsSuiteThatOpensslDoesNotHave()
    {
        const string good = "TLS_AES_256_GCM_SHA384";
        KmipException refused = Fails(
            ErrorKind.Configuration,
            new ClientOptions().WithCipherSuites(good + ":TLS_AES_256_GCM_SHA348").CheckTls);
        Assert.Equal("cipher_suites", refused.Values!.Setting);
        Assert.Contains("TLS_AES_256_GCM_SHA348", refused.Message, StringComparison.Ordinal);
        new ClientOptions().WithCipherSuites(good).CheckTls();
    }

    [Fact]
    public void CommonNobodyListens() => Assert.True(Fails(ErrorKind.Connection,
        () => Client.Connect(new ClientOptions("127.0.0.1").WithPort(1))).NothingWasSent);

    /// <summary>Carries JSON, and gets an answer that is not KMIP.</summary>
    private sealed class NoKmip : ITransport
    {
        Encoding ITransport.Encoding => Encoding.Json;

        public byte[] Exchange(byte[] request) => "{}"u8.ToArray();
    }

    [Fact]
    public void CommonUnreadAnswerSaysItsEncoding()
    {
        using Client client = Client.Over(new NoKmip(), KmipVersion.V2_1);
        foreach (int kept in (int[])[0, 1])
        {
            KmipException unread = Fails(ErrorKind.InvalidResponse,
                () => client.Send(new DiscoverVersionsRequest(), new Call().WithKeepUnreadAnswer(kept)));
            Assert.Equal(Encoding.Json, unread.UnreadEncoding);
            Assert.Equal(kept > 0, unread.UnreadAnswer is not null);
        }
        foreach (int kept in (int[])[1, 0])
        {
            client.SetSettings(new Settings().WithKeepUnreadAnswer(kept));
            Settings settings = client.Settings();
            Assert.Equal(kept, settings.KeepUnreadAnswer);
            client.SetSettings(settings);
        }
        Assert.Null(Fails(ErrorKind.Connection,
            () => Client.Connect(new ClientOptions("127.0.0.1").WithPort(1))).UnreadEncoding);
    }

    /// <summary>Says that it is another connection each time it is asked.</summary>
    private sealed class Renewed(IEnumerator<TlsDetails> of) : ITransport
    {
        TlsDetails? ITransport.TlsDetails => of.MoveNext() ? of.Current : null;

        public byte[] Exchange(byte[] request) => throw new InvalidOperationException("nothing is sent");
    }

    [Fact]
    public void CommonTlsDetailsOfOneConnection()
    {
        List<TlsDetails> of = [new("TLSv1.2", "one", "one"), new("TLSv1.3", "two", "two")];
        using Client client = Client.Over(new Renewed(of.GetEnumerator()), KmipVersion.V2_1);
        Assert.Equal(of, [client.TlsDetails()!, client.TlsDetails()!]);
    }

    /// <summary>Carries JSON, and answers the message of the case.</summary>
    private sealed class RefusesInJson : ITransport
    {
        public byte[] Exchange(byte[] request) => Unhex(Rows("refusal_says_how_it_was_sent").First()[0]);

        public Encoding Encoding => Encoding.Json;

        public void Dispose()
        {
        }
    }

    [Fact]
    public void CommonRefusalSaysHowItWasSent()
    {
        using Client client = Client.Over(new RefusesInJson(), KmipVersion.V2_1);
        Sent sent = Fails(ErrorKind.Server, () => client.Send(
            new GetRequest().WithUniqueIdentifier("nothing"), new Call { MaskNames = MaskNames.Number })).Sent!;
        Assert.Equal(Spec.Operation.Get, sent.Operation);
        Assert.Equal(Encoding.Json, sent.Encoding);
        Assert.Equal(MaskNames.Number, sent.Settings.MaskNames);
        Assert.Null(sent.Settings.TagNames);
        Assert.Null(sent.Settings.IdentifierCheck);
        Assert.Null(sent.Profile);
        Assert.Null(Fails(ErrorKind.Connection,
            () => Client.Connect(new ClientOptions("127.0.0.1").WithPort(1))).Sent);
    }

    [Fact]
    public void CommonErrorWithALongIdentifier()
    {
        foreach (string[] row in Rows("error_with_a_long_identifier"))
        {
            string whole = new('k', int.Parse(row[0], CultureInfo.InvariantCulture));
            (Client client, _) = Connected(_ => Unhex(row[1]));
            using (client)
            {
                KmipException failed = Fails(ErrorKind.InvalidResponse,
                    () => client.Send(new DestroyRequest().WithUniqueIdentifier("key")));
                Assert.Equal(whole, failed.Values?.AnsweredIdentifier);
                Assert.Contains(new string('k', 128), failed.Message, StringComparison.Ordinal);
                Assert.DoesNotContain(new string('k', 129), failed.Message, StringComparison.Ordinal);
                Assert.Equal(whole.Length > 128,
                    failed.Message.Contains("of 300 characters", StringComparison.Ordinal));
            }
        }
    }

    // Batches.

    private static string OperationAs(int type) =>
        Convert.ToHexString([0x42, 0, 0x5c, (byte)type, 0, 0, 0, 4, 0, 0, 0, (byte)Operation.DiscoverVersions]);

    [Fact]
    public void CommonBatchAnswerThatCannotBeRead()
    {
        (Client client, _) = Connected(request =>
        {
            string reply = Convert.ToHexString(InMemory.Respond(request));
            // Each Operation of the answer of Query comes after the two of the batch items.
            int first = reply.IndexOf(OperationAs(5), StringComparison.Ordinal);
            return Convert.FromHexString(
                reply[..first] + OperationAs(2) + reply[(first + OperationAs(2).Length)..]);
        });
        using (client)
        using (Batch batch = client.Batch())
        {
            Receipt<QueryResponse> asked =
                batch.Add(new QueryRequest { QueryFunctions = [QueryFunction.QueryOperations] });
            Receipt<DiscoverVersionsResponse> versions = batch.Add(new DiscoverVersionsRequest());
            BatchResults results = batch.Send();
            Fails(ErrorKind.InvalidResponse, () => results.Get(asked));
            Assert.NotNull(results.Payload(asked).Child(Tag.Operation));
            results.Get(versions);
        }
    }

    [Fact]
    public void CommonBatchWithTheRequestAsItWasAdded()
    {
        (Client client, List<Item> sent) = Connected();
        using (client)
        using (Batch batch = client.Batch())
        {
            var request = new DestroyRequest { UniqueIdentifier = "first" };
            batch.Add(request);
            request.UniqueIdentifier = "second";
            batch.Add(request);
            batch.Send();
        }
        Assert.Equal(["first", "second"], Identifiers(sent[0]));
    }

    [Fact]
    public void CommonBatchWithTheReceiptOfAnother()
    {
        (Client client, _) = Connected();
        using (client)
        using (Batch one = client.Batch(), other = client.Batch())
        {
            Receipt<DiscoverVersionsResponse> receipt = one.Add(new DiscoverVersionsRequest());
            other.Add(new DiscoverVersionsRequest());
            one.Send();
            BatchResults results = other.Send();
            Assert.ThrowsAny<ArgumentException>(() => results.Get(receipt));
        }
    }

    [Fact]
    public void CommonBatchIsSentOnce()
    {
        (Client client, List<Item> sent) = Connected();
        using (client)
        using (Batch batch = client.Batch())
        {
            Receipt<DiscoverVersionsResponse> receipt = batch.Add(new DiscoverVersionsRequest());
            batch.Send();
            Assert.ThrowsAny<Exception>(batch.Send);
            Assert.ThrowsAny<Exception>(() => batch.Extensions(receipt, []));
        }
        Assert.Single(sent);
    }

    [Fact]
    public void CommonBatchSettingTakenBack()
    {
        (Client client, List<Item> sent) = Connected();
        using (client)
        using (Batch batch = client.Batch())
        {
            batch.WithOnError(BatchErrorContinuationOption.Continue).WithClientCorrelationValue("first").WithAnyOrder();
            batch.Add(new DestroyRequest { UniqueIdentifier = "a-key" });
            client.SetRequestHook(_ => Verdict.Refuse("not now"));
            Assert.True(Fails(ErrorKind.Refused, () => batch.Send()).NothingWasSent);
            Assert.Empty(sent);
            client.SetRequestHook(null);
            batch.ClearSettings().Send();
        }
        Item header = sent[0].Child(Tag.RequestHeader)!;
        Assert.Null(header.Child(Tag.ClientCorrelationValue));
        Assert.Null(header.Child(Tag.BatchErrorContinuationOption));
        Assert.Null(header.Child(Tag.BatchOrderOption));
    }

    [Fact]
    public void CommonBatchThatIsEmpty()
    {
        (Client client, List<Item> sent) = Connected();
        using (client)
        using (Batch batch = client.Batch())
        {
            Assert.ThrowsAny<Exception>(batch.Send);
        }
        Assert.Empty(sent);
    }

    // Pools.

    private static ClientOptions Nobody() =>
        new ClientOptions("127.0.0.1").WithPort(1).WithVersion(KmipVersion.V2_1);

    [Fact]
    public void CommonPoolOfSizeZero()
    {
        Assert.ThrowsAny<Exception>(() => Pool.Open(Nobody(), 0));
        Assert.ThrowsAny<Exception>(() => AsyncPool.Open(Nobody(), 0));
    }

    [Fact]
    public void CommonPoolCountsAfterClosing()
    {
        Pool pool = Pool.Open(Nobody(), 3);
        AsyncPool other = AsyncPool.Over(new InMemory(), KmipVersion.V2_1);
        Assert.Equal((3, 1), (pool.Size, other.Size));
        pool.Dispose();
        other.Dispose();
        Assert.Equal((3, 0, 0), (pool.Size, pool.Idle, pool.InUse));
        Assert.Equal((1, 0, 0, 0), (other.Size, other.Idle, other.InUse, other.InFlight));
    }

    [Fact]
    public void CommonCredentialsInTheirOrder()
    {
        Item device = new CredentialDevice { DeviceSerialNumber = "serial-1" }.ToItem();
        using Pool pool = Pool.Open(Nobody().WithCredential("ana", null).WithCredential(device), 1);
        string shown = pool.PreviewRequest(new GetRequest { UniqueIdentifier = "a-key" });
        int user = shown.IndexOf("UsernameAndPassword", StringComparison.Ordinal);
        Assert.InRange(user, 0, shown.IndexOf("Device", StringComparison.Ordinal) - 1);
    }

    [Fact]
    public void CommonPoolChecksWithoutAConnection()
    {
        using Pool pool = Pool.Open(Nobody(), 1);
        var request = new GetRequest { UniqueIdentifier = "a-key" };
        pool.ValidateRequest(request);
        Assert.Contains("a-key", pool.PreviewRequest(request));
        Assert.Equal((0, 0), (pool.InUse, pool.Idle));
    }

    [Fact]
    public async Task CommonAsyncPoolSaysItsVersion()
    {
        var transport = new InMemory();
        await using (AsyncPool pool = AsyncPool.Over(transport, KmipVersion.V2_0))
        {
            Assert.Equal(KmipVersion.V2_0, pool.Version);
        }
        Assert.Empty(transport.Sent);
    }

    [Fact]
    public void CommonShortcutOfEachOperation()
    {
        foreach (string[] row in Rows("shortcut_of_each_operation"))
        {
            Item payload = Item.Decode(Encoding.Ttlv, Unhex(row[1]));
            (Client client, List<Item> sent) = Connected(version: KmipVersion.V3_0);
            using (client)
            {
                Action send = row[0] switch
                {
                    "hash" => () => client.Hash(payload.Child(Tag.CryptographicParameters)!, "abc"u8.ToArray()).Send(),
                    "check" => () => client.Check("k").Send(),
                    "encapsulate" => () => client.Encapsulate("k").Send(),
                    "derive_key" => () => client.DeriveKey(
                        ObjectType.SecretData, "k", DerivationMethod.Hmac,
                        payload.Child(Tag.DerivationParameters)!).Send(),
                    "import" => () => client.Import("k", payload.Child(Tag.Certificate)!).Send(),
                    "put" => () => client.Put("k", payload.Child(Tag.Certificate)!).Send(),
                    "create_split_key" => () => client.CreateSplitKey(3, 2, SplitKeyMethod.Xor).Send(),
                    "query" => () => client.Query([QueryFunction.QueryOperations]).Send(),
                    "adjust_attribute" => () => client.AdjustAttribute(
                        "k", Tag.UsageLimitsCount, AdjustmentType.Increment).Send(),
                    "interop" => () => client.Interop(InteropFunction.Begin, "m1").Send(),
                    "get_usage_allocation" => () => client.GetUsageAllocation("k", 5).Send(),
                    "ping" => () => client.Ping().Send(),
                    _ => throw new InvalidOperationException(row[0]),
                };
                // What is sent is what matters: some have no answer here.
                KmipException? refused = Record.Exception(send) as KmipException;
                Assert.True(refused is null or KmipServerException, refused?.Message);
            }
            Item written = Assert.Single(sent).Child(Tag.BatchItem)!.Child(Tag.RequestPayload)!;
            Assert.Equal(Unhex(row[1]), written.Encode(Encoding.Ttlv));
        }
    }

    /// <summary>A transport of the program that answers when it is told to.</summary>
    private sealed class Told(TimeSpan? limit = null, TimeSpan? wait = null) : IAsyncTransport
    {
        internal SemaphoreSlim Asked { get; } = new(0);

        internal TaskCompletionSource Answers { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TimeSpan? ExchangeTimeout => limit;

        public TimeSpan? PoolWait => wait;

        public async Task<byte[]> ExchangeAsync(byte[] request)
        {
            byte[] answer = InMemory.Respond(request);
            Asked.Release();
            await Answers.Task;
            return answer;
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CommonAsyncPoolClosedAtOnce(bool waits)
    {
        var told = new Told();
        AsyncPool pool = AsyncPool.Over(told, KmipVersion.V2_1);
        Task first = pool.SendAsync(new DiscoverVersionsRequest());
        await told.Asked.WaitAsync();
        Task second = pool.SendAsync(new DiscoverVersionsRequest());
        Task closed = Task.CompletedTask;
        if (waits)
        {
            closed = pool.DisposeAsync().AsTask();
            Assert.True(SpinWait.SpinUntil(() => pool.IsClosed, TimeSpan.FromSeconds(30)));
        }
        else
        {
            pool.CloseNow();
            Assert.True(pool.IsClosed);
            KmipException refused = await Assert.ThrowsAnyAsync<KmipException>(() => second);
            Assert.True(refused.Kind == ErrorKind.Configuration && refused.NothingWasSent);
        }
        await Assert.ThrowsAsync<ObjectDisposedException>(() => pool.SendAsync(new DiscoverVersionsRequest()));
        await Task.Delay(50);
        Assert.False(first.IsCompleted);
        Assert.Equal(!waits, closed.IsCompleted);
        told.Answers.SetResult();
        await first;
        if (waits)
        {
            await second;
        }
        await closed;
        await pool.DisposeAsync();

        AsyncPool other = AsyncPool.Over(new Told(), KmipVersion.V2_1);
        AsyncClient client = await other.AcquireAsync();
        other.CloseNow();
        Assert.True(client.IsClosed);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.SendAsync(new DiscoverVersionsRequest()));
        await other.DisposeAsync();
    }

    [Fact]
    public async Task CommonAsyncPoolClosedByItsHook()
    {
        AsyncPool own = AsyncPool.Over(new Told(), KmipVersion.V2_1);
        own.SetRequestHook(_ =>
        {
            own.CloseNow();
            return Verdict.Send();
        });
        own.ValidateRequest(new DiscoverVersionsRequest());
        Assert.True(own.IsClosed);
        await own.DisposeAsync();
        foreach (bool lent in new[] { false, true })
        {
            AsyncPool pool = AsyncPool.Over(new Told(), KmipVersion.V2_1);
            AsyncPool on = lent ? await pool.AcquireAsync() : pool;
            var asked = new TaskCompletionSource();
            var told = new TaskCompletionSource();
            on.SetRequestHook(_ =>
            {
                asked.SetResult();
                told.Task.Wait();
                return Verdict.Send();
            });
            Task check = Task.Run(() => on.ValidateRequest(new DiscoverVersionsRequest()));
            await asked.Task;
            await Task.Run(pool.CloseNow).WaitAsync(TimeSpan.FromSeconds(20));
            Assert.True(pool.IsClosed && on.IsClosed && !check.IsCompleted);
            told.SetResult();
            await check;
            await pool.DisposeAsync();
        }
    }

    [Fact]
    public async Task CommonAsyncPoolOpeningThatIsEnded()
    {
        using var silent = new TcpListener(IPAddress.Loopback, 0);
        silent.Start();
        TimeSpan minute = TimeSpan.FromMinutes(1);
        ClientOptions options = new ClientOptions("127.0.0.1").WithPort(((IPEndPoint)silent.LocalEndpoint).Port)
            .WithTimeout(minute).WithConnectTimeout(minute);
        using var ending = new CancellationTokenSource(200);
        var clock = System.Diagnostics.Stopwatch.StartNew();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => AsyncPool.OpenAsync(options, 1, ending.Token));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(20));
    }

    [Fact]
    public void APartOfAMillisecondIsAWholeOne()
    {
        Assert.Equal(1, ClientOptions.ToMillis(TimeSpan.FromTicks(1)));
        Assert.Equal(2, ClientOptions.ToMillis(TimeSpan.FromMilliseconds(1.9)));
        Assert.Equal(2, ClientOptions.ToMillis(TimeSpan.FromMilliseconds(2)));
        Assert.Equal(1, ClientOptions.ToMillis(TimeSpan.Zero));
        Assert.True(ClientOptions.ToMillis(TimeSpan.MaxValue) > 0);
    }

    [Fact]
    public void AnEncodingThatIsNotKnown()
    {
        Assert.Null(Sent.Known(uint.MaxValue));
        Assert.Equal(Encoding.Ttlv, Sent.Known(0));
    }

    [Fact]
    public async Task CommonAsyncTransportWithATimeOfItsOwn()
    {
        var told = new Told(TimeSpan.FromMilliseconds(50));
        await using AsyncPool pool = AsyncPool.Over(told, KmipVersion.V2_1);
        var clock = System.Diagnostics.Stopwatch.StartNew();
        KmipException failed = await Assert.ThrowsAnyAsync<KmipException>(
            () => pool.SendAsync(new DiscoverVersionsRequest()));
        Assert.Equal(ErrorKind.Timeout, failed.Kind);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(20));
        told.Answers.SetResult();
    }

    [Fact]
    public async Task CommonAsyncTransportWithAWaitOfItsOwn()
    {
        var told = new Told(wait: TimeSpan.FromMilliseconds(50));
        await using AsyncPool pool = AsyncPool.Over(told, KmipVersion.V2_1);
        Task first = pool.SendAsync(new DiscoverVersionsRequest());
        await told.Asked.WaitAsync();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        KmipException failed = await Assert.ThrowsAnyAsync<KmipException>(
            () => pool.SendAsync(new DiscoverVersionsRequest()));
        Assert.Equal(ErrorKind.PoolTimeout, failed.Kind);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(20));
        told.Answers.SetResult();
        await first;
    }

    private sealed class Always(byte[] answer) : IAsyncTransport
    {
        public Task<byte[]> ExchangeAsync(byte[] request) => Task.FromResult(answer);
    }

    /// <summary>The same as <see cref="CommonRefusalInAnotherVersion"/>, with the pool and a client taken from it.</summary>
    [Fact]
    public async Task ARefusalInAnotherVersionThroughTheAsyncPool()
    {
        DestroyRequest destroy = new DestroyRequest().WithUniqueIdentifier("key");
        foreach (string[] row in Rows("refusal_in_another_version"))
        {
            await using AsyncPool pool = AsyncPool.Over(new Always(Unhex(row[1])), KmipVersion.V2_1);
            await Refuses(pool);
            // The one connection of the pool: nothing else is asked of the pool while it is out.
            await using AsyncClient client = await pool.AcquireAsync();
            await Refuses(client);

            async Task Refuses(AsyncPool one)
            {
                using Batch batch = one.Batch();
                batch.Add(destroy);
                foreach (Func<Task> ask in new Func<Task>[] { () => one.SendAsync(destroy), () => batch.SendAsync() })
                {
                    KmipException refused = await Assert.ThrowsAnyAsync<KmipException>(ask);
                    if (row[0] == "done")
                    {
                        Assert.Equal(ErrorKind.InvalidResponse, refused.Kind);
                        continue;
                    }
                    Assert.Equal(ErrorKind.Server, refused.Kind);
                    Assert.Equal(ResultReason.InvalidMessage, refused.ResultReason);
                    Assert.Equal("it cannot be read", refused.ResultMessage);
                    Assert.Contains("KMIP 1.4", refused.Message, StringComparison.Ordinal);
                }
            }
        }
    }

    [Fact]
    public async Task CommonTraceOfACancelledCall()
    {
        var told = new Told();
        var unsent = new List<bool>();
        await using (AsyncPool pool = AsyncPool.Over(told, KmipVersion.V2_1))
        {
            pool.SetTrace(each =>
            {
                if (each.Kind == EventKind.Call)
                {
                    Assert.Equal(ErrorKind.Cancelled, each.ErrorKind);
                    unsent.Add(each.NothingWasSent);
                }
            });
            using var inHook = new CancellationTokenSource();
            using var given = new ManualResetEventSlim();
            pool.SetRequestHook(_ =>
            {
                // Once the call has the token: cancelled before, it is a request that is sent.
                given.Wait(TimeSpan.FromSeconds(30));
                inHook.Cancel();
                return Verdict.Send();
            });
            Task judged = pool.SendAsync(new DiscoverVersionsRequest(), inHook.Token);
            given.Set();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => judged);
            pool.SetRequestHook(null);
            using var underWay = new CancellationTokenSource();
            Task request = pool.SendAsync(new DiscoverVersionsRequest(), underWay.Token);
            await told.Asked.WaitAsync();
            await underWay.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => request);
            told.Answers.SetResult();
        }
        Assert.Equal([true, false], unsent);
    }

    // The envelope.

    [Fact]
    public void CommonEnvelopeTimeThatIsNegative()
    {
        using var envelope = new Envelope("a-key");
        foreach (TimeSpan time in (TimeSpan[])[TimeSpan.FromSeconds(-1), TimeSpan.FromTicks(-1)])
        {
            Assert.ThrowsAny<Exception>(() => envelope.WithReuseDataKey(1, time));
            Assert.ThrowsAny<Exception>(() => envelope.WithCacheDataKeys(1, time));
        }
    }

    [Fact]
    public void CommonEnvelopeLimits()
    {
        var limits = new Dictionary<string, ulong>
        {
            ["segment_size"] = Envelope.DefaultSegmentSize,
            ["min_segment_size"] = Envelope.MinSegmentSize,
            ["max_segment_size"] = Envelope.MaxSegmentSize,
            ["reuse_bytes"] = Envelope.DefaultReuseBytes,
            ["max_reuse_messages"] = Envelope.MaxReuseMessages,
            ["max_reuse_bytes"] = Envelope.MaxReuseBytes,
        };
        Assert.Equal(
            Rows("envelope_limits").ToDictionary(row => row[0], row => ulong.Parse(row[1], CultureInfo.InvariantCulture)),
            limits);
        using var envelope = new Envelope("a-key");
        Assert.Equal("a-key", envelope.Key.Text);
    }

    // The attributes of the keys of tapes.

    private static TapeFormat FormatOf(string name) => Enum.Parse<TapeFormat>(name, ignoreCase: true);

    [Fact]
    public void CommonTapeKeyAttributes()
    {
        foreach (string[] row in Rows("tape_key_attributes"))
        {
            TapeFormat format = FormatOf(row[0]);
            byte[] u = Unhex(row[1]), a = Unhex(row[2]);
            Item name = Item.Structure(Tag.AlternativeName, Item.Text(Tag.AlternativeNameValue, Utf8(row[3])),
                Item.Enumeration(Tag.AlternativeNameType, AlternativeNameType.UninterpretedTextString));
            Item key = Item.Structure(Tag.ApplicationSpecificInformation,
                Item.Text(Tag.ApplicationNamespace, row[4]), Item.Text(Tag.ApplicationData, row[5]));
            Assert.Equal(row[5], Tape.KeyIdentifier(format, u, a));
            Assert.Equal([key], Tape.AttributesToLocate(format, u, a).Items);
            Assert.Equal([name, key], Tape.AttributesToCreate(format, u, a, Utf8(row[3])).Items);
        }
    }

    [Fact]
    public void CommonTapeKeyRefused()
    {
        foreach (string[] row in Rows("tape_key_refused"))
        {
            TapeFormat format = FormatOf(row[0]);
            byte[] u = new byte[int.Parse(row[1], CultureInfo.InvariantCulture)];
            byte[] a = new byte[int.Parse(row[2], CultureInfo.InvariantCulture)];
            Array.Fill(u, (byte)171);
            Array.Fill(a, (byte)171);
            if (int.TryParse(row[3], CultureInfo.InvariantCulture, out int length))
            {
                Assert.Equal(length, Tape.KeyIdentifier(format, u, a).Length);
                Assert.Equal(2, Tape.AttributesToCreate(format, u, a, "XXA012A1").Count);
                Assert.Equal(1, Tape.AttributesToLocate(format, u, a).Count);
                continue;
            }
            foreach (Action refused in new Action[]
            {
                () => Tape.KeyIdentifier(format, u, a),
                () => Tape.AttributesToCreate(format, u, a, "XXA012A1"),
                () => Tape.AttributesToLocate(format, u, a),
            })
            {
                Assert.Contains(row[3].Replace('_', ' '), Fails(ErrorKind.InvalidArgument, refused).Message,
                    StringComparison.Ordinal);
            }
        }
        KmipException empty = Fails(
            ErrorKind.InvalidArgument, () => Tape.AttributesToCreate(TapeFormat.Lto4, [1], [1], ""));
        Assert.Contains("the barcode of the tape is empty", empty.Message, StringComparison.Ordinal);
    }
}
