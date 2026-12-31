#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using KmipKit.Types;
using Xunit;
using static KmipKit.Tests.Cases;

namespace KmipKit.Tests;

/// <summary>
/// More of the common tests (<see cref="CommonCasesTest"/>): the settings in each place that takes them, and what a
/// server that says what it saw is needed for. And what no other test of this package calls.
/// </summary>
public sealed class CommonRestTest
{
    static CommonRestTest() => TestServer.EnsureLibraryLoaded();

    private const string Cosmian = "Cosmian KMS";

    private static readonly CultureInfo Plain = CultureInfo.InvariantCulture;

    /// <summary>The values of the lines, by the name of the setting.</summary>
    private static readonly Dictionary<string, object> Values = new()
    {
        ["tag_names"] = TagNames.Hexadecimal,
        ["enumeration_names"] = EnumerationNames.Hexadecimal,
        ["mask_names"] = MaskNames.Number,
        ["extension_names"] = ExtensionNames.ByName,
        ["json_numbers"] = JsonNumbers.Hexadecimal,
        ["json_date_times"] = JsonDateTimes.Hexadecimal,
        ["structure_types"] = StructureTypes.Written,
        ["xml_namespace"] = XmlNamespace.Written,
        ["text_reading"] = TextReading.Strict,
        ["unreadable_attributes"] = UnreadableAttributes.Keep,
        ["identifier_check"] = IdentifierCheck.Off,
        ["keep_unread_answer"] = 4096,
    };

    private static int Watch(string how) =>
        int.Parse(TestServer.Get().Ask("watch " + how)["watch ".Length..], Plain);

    private static ClientOptions To(int port) =>
        TestServer.Get().Options().WithPort(port).WithTimeout(null).WithVersion(KmipVersion.V2_1);

    private static CreateRequest Create() => new CreateRequest().WithObjectType(ObjectType.SymmetricKey)
        .WithAttributes(new Attributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, 256)
            .AddInteger(Tag.CryptographicUsageMask,
                (int)(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)));

    private static Item Field() => Item.Structure(Kmip.VendorTag(Cosmian, "CertificateAttributes"));

    private static bool Has(byte[] whole, byte[] part) => whole.AsSpan().IndexOf(part) >= 0;

    /// <summary>What came of a request, in the words of the lines, or what the server says.</summary>
    private static async Task<string> Came(Func<Task> ask)
    {
        try
        {
            await ask();
            return "taken";
        }
        catch (KmipServerException error)
        {
            return error.ResultMessage!;
        }
        catch (KmipException error)
        {
            Assert.False(error.NothingWasSent, error.ToString());
            return error.UnreadAnswer?.Text().Contains("hunter2") == true ? "kept" : "refused";
        }
    }

    private static Task<string> Came(Action ask) => Came(() =>
    {
        ask();
        return Task.CompletedTask;
    });

    private static string Pascal(string name) =>
        string.Concat(name.Split('_').Select(word => char.ToUpperInvariant(word[0]) + word[1..]));

    /// <summary>Says a setting to an object with a method of its name; none if it is null.</summary>
    private static T Say<T>(T to, string? name)
        where T : notnull
    {
        if (name is null)
        {
            return to;
        }
        MethodInfo with = to.GetType().GetMethod("With" + Pascal(name))!;
        return (T)with.Invoke(to, [Values[name]])!;
    }

    private static Call With(Item[] fields) => fields.Aggregate(new Call(), (call, field) => call.WithExtension(field));

    /// <summary>What came of a request with the setting said in each place that takes it.</summary>
    private static async Task<List<string>> Places<TResponse>(
        Func<ClientOptions> options, Request<TResponse> request, Item[] fields, string? name)
        where TResponse : Response
    {
        var found = new List<string>();
        Settings given = Say(new Settings(), name);
        foreach (ClientOptions told in new[] { Say(options(), name), options().WithSettings(given) })
        {
            using Client one = Client.Connect(told);
            found.Add(await Came(() => { one.Send(request, With(fields)); }));
        }
        using Client client = Client.Connect(options());
        using AsyncPool pool = AsyncPool.Open(options(), 1);
        foreach (Call call in new[] { Say(With(fields), name), With(fields).WithSettings(given) })
        {
            found.Add(await Came(() => { client.Send(request, call); }));
            found.Add(await Came(() => pool.SendAsync(request, call)));
        }
        foreach (bool whole in new[] { false, true })
        {
            foreach (bool later in new[] { false, true })
            {
                using Batch batch = later ? pool.Batch() : client.Batch();
                _ = whole ? batch.WithSettings(given) : Say(batch, name);
                Receipt<TResponse> receipt = batch.Add(request);
                batch.Extensions(receipt, fields);
                found.Add(await Came(async () =>
                    (later ? await batch.SendAsync() : batch.Send()).Get(receipt)));
            }
        }
        client.SetSettings(given);
        found.Add(await Came(() => { client.Send(request, With(fields)); }));
        pool.SetSettings(given);
        found.Add(await Came(() => pool.SendAsync(request, With(fields))));
        return found;
    }

    [Fact]
    public async Task CommonSettingsInEachPlace()
    {
        CreateRequest dated = Create();
        dated.Attributes!.AddDateTime(Tag.ActivationDate, 7);
        foreach (string[] row in Rows("settings_in_each_place"))
        {
            bool echo = row[2] is "json" or "xml";
            int port = echo ? TestServer.Get().EchoPort : Watch(row[2]);
            ClientOptions Options() => To(port).WithVendor(new Vendor(Cosmian))
                .WithEncoding(row[2] == "xml" ? Encoding.Xml : Encoding.Json);
            string wanted = echo ? System.Text.Encoding.UTF8.GetString(Unhex(row[3])) : row[3];
            foreach (string? name in new[] { row[0], null })
            {
                List<string> places = echo
                    ? await Places(Options, dated, [Field()], name)
                    : await Places(Options, new GetAttributesRequest().WithUniqueIdentifier("fake-1"), [], name);
                Assert.Equal(12, places.Count);
                for (int place = 0; place < places.Count; place++)
                {
                    bool there = echo ? places[place].Contains(wanted) : places[place] == wanted;
                    Assert.True(there == (name is not null), $"{row[0]} {row[2]}, place {place}: {places[place]}");
                }
            }
        }
    }

    [Fact]
    public void CommonNamingOfAnItem()
    {
        foreach (string[] row in Rows("naming_of_an_item"))
        {
            Encoding encoding = row[1] == "xml" ? Encoding.Xml : Encoding.Json;
            Item item = Item.Decode(Encoding.Ttlv, Unhex(row[2]));
            byte[] text = Unhex(row[3]);
            var naming = new Naming();
            if (row[0] == "vendor_names")
            {
                naming.WithVendor(Cosmian);
            }
            typeof(Naming).GetMethod("With" + Pascal(row[0]))!.Invoke(naming, [true]);
            if (row[0] == "strict_reading")
            {
                Assert.ThrowsAny<KmipException>(() => Item.Decode(encoding, text, naming));
                Assert.Equal(item, Item.Decode(encoding, text));
                continue;
            }
            byte[] written = item.Encode(encoding, naming);
            Assert.True(Has(written, text), row[0] + ": " + System.Text.Encoding.UTF8.GetString(written));
            Assert.Equal(item, Item.Decode(encoding, written, naming));
            Assert.False(Has(item.Encode(encoding), text), row[0]);
        }
    }

    [Fact]
    public void CommonNamesOfAnotherVersion()
    {
        foreach (string[] row in Rows("names_of_another_version"))
        {
            Encoding encoding = row[0] == "xml" ? Encoding.Xml : Encoding.Json;
            Item item = Item.Decode(Encoding.Ttlv, Unhex(row[1]));
            byte[] written = item.Encode(encoding);
            string text = System.Text.Encoding.UTF8.GetString(written);
            Assert.True(Has(written, Unhex(row[2])), text);
            Assert.False(Has(written, Unhex(row[3])), text);
            Assert.Equal(item, Item.Decode(encoding, written));
        }
    }

    /// <summary>A transport that keeps what it is given.</summary>
    private sealed class InMemory : ITransport, IAsyncTransport
    {
        internal List<byte[]> Sent { get; } = [];

        Encoding ITransport.Encoding => Encoding.Ttlv;

        public byte[] Exchange(byte[] request)
        {
            Sent.Add([.. request]);
            return Kmip.Respond(new Handler(), request).Bytes;
        }

        public Task<byte[]> ExchangeAsync(byte[] request) => Task.FromResult(Exchange(request));

        public void Dispose()
        {
        }
    }

    [Fact]
    public void CommonBatchThatMayBeAnsweredLater()
    {
        byte[] indicator = Unhex(Rows("batch_that_may_be_answered_later")[0][0]);
        var transport = new InMemory();
        using Client client = Client.Over(transport, KmipVersion.V2_1);
        foreach (bool later in new[] { true, false })
        {
            using Batch batch = client.Batch();
            if (later)
            {
                batch.WithAsynchronous(AsynchronousIndicator.Mandatory);
            }
            batch.Add(new DestroyRequest().WithUniqueIdentifier("key"));
            batch.Send();
        }
        Assert.Equal([true, false], transport.Sent.Select(message => Has(message, indicator)));
    }

    [Fact]
    public void CommonBatchThatNamesByIndex()
    {
        var transport = new InMemory();
        using Client client = Client.Over(transport, KmipVersion.V2_1);
        using Batch batch = client.Batch();
        batch.Add(new DestroyRequest().WithUniqueIdentifier(Id.Index(2)));
        batch.Add(new EncryptRequest().WithData(OperationData.Index(1)));
        batch.Send();
        Assert.All(Rows("batch_that_names_by_index"), row => Assert.True(Has(transport.Sent[0], Unhex(row[0]))));
    }

    [Fact]
    public void CommonRetryAsItWasSaid()
    {
        static void Took(string least, Action task)
        {
            var watch = Stopwatch.StartNew();
            task();
            Assert.InRange(watch.Elapsed.TotalMilliseconds, int.Parse(least, Plain) - 5, 20_000);
        }

        foreach (string[] row in Rows("retry_as_it_was_said"))
        {
            uint[] numbers = [.. row[0].Split(':').Select(number => uint.Parse(number, Plain))];
            Retry retry = Retry.Of(numbers[0], TimeSpan.FromMilliseconds(numbers[1]));
            if (numbers[2] != 0)
            {
                retry.WithBackoff(numbers[2]);
            }
            if (numbers[3] != 0)
            {
                retry.MaxDelay(TimeSpan.FromMilliseconds(numbers[3]));
            }
            using (Client client = Client.Connect(To(Watch("loses-2")).WithRetry(retry)))
            {
                Took(row[1], () => client.Locate().Send());
            }
            ClientOptions closes = To(Watch("closes-2")).WithConnectRetry(retry);
            Took(row[1], () => Client.Connect(closes).Dispose());
        }
        using (Client client = Client.Connect(To(Watch("loses-1")).WithRetry(Retry.Times(1))))
        {
            KmipException lost = Assert.ThrowsAny<KmipException>(() => client.Send(Create()));
            Assert.True(lost.IsConnectionFailure && !lost.NothingWasSent, lost.ToString());
        }
        Retry also = Retry.Times(1).WithAlso(Operation.Create);
        using (Client client = Client.Connect(To(Watch("loses-1")).WithRetry(also)))
        {
            Assert.NotEmpty(client.Send(Create()).UniqueIdentifier.Text!);
        }
        foreach (bool part in new[] { false, true })
        {
            Retry encrypts = Retry.Times(1).WithAlso(Operation.Encrypt);
            using Client client = Client.Connect(To(Watch("loses-1")).WithRetry(encrypts));
            EncryptRequest encrypt = new EncryptRequest().WithUniqueIdentifier("a-key").WithData([1]);
            encrypt.InitIndicator = part ? true : null;
            KmipException error = Assert.ThrowsAny<KmipException>(() => client.Send(encrypt));
            Assert.Equal(part, error.IsConnectionFailure);
        }
    }

    [Fact]
    public void CommonTransferThatCannotBegin()
    {
        string folder = Directory.CreateTempSubdirectory("kmipkit-csharp-rest").FullName;
        string[] ports = TestServer.Get().Ask("transfer import").Split(' ');
        using (Client from = Client.Connect(To(int.Parse(ports[1], Plain))))
        using (Client target = Client.Connect(To(int.Parse(ports[2], Plain))))
        {
            TransferOptions options = new TransferOptions().WithEverything().WithWrappingKey("nothing", "kek-target");
            KmipException error = Assert.ThrowsAny<KmipException>(
                () => Transfer.Run(from, target, "old", Path.Combine(folder, "old.journal"), options));
            Assert.Equal(ErrorKind.Configuration, error.Kind);
            Assert.Contains("`nothing`", error.Message);
            Assert.False(error.NothingWasSent);
        }
        Assert.Equal("holds 1", TestServer.Get().Ask("holds " + ports[2]));
        Directory.Delete(folder, recursive: true);
    }

    [Fact]
    public void CommonTransferThatSaysNothing()
    {
        string folder = Directory.CreateTempSubdirectory("kmipkit-csharp-rest").FullName;
        string journal = Path.Combine(folder, "old.journal");
        string[] ports = TestServer.Get().Ask("transfer import").Split(' ');
        using (Client from = Client.Connect(To(int.Parse(ports[1], Plain))))
        using (Client target = Client.Connect(To(int.Parse(ports[2], Plain))))
        {
            TransferOptions[] wrong = [new(), new() { Everything = true, Only = ["aes"] }];
            foreach (TransferOptions options in wrong)
            {
                KmipException error = Assert.ThrowsAny<KmipException>(
                    () => Transfer.Run(from, target, "old", journal, options));
                Assert.Equal(ErrorKind.InvalidArgument, error.Kind);
                Assert.True(error.NothingWasSent);
            }
            TransferReport none = Transfer.Run(from, target, "old", journal, new TransferOptions { Only = [] });
            Assert.True(none.Complete);
            Assert.Empty(none.Objects);
        }
        Assert.Equal("holds 1", TestServer.Get().Ask("holds " + ports[2]));
        Directory.Delete(folder, recursive: true);
    }

    [Fact]
    public void CommonTransferJournalOfAnOlderVersion()
    {
        string folder = Directory.CreateTempSubdirectory("kmipkit-csharp-rest").FullName;
        string journal = Path.Combine(folder, "old.journal");
        byte[] older = Convert.FromHexString(Cases.Rows("transfer_journal_of_an_older_version").First()[0]);
        string[] ports = TestServer.Get().Ask("transfer import").Split(' ');
        using (Client from = Client.Connect(To(int.Parse(ports[1], Plain))))
        using (Client target = Client.Connect(To(int.Parse(ports[2], Plain))))
        {
            TransferOutcome[] Run() => [.. Transfer.Run(from, target, "old", journal, new TransferOptions
            {
                Only = ["aes", "aes-old"],
                AllowClearMaterial = true,
            }).Objects.Select(each => each.Outcome)];
            Assert.Equal([TransferOutcome.Moved, TransferOutcome.Moved], Run());
            File.WriteAllBytes(journal, older);
            Assert.Equal([TransferOutcome.AlreadyThere, TransferOutcome.AlreadyThere], Run());
            Assert.Equal(older, File.ReadAllBytes(journal));
        }
        Directory.Delete(folder, recursive: true);
    }

    [Fact]
    public void CommonEnvelopeRewrappedAlone()
    {
        string folder = Directory.CreateTempSubdirectory("kmipkit-csharp-rest").FullName;
        string At(string name) => Path.Combine(folder, name);
        File.WriteAllText(At("plain"), "what is sealed");
        int port = int.Parse(TestServer.Get().Ask("envelope")["envelope ".Length..], Plain);
        using (Client client = Client.Connect(To(port)))
        {
            Id[] keys = [.. new int[2].Select(_ =>
            {
                Id key = client.Send(Create()).UniqueIdentifier;
                client.Activate(key).Send();
                return key;
            })];
            using var envelope = new Envelope(keys[0]);
            using var other = new Envelope(keys[1]);
            envelope.SealFile(client, At("plain"), At("sealed"), "a file"u8);
            foreach (string file in new[] { "second", "sealed" })
            {
                envelope.RewrapFile(client, At("sealed"), At(file), keys[1]);
                Assert.Equal(keys[1].Text, Envelope.InfoFile(At(file)).Key);
                other.OpenFile(client, At(file), At("opened"), "a file"u8);
                Assert.Equal("what is sealed", File.ReadAllText(At("opened")));
            }
        }
        Directory.Delete(folder, recursive: true);
    }

    [Fact]
    public async Task CommonClientChangedWhileOpen()
    {
        Item device = Item.Structure(Tag.Credential,
            Item.Enumeration(Tag.CredentialType, CredentialType.Device),
            Item.Structure(Tag.CredentialValue, Item.Text(Tag.DeviceSerialNumber, "SN-0042")));
        ClientOptions Echo() => To(TestServer.Get().EchoPort).WithEncoding(Encoding.Json)
            .WithExtensionNames(ExtensionNames.ByName);
        using Client client = Client.Connect(Echo());
        using AsyncPool pool = AsyncPool.Open(Echo(), 1);
        int given = Watch("given");
        using Client reader = Client.Connect(To(given));
        using AsyncPool readers = AsyncPool.Open(To(given), 1);
        foreach (dynamic open in new object[] { client, pool })
        {
            Task<string> Sent() => Came(() => open is Client one
                ? Task.Run(() => one.Send(Create(), With([Field()])))
                : ((AsyncPool)open).SendAsync(Create(), With([Field()])));
            Assert.DoesNotContain("SN-0042", await Sent());
            open.AddCredential(device);
            Assert.Contains("SN-0042", await Sent());
            Assert.True((bool)open.RemoveCredential(device));
            Assert.False((bool)open.RemoveCredential(device));
            string without = await Sent();
            Assert.DoesNotContain("SN-0042", without);
            Assert.Contains("0x540001", without);
            open.AddVendor(Vendor.Of(Cosmian));
            string named = await Sent();
            Assert.Contains("CertificateAttributes", named);
            Assert.DoesNotContain("0x540001", named);
        }
        GetAttributesRequest about = new GetAttributesRequest().WithUniqueIdentifier("fake-1");
        foreach (dynamic open in new object[] { reader, readers })
        {
            Task<string> Sent() => Came(() => open is Client one
                ? Task.Run(() => one.Send(about)) : ((AsyncPool)open).SendAsync(about));
            Assert.Equal("refused", await Sent());
            open.SetSettings(new Settings().WithUnreadableAttributes(UnreadableAttributes.Keep));
            Assert.Equal("taken", await Sent());
            open.SetSettings(new Settings().WithUnreadableAttributes(UnreadableAttributes.Fail));
            Assert.Equal("refused", await Sent());
            open.SetSettings(new Settings().WithMaskNames(MaskNames.Number));
            Assert.Equal(MaskNames.Number, ((Settings)open.Settings()).MaskNames);
        }
    }

    /// <summary>What a parameter of a shortcut is given, by its type and the name of the shortcut.</summary>
    private static object Argument(Type type, string shortcut) => type switch
    {
        _ when type == typeof(string) => "key",
        _ when type == typeof(Id) => Id.Of("key"),
        // An algorithm, a type of object and a tag.
        _ when type == typeof(uint) => shortcut == "DeleteAttribute" ? Tag.Comment : CryptographicAlgorithm.Aes,
        _ when type == typeof(int) => 256,
        _ when type == typeof(KeyPurpose) => shortcut == "CreateKeyPair" ? KeyPurpose.Sign : KeyPurpose.Encrypt,
        _ when type == typeof(byte[]) => new byte[] { 1, 2 },
        _ when type == typeof(OperationData) => OperationData.OutputOf(1),
        _ when type == typeof(VendorAttributeName) => new VendorAttributeName("acme", "tier"),
        _ when type == typeof(Item) => shortcut switch
        {
            "Register" => Structures.SymmetricKey(new KeyBlock
            {
                KeyFormatType = KeyFormatType.Raw,
                KeyMaterial = new byte[16],
                CryptographicAlgorithm = CryptographicAlgorithm.Aes,
                CryptographicLength = 128,
            }.ToItem()),
            "Revoke" => Structures.RevocationReason(RevocationReasonCode.Superseded),
            "DeleteAttribute" => Item.Enumeration(Tag.AttributeReference, Tag.Comment),
            _ => Item.Text(Tag.Comment, "a comment"),
        },
        _ => throw new ArgumentException(type.Name, nameof(type)),
    };

    /// <summary>Each shortcut of the asynchronous pool sends what that of the client does.</summary>
    [Fact]
    public async Task TheShortcutsOfTheAsynchronousPoolAreThoseOfTheClient()
    {
        var (now, later) = (new InMemory(), new InMemory());
        using Client client = Client.Over(now, KmipVersion.V2_1);
        using AsyncPool pool = AsyncPool.Over(later, KmipVersion.V2_1);
        int shortcuts = 0;
        foreach (MethodInfo ofPool in ShortcutsTest.WrittenByHand(typeof(AsyncPool)))
        {
            Type[] takes = [.. ofPool.GetParameters().Select(parameter => parameter.ParameterType)];
            object[] arguments = [.. takes.Select(type => Argument(type, ofPool.Name))];
            MethodInfo ofClient = typeof(Client).GetMethod(ofPool.Name, takes)!;
            foreach (var (from, method) in new (object, MethodInfo)[] { (client, ofClient), (pool, ofPool) })
            {
                object call = method.Invoke(from, arguments)!;
                try
                {
                    if (call.GetType().GetMethod("Send", [])!.Invoke(call, []) is Task answer)
                    {
                        await answer;
                    }
                }
                catch (Exception refused) when ((refused.InnerException ?? refused) is KmipException)
                {
                    // The transport answers no request: what was sent is what is looked at.
                }
            }
            shortcuts++;
            Assert.True(shortcuts == later.Sent.Count && shortcuts == now.Sent.Count, ofPool.ToString());
            Assert.True(now.Sent[^1].SequenceEqual(later.Sent[^1]), ofPool.ToString());
        }
        Assert.True(shortcuts > 30, $"found {shortcuts}");
    }

    /// <summary>What each option of a shortcut writes is the field of the request.</summary>
    [Fact]
    public void TheOptionsOfAShortcutAreFieldsOfItsRequest()
    {
        var transport = new InMemory();
        using Client client = Client.Over(transport, KmipVersion.V2_1);
        byte[] some = [1, 2, 3];
        Item comment = Item.Text(Tag.Comment, "a");
        Item contact = Item.Text(Tag.ContactInformation, "b");
        Item wrapped = new KeyWrappingSpecification
        {
            WrappingMethod = WrappingMethod.Encrypt,
            EncryptionKeyInformation = new KeyInformation { UniqueIdentifier = "kek" },
        }.ToItem();
        Item parameters = new CryptographicParameters().WithBlockCipherMode(BlockCipherMode.Gcm).ToItem();

        void Same(Action send, Request request)
        {
            Assert.ThrowsAny<KmipException>(send);
            Assert.ThrowsAny<KmipException>(() => SendAny(client, request));
            Assert.Equal(Convert.ToHexString(transport.Sent[^1]), Convert.ToHexString(transport.Sent[^2]));
        }

        Same(() => client.Create(ObjectType.SecretData).Send(),
            new CreateRequest().WithObjectType(ObjectType.SecretData));
        Same(() => client.SetAttribute("k", comment).Send(),
            new SetAttributeRequest().WithUniqueIdentifier("k").WithNewAttribute(comment));
        Same(() => client.CreateKeyPair(CryptographicAlgorithm.Rsa, 2048, KeyPurpose.Sign).WithPrivateKeyAttribute(comment)
                .WithPublicKeyAttribute(contact).Send(),
            new CreateKeyPairRequest()
                .WithCommonAttributes(new Attributes()
                    .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Rsa)
                    .AddInteger(Tag.CryptographicLength, 2048))
                .WithPrivateKeyAttributes(new Attributes().AddUsage(CryptographicUsageMask.Sign).AddItem(comment))
                .WithPublicKeyAttributes(new Attributes().AddUsage(CryptographicUsageMask.Verify).AddItem(contact)));
        Same(() => client.Locate().WithOffsetItems(5).Send(), new LocateRequest().WithOffsetItems(5));
        Same(() => client.Get("k").WithKeyFormat(KeyFormatType.Raw).WithKeyWrapType(KeyWrapType.AsRegistered)
                .WithKeyCompression(KeyCompressionType.EcPublicKeyTypeUncompressed).WithWrappedWith(wrapped).Send(),
            new GetRequest().WithUniqueIdentifier("k").WithKeyFormatType(KeyFormatType.Raw)
                .WithKeyWrapType(KeyWrapType.AsRegistered)
                .WithKeyCompressionType(KeyCompressionType.EcPublicKeyTypeUncompressed)
                .WithKeyWrappingSpecification(wrapped));
        Item reason = Structures.RevocationReason(RevocationReasonCode.KeyCompromise);
        RevokeRequest revoked = new RevokeRequest().WithUniqueIdentifier("k").WithRevocationReason(reason)
            .WithCompromiseOccurrenceDate(7);
        Same(() => client.Revoke("k", reason).WithCompromisedAt(7).Send(), revoked);
        Same(() => client.Revoke("k", reason).WithCompromisedAt(DateTimeOffset.FromUnixTimeSeconds(7)).Send(), revoked);
        Same(() => client.ModifyAttribute("k", comment).WithReplacing(contact).Send(),
            new ModifyAttributeRequest().WithUniqueIdentifier("k").WithNewAttribute(comment)
                .WithCurrentAttribute(contact));

        Same(() => client.Encrypt("k", some).WithParameters(parameters).WithIv([9]).WithAdditionalData([8])
                .FirstPart().Send(),
            new EncryptRequest().WithUniqueIdentifier("k").WithData(some).WithCryptographicParameters(parameters)
                .WithIvCounterNonce([9]).WithAuthenticatedEncryptionAdditionalData([8]).WithInitIndicator(true));
        Same(() => client.Decrypt("k", some).WithParameters(parameters).WithIv([9]).WithAdditionalData([8])
                .WithTag([7]).NextPart([6]).Send(),
            new DecryptRequest().WithUniqueIdentifier("k").WithData(some).WithCryptographicParameters(parameters)
                .WithIvCounterNonce([9]).WithAuthenticatedEncryptionAdditionalData([8])
                .WithAuthenticatedEncryptionTag([7]).WithCorrelationValue([6]));
        // Of what an earlier request of a batch gave, with a client or with a pool.
        OperationData earlier = OperationData.OutputOf(1);
        var later = new InMemory();
        using AsyncPool pool = AsyncPool.Over(later, KmipVersion.V2_1);
        void Both(Action send, Func<Task> wait, Request request)
        {
            Same(send, request);
            Assert.ThrowsAny<KmipException>(() => wait().GetAwaiter().GetResult());
            Assert.Equal(Convert.ToHexString(transport.Sent[^1]), Convert.ToHexString(later.Sent[^1]));
        }
        Both(() => client.Encrypt("k", earlier).Send(), () => pool.Encrypt("k", earlier).Send(),
            new EncryptRequest().WithUniqueIdentifier("k").WithData(earlier));
        Both(() => client.Decrypt("k", earlier).Send(), () => pool.Decrypt("k", earlier).Send(),
            new DecryptRequest().WithUniqueIdentifier("k").WithData(earlier));
        Both(() => client.Sign("k", earlier).Send(), () => pool.Sign("k", earlier).Send(),
            new SignRequest().WithUniqueIdentifier("k").WithData(earlier));
        Both(() => client.SignatureVerify("k", earlier, some).Send(),
            () => pool.SignatureVerify("k", earlier, some).Send(),
            new SignatureVerifyRequest().WithUniqueIdentifier("k").WithData(earlier).WithSignatureData(some));
        Both(() => client.Mac("k", earlier).Send(), 
            () => AsyncShortcutExtensions.Send(pool.Mac("k", earlier), CancellationToken.None),
            new MacRequest().WithUniqueIdentifier("k").WithData(earlier));
        Both(() => client.MacVerify("k", earlier, some).Send(), () => pool.MacVerify("k", earlier, some).Send(),
            new MacVerifyRequest().WithUniqueIdentifier("k").WithData(earlier).WithMacData(some));

        Same(() => client.Sign("k", some).NextPart([6]).LastPart().Send(),
            new SignRequest().WithUniqueIdentifier("k").WithData(some).WithCorrelationValue([6])
                .WithFinalIndicator(true));
        Same(() => client.SignatureVerify("k", some, [5]).FirstPart().Send(),
            new SignatureVerifyRequest().WithUniqueIdentifier("k").WithData(some).WithSignatureData([5])
                .WithInitIndicator(true));
        Same(() => client.Mac("k", some).LastPart().Send(),
            new MacRequest().WithUniqueIdentifier("k").WithData(some).WithFinalIndicator(true));
        Same(() => client.MacVerify("k", some, [5]).NextPart([6]).Send(),
            new MacVerifyRequest().WithUniqueIdentifier("k").WithData(some).WithMacData([5])
                .WithCorrelationValue([6]));

        // What goes with a request, and not in it.
        Assert.ThrowsAny<KmipException>(() => client.Destroy("k").WithAsynchronous(AsynchronousIndicator.Optional)
            .WithExtensionField(Item.Integer(0x540001, 7)).Send());
        Assert.True(Has(transport.Sent[^1], Unhex("42000705000000040000000200000000")));
        Assert.True(Has(transport.Sent[^1], Unhex("54000102000000040000000700000000")));
    }

    private static void SendAny(Client client, Request request)
    {
        MethodInfo send = typeof(Client).GetMethods().Single(
            method => method.Name == "Send" && method.IsGenericMethod && method.GetParameters().Length == 1);
        Type response = request.GetType().BaseType!.GetGenericArguments()[0];
        try
        {
            send.MakeGenericMethod(response).Invoke(client, [request]);
        }
        catch (TargetInvocationException failure)
        {
            throw failure.InnerException!;
        }
    }

    /// <summary>A value of a type that is not the one it has by default.</summary>
    private static object? Other(Type type)
    {
        Type plain = Nullable.GetUnderlyingType(type) ?? type;
        return plain switch
        {
            _ when plain == typeof(string) => "a text",
            _ when plain == typeof(bool) => true,
            _ when plain == typeof(byte[]) => new byte[] { 1, 2, 3 },
            _ when plain == typeof(TimeSpan) => TimeSpan.FromSeconds(7),
            _ when plain == typeof(DateOnly) => new DateOnly(2026, 12, 29),
            _ when plain == typeof(nuint) => (nuint)7,
            _ when plain == typeof(Retry) => Retry.Times(7),
            _ when plain.IsEnum => Enum.GetValues(plain).Cast<object>().Last(),
            _ when plain.IsPrimitive => Convert.ChangeType(7, plain, Plain),
            _ when plain.GetConstructor([]) is { } make => make.Invoke([]),
            _ => null,
        };
    }

    /// <summary>Each method With of a class of options sets the property of its name, and no other.</summary>
    [Fact]
    public void EachWithSetsItsPropertyAndNoOther()
    {
        int tried = 0;
        var kinds = new Func<object>[]
        {
            () => new ClientOptions("kms"), () => new ListenerOptions("127.0.0.1:0"), () => new ProbeOptions(),
            () => new Settings(), () => new Call(), () => new Naming(), () => new CryptographicParameters(),
        };
        foreach (Func<object> make in kinds)
        {
            Type type = make().GetType();
            PropertyInfo[] all = [.. type.GetProperties().Where(
                each => each.GetIndexParameters().Length == 0 && each.Name != "VerifiesClients")]; // What others say.
            foreach (MethodInfo with in type.GetMethods().Where(each => each.Name.StartsWith("With")))
            {
                PropertyInfo? own = all.SingleOrDefault(each => each.Name == with.Name[4..]);
                ParameterInfo[] takes = with.GetParameters();
                if (own is null || takes.Length != 1 || with.Name == "WithHttps" || Other(takes[0].ParameterType) is not { } value)
                {
                    continue; // Of several things at once: by a test of its own.
                }
                object options = make();
                object?[] before = [.. all.Select(each => each.GetValue(options))];
                Assert.Same(options, with.Invoke(options, [value]));
                foreach (var (property, was) in all.Zip(before))
                {
                    object? now = property.GetValue(options);
                    string what = $"{type.Name}.{with.Name}: {property.Name} is {now}";
                    if (property != own)
                    {
                        Assert.True(Equals(was, now) || now is System.Collections.IEnumerable, what);
                    }
                    else if (now is ushort or nuint or int or uint or long)
                    {
                        Assert.True(Convert.ToString(value, Plain) == Convert.ToString(now, Plain), what);
                    }
                    else
                    {
                        Assert.True(now is byte[] bytes ? bytes.SequenceEqual((byte[])value) : Equals(now, value), what);
                    }
                }
                tried++;
            }
        }
        Assert.True(tried > 120, $"tried {tried}");
    }

    [Fact]
    public void TheValuesAProgramMakes()
    {
        Settings settings = new Settings().WithTagNames(TagNames.Hexadecimal).WithKeepUnreadAnswer(0)
            .Or(new Settings().WithTagNames(TagNames.ByName).WithMaskNames(MaskNames.Number).WithKeepUnreadAnswer(64));
        Assert.Equal((TagNames.Hexadecimal, MaskNames.Number, 0),
            (settings.TagNames, settings.MaskNames, settings.KeepUnreadAnswer));
        Assert.Equal(64, new Settings().Or(new Settings().WithKeepUnreadAnswer(64)).KeepUnreadAnswer);

        Assert.Equal(new Vendor("Acme", 1, 2, 3), Vendor.Of("Acme", 1, 2, 3));
        Assert.Equal([1, 2], OperationData.Of([1, 2]).Bytes!);
        Assert.Null(OperationData.Index(1).Bytes);

        Assert.True(new Attributes().IsEmpty);
        Attributes attributes = new Attributes().AddName("a key").AddRaw(Item.Text(Tag.Comment, "a"));
        Assert.False(attributes.IsEmpty);
        Assert.Equal("a key", attributes.Name());
        Assert.Equal(Item.Text(Tag.Comment, "a"), attributes.First(Tag.Comment));

        Item link = Item.Link(LinkType.ReplacementObjectLink, "next", KmipVersion.V3_0);
        Assert.Equal(link.Tag, Item.LinkTag(LinkType.ReplacementObjectLink, KmipVersion.V3_0));
        Assert.Equal(Tag.Link, Item.LinkTag(LinkType.ReplacementObjectLink, KmipVersion.V2_1));
        Item two = Item.Structure(Tag.Attributes, link, Item.Text(Tag.Comment, "a"));
        Assert.Equal((2, link), (two.Count, two.At(0)));
        Assert.Equal(0x80000002, Kmip.VendorValue(Cosmian, Tag.BlockCipherMode, "GCMSIV"));

        var refused = new KmipServerException(ErrorKind.Server, "no");
        Assert.Equal(("no", ErrorKind.Server), (refused.Message, refused.Kind));
        Assert.Empty(refused.CorrelationValue);
        Assert.Same(refused, KmipException.From(new AggregateException(refused)));
        Assert.Null(KmipException.From(new AggregateException(refused, refused)));

        using Client client = Client.Over(new InMemory(), KmipVersion.V3_0);
        Assert.Equal(Item.UniqueIdentifier(Tag.UniqueIdentifier, "k", KmipVersion.V3_0),
            client.UniqueIdentifier(Tag.UniqueIdentifier, "k"));
    }

    [Fact]
    public void ABatchHasATimeOfItsOwn()
    {
        using Client client = Client.Connect(To(Watch("silent")));
        using Batch batch = client.Batch().WithExchangeTimeout(TimeSpan.FromMilliseconds(300));
        batch.Add(new LocateRequest());
        Assert.Equal(ErrorKind.Timeout, Assert.ThrowsAny<KmipException>(() => batch.Send()).Kind);
    }

    /// <summary>An answer that is cut says so, and one that was kept whole does not.</summary>
    [Fact]
    public void AnAnswerThatIsKeptSaysWhetherItIsWhole()
    {
        foreach (var (most, cut) in new[] { (8, true), (4096, false) })
        {
            using Client client = Client.Connect(
                To(Watch("unreadable")).WithEncoding(Encoding.Json).WithKeepUnreadAnswer(most));
            UnreadAnswer kept = Assert.ThrowsAny<KmipException>(() => client.Locate().Send()).UnreadAnswer!;
            Assert.Equal(cut, kept.Truncated);
        }
    }

    /// <summary>What a profile says of the agreement on the version, from a text and from a file.</summary>
    [Fact]
    public void AProfileThatIsStrict()
    {
        Assert.Equal(Negotiation.UnreadableIsRefusal, Profile.Find(Cosmian, "5.30.0").Negotiation());
        string example = File.ReadAllText(Path.Combine(
            TestServer.RepositoryRoot(), "crates", "kmipkit", "tests", "profile-files", "example-kms.yaml"));
        string Named(string name) => example.Replace("\r\n", "\n").Replace("Example KMS", name)
            .Replace("setting: mask_names\n    value: number", "setting: negotiation\n    value: only_refusals");
        Profile strict = Profile.FromString(Named("Strict C# KMS"), "1.2.0");
        Assert.Equal(Negotiation.OnlyRefusals, strict.Negotiation());
        string file = Path.GetTempFileName();
        File.WriteAllText(file, Named("Stricter C# KMS"));
        Profile.Load(file);
        File.Delete(file);
        Assert.Equal(Negotiation.OnlyRefusals, Profile.Find("Stricter C# KMS", "1.2.0").Negotiation());
    }

    /// <summary>The answer of a batch as the server wrote it, in the encoding of the client and in no other.</summary>
    [Fact]
    public void TheAnswerOfABatchAsItCame()
    {
        foreach (Encoding encoding in Enum.GetValues<Encoding>())
        {
            using Client client = Client.Connect(To(Watch("plain")).WithEncoding(encoding));
            using Batch batch = client.Batch();
            batch.Add(new LocateRequest());
            BatchResults results = batch.Send();
            byte[]?[] raw = [results.RawTtlv, results.RawJson, results.RawXml];
            Assert.Equal((int)encoding, Array.FindIndex(raw, each => each?.Length > 0));
            Assert.Single(raw, each => each?.Length > 0);
            Assert.Equal(Tag.ResponseMessage, Item.Decode(encoding, raw[(int)encoding]!).Tag);
        }
    }

    /// <summary>What a listener does with a message over a limit of its own: the one that sent it is not answered.</summary>
    [Fact]
    public async Task AListenerHasItsLimits()
    {
        TestServer server = TestServer.Get();
        ListenerOptions Listening() => new ListenerOptions("127.0.0.1:0")
            .WithCertificateFile(server.FilePath("server.pem"))
            .WithKeyFile(server.FilePath("server.key"))
            .WithCaFile(server.FilePath("ca.pem"));
        foreach (var (options, answers) in new[]
        {
            (Listening(), true),
            (Listening().WithMaxMessageSize(16), false),
            (Listening().WithMaxDepth(1), false),
        })
        {
            using var listener = Listener.Bind(options);
            var serving = Task.Run(() =>
            {
                using Connection connection = listener.Accept();
                return connection.Serve(new Handler());
            });
            using (Client client = Client.Connect(server.Options().WithPort(listener.Port)
                .WithVersion(KmipVersion.V2_1).WithRetry(Retry.Never())))
            {
                if (answers)
                {
                    client.Query(new QueryRequest());
                }
                else
                {
                    Assert.ThrowsAny<KmipException>(() => client.Query(new QueryRequest()));
                }
            }
            if (answers)
            {
                Assert.Equal(ServeEnd.Closed, await serving.WaitAsync(TimeSpan.FromSeconds(30)));
            }
        }
    }
}
