#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

/// <summary>An operation of a vendor, alone and in a batch, and the fields of the header a program says.</summary>
public sealed class VendorOperationTest
{
    /// <summary>The one of a vendor the server of the tests has: it answers its payload.</summary>
    private const uint VendorOperation = 0x80000001;
    private const uint Unknown = 0x80000002;
    private static readonly Item[] _hello = [Item.Text(Tag.Comment, "hello")];

    static VendorOperationTest() => TestServer.EnsureLibraryLoaded();

    [Fact]
    public void TheFieldsOfTheHeaderAProgramSaysArrive()
    {
        var transport = new KeepingTransport();
        QueryRequest query = new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]);
        var fields = new HeaderFields
        {
            MaximumResponseSize = 4096,
            AttestationCapable = false,
            AttestationTypes = [AttestationType.TpmQuote],
            ServerCorrelationValue = "answer-1",
            TimeStamp = TimeStamp.At,
            TimeStampAt = DateTimeOffset.FromUnixTimeSeconds(7),
        };
        using (var client = Client.Over(transport, KmipVersion.V2_1))
        {
            client.Send(query);
            client.Send(query, new Call().WithHeaderFields(fields));
            using var batch = client.Batch().WithHeaderFields(fields).WithAnyOrder();
            batch.Add(query);
            batch.Send();
            Assert.Throws<ArgumentOutOfRangeException>(() => client.Send(
                query, new Call().WithHeaderFields(new HeaderFields { MaximumResponseSize = 0 })));
        }
        Assert.Equal(3, transport.Sent.Count);
        Assert.Null(transport.Sent[0].Child(Tag.MaximumResponseSize));
        Assert.Null(transport.Sent[0].Child(Tag.TimeStamp));
        foreach (Item header in transport.Sent.GetRange(1, 2))
        {
            Assert.Equal(4096, header.Child(Tag.MaximumResponseSize)!.IntegerValue);
            Assert.False(header.Child(Tag.AttestationCapableIndicator)!.BooleanValue);
            Assert.Equal(AttestationType.TpmQuote, header.Child(Tag.AttestationType)!.EnumerationValue);
            Assert.Equal("answer-1", header.Child(Tag.ServerCorrelationValue)!.TextValue);
            Assert.Equal(7, header.Child(Tag.TimeStamp)!.DateTimeValue);
        }
        Assert.Null(transport.Sent[1].Child(Tag.BatchOrderOption));
        Assert.False(transport.Sent[2].Child(Tag.BatchOrderOption)!.BooleanValue);

        // KMIP 3.0 has no Batch Order Option.
        using var newer = Client.Over(transport, KmipVersion.V3_0);
        using var refused = newer.Batch().WithAnyOrder();
        refused.Add(query);
        Assert.Equal(ErrorKind.InvalidRequest, Assert.ThrowsAny<KmipException>(() => refused.Send()).Kind);
        Assert.Equal(3, transport.Sent.Count);
    }

    [Fact]
    public void ThePayloadOfAResponseThatCannotBeRead()
    {
        using var client = Client.Over(new IntegerOperation(), KmipVersion.V2_1);
        using var batch = client.Batch();
        var query = batch.Add(new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]));
        var read = batch.Add(new DiscoverVersionsRequest());
        BatchResults results = batch.Send();
        Assert.Equal(ErrorKind.InvalidResponse, Assert.ThrowsAny<KmipException>(() => results.Get(query)).Kind);
        Assert.NotEmpty(results.Payload(query).ChildrenWith(Tag.Operation));
        Assert.True(results.Succeeded(read));
        Assert.Throws<ArgumentException>(() => results.Payload(read));
    }

    /// <summary>An Operation in the answer of a Query is an Integer.</summary>
    private sealed class IntegerOperation : ITransport
    {
        public byte[] Exchange(byte[] request)
        {
            byte[] reply = Kmip.Respond(new Handler(), request).Bytes;
            byte[] operation = [0x42, 0, 0x5C, 5, 0, 0, 0, 4, 0, 0, 0, (byte)Operation.DiscoverVersions];
            reply[reply.AsSpan().IndexOf(operation) + 3] = 2;
            return reply;
        }
    }

    [Fact]
    public void TheFieldsOfAVendorGoInOneRequestOfABatch()
    {
        static Item Field(int value) => Item.Integer(0x54FFFF, value);
        var transport = new KeepingTransport(new Handler().OnQuery((_, _, answer) => new QueryResponse(
            answer.Operations, null, null, null, null, null, null, null, null, null, null, null, null,
            null, null, extensions: [Field(9)])));
        QueryRequest query = new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]);
        using var client = Client.Over(transport, KmipVersion.V2_1);
        using var batch = client.Batch();
        using var other = client.Batch();
        var first = batch.Add(query);
        var second = batch.Add(query);
        OperationReceipt asked = batch.AddOperation(VendorOperation, _hello);
        // The second time, added after those of before.
        batch.Extensions(second, [Field(1), Field(2)]).Extensions(second, [Field(3)]);
        batch.Extensions(asked, [Field(4)]).Ephemeral(asked);
        var stray = other.Add(query);
        Assert.Throws<ArgumentException>(() => batch.Extensions(stray, [Field(5)]));
        Assert.Throws<ArgumentNullException>(() => batch.Extensions(first, null!));
        Assert.ThrowsAny<KmipException>(() => batch.Extensions(first, [null!]));
        BatchResults results = batch.Send();
        // Those of a response are read there too.
        Assert.Equal(9, Assert.Single(results.Get(first).Extensions).IntegerValue);
        Assert.Throws<ArgumentException>(() => batch.Extensions(first, [Field(6)]));

        IReadOnlyList<Item> items = Assert.Single(transport.Messages).ChildrenWith(Tag.BatchItem);
        var fields = items.Select(item => item.Child(Tag.RequestPayload)!.ChildrenWith(0x54FFFF)
            .Select(each => each.IntegerValue!.Value).ToArray()).ToArray();
        Assert.Equal<int[]>([[], [1, 2, 3], [4]], fields);
        Assert.Equal([Tag.Comment, 0x54FFFFu], items[2].Child(Tag.RequestPayload)!.Children.Select(each => each.Tag));
        Assert.NotNull(items[2].Child(Tag.Ephemeral));
    }

    [Fact]
    public async Task AnOperationOfAVendor()
    {
        var server = TestServer.Get();
        var small = new HeaderFields { MaximumResponseSize = 64 };
        using (var client = Client.Connect(server.Options()))
        {
            Item answer = client.SendOperation(VendorOperation, _hello);
            Assert.Equal(Tag.ResponsePayload, answer.Tag);
            Assert.Equal("hello", answer.Child(Tag.Comment)!.TextValue);
            Assert.Equal(
                ErrorKind.InvalidRequest,
                Assert.ThrowsAny<KmipException>(() => client.SendOperation(Operation.Get, [])).Kind);
            // What is missing is refused, and what is empty is sent.
            Assert.Throws<ArgumentNullException>(() => client.SendOperation(VendorOperation, null!));
            Assert.Equal(
                ResultReason.OperationNotSupported,
                Assert.Throws<KmipServerException>(() => client.SendOperation(Unknown, [])).ResultReason);
            Assert.Equal(
                ResultReason.ResponseTooLarge,
                Assert.Throws<KmipServerException>(() => client.SendOperation(
                    VendorOperation, _hello, new Call().WithHeaderFields(small))).ResultReason);

            using var batch = client.Batch();
            batch.WithOnError(BatchErrorContinuationOption.Continue);
            OperationReceipt first = batch.AddOperation(VendorOperation, _hello);
            OperationReceipt unknown = batch.AddOperation(Unknown, []);
            var query = batch.Add(new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]));
            BatchResults results = batch.Send();
            Assert.True(results.Succeeded(first));
            Assert.Equal("hello", results.Payload(first).Child(Tag.Comment)!.TextValue);
            Assert.False(results.Succeeded(unknown));
            Assert.Throws<KmipServerException>(() => results.Payload(unknown));
            QueryResponse queried = results.Get(query);
            Assert.NotEmpty(queried.Operations!);
            Assert.Throws<ArgumentException>(() => results.Payload(query));
            using var another = client.Batch();
            Assert.Throws<ArgumentException>(() => results.Payload(another.AddOperation(VendorOperation, _hello)));
        }

        // What the connection says, a call says over it.
        using (var client = Client.Connect(server.Options().WithHeaderFields(small)))
        {
            Assert.Throws<KmipServerException>(() => client.SendOperation(VendorOperation, _hello));
            var large = new HeaderFields { MaximumResponseSize = 100_000 };
            client.SendOperation(VendorOperation, _hello, new Call().WithHeaderFields(large));
        }

        using var pool = AsyncPool.Open(server.Options(), 2);
        Item later = await pool.SendOperationAsync(VendorOperation, _hello);
        Assert.Equal("hello", later.Child(Tag.Comment)!.TextValue);
        await Assert.ThrowsAsync<KmipServerException>(() => pool.SendOperationAsync(Unknown, []));
    }

    private sealed class KeepingTransport(Handler? handler = null) : ITransport
    {
        public List<Item> Messages { get; } = [];

        public List<Item> Sent => Messages.ConvertAll(message => message.Child(Tag.RequestHeader)!);

        public byte[] Exchange(byte[] request)
        {
            Messages.Add(Item.Decode(Encoding.Ttlv, request));
            return Kmip.Respond(handler ?? new Handler(), request).Bytes;
        }
    }
}
