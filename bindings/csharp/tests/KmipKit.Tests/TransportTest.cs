using System;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

/// <summary>What a transport of the program says of itself, and the requests of the server over it.</summary>
public class TransportTest
{
    private static readonly TlsDetails Tls = new("TLSv1.3", null, "X25519MLKEM768");

    static TransportTest() => TestServer.EnsureLibraryLoaded();

    private static QueryRequest Query => new() { QueryFunctions = [(uint)QueryFunction.QueryServerInformation] };

    private static byte[] Rewritten(Encoding from, byte[] message, Encoding to) =>
        Item.Decode(from, message).Encode(to);

    /// <summary>Over a handler in memory, in an encoding.</summary>
    private class Carried(Encoding encoding) : ITransport, IAsyncTransport
    {
        internal byte[] Last { get; private set; } = [];

        public Encoding Encoding => encoding;

        public TlsDetails? TlsDetails => Tls;

        public byte[] Exchange(byte[] request)
        {
            Last = (byte[])request.Clone();
            byte[] answer = Kmip.Respond(new Handler(), Rewritten(encoding, request, Encoding.Ttlv)).Bytes;
            return Rewritten(Encoding.Ttlv, answer, encoding);
        }

        public Task<byte[]> ExchangeAsync(byte[] request) => Task.FromResult(Exchange(request));

        public void Dispose()
        {
        }
    }

    /// <summary>The same, which can do the rest too.</summary>
    private sealed class Whole(Encoding encoding) : Carried(encoding), ITransport, IResponder
    {
        internal TimeSpan Limit { get; private set; }

        internal int ToCome { get; set; }

        internal int Replies { get; private set; }

        internal string? Broken { get; init; }

        public bool LimitNextExchange(TimeSpan timeout)
        {
            Limit = timeout;
            return true;
        }

        /// <summary>What the client sent last, as if the server sent it; then, the end.</summary>
        public byte[]? Receive() => ToCome-- > 0 ? Last : null;

        public void Reply(byte[] response)
        {
            if (Broken is not null)
            {
                throw new InvalidOperationException(Broken);
            }
            Assert.NotEmpty(Rewritten(Encoding, response, Encoding.Ttlv));
            Replies++;
        }
    }

    [Theory]
    [InlineData(Encoding.Ttlv, 0x42)]
    [InlineData(Encoding.Json, (int)'{')]
    [InlineData(Encoding.Xml, (int)'<')]
    public async Task ATransportInAnEncoding(Encoding encoding, int first)
    {
        var carried = new Carried(encoding);
        using (var client = Client.Over(carried, KmipVersion.V2_1))
        {
            client.Send(Query);
            Assert.Equal(first, carried.Last[0]);
            Assert.Equal(Tls, client.TlsDetails());
            // One that says no more can do neither.
            var limited = Assert.ThrowsAny<KmipException>(
                () => client.Send(Query, new Call().WithExchangeTimeout(TimeSpan.FromSeconds(1))));
            Assert.Equal(ErrorKind.Configuration, limited.Kind);
            Assert.Equal(
                ErrorKind.Configuration, Assert.ThrowsAny<KmipException>(() => client.Serve(new Handler())).Kind);
        }
        var again = new Carried(encoding);
        using var pool = AsyncPool.Over(again, KmipVersion.V2_1);
        await pool.SendAsync(Query);
        Assert.Equal(first, again.Last[0]);
        Assert.Equal(Tls, pool.TlsDetails());
    }

    [Theory]
    [InlineData(Encoding.Ttlv)]
    [InlineData(Encoding.Json)]
    [InlineData(Encoding.Xml)]
    public void ALimitAndTheRequestsOfTheServer(Encoding encoding)
    {
        var whole = new Whole(encoding);
        using (var client = Client.Over(whole, KmipVersion.V2_1))
        {
            client.Send(Query, new Call().WithExchangeTimeout(TimeSpan.FromMilliseconds(1500)));
            Assert.Equal(TimeSpan.FromMilliseconds(1500), whole.Limit);
            client.Send(Query, new Call().WithExchangeTimeout(TimeSpan.FromMilliseconds(-1)));
            Assert.True(whole.Limit < TimeSpan.Zero);
            whole.ToCome = 2;
            Assert.Equal(ServeEnd.Closed, client.Serve(new Handler()));
            Assert.Equal(2, whole.Replies);
        }
        var broken = new Whole(encoding) { Broken = "the tunnel is down", ToCome = 1 };
        using var over = Client.Over(broken, KmipVersion.V2_1);
        var down = Assert.ThrowsAny<KmipException>(() => over.Serve(new Handler()));
        Assert.Equal(ErrorKind.Connection, down.Kind);
        Assert.Contains("the tunnel is down", down.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void MessageLength()
    {
        byte[] header = [0x42, 0x00, 0x7b, 0x01, 0, 0, 0, 0x10, 0x42];
        Assert.Equal(24, Kmip.MessageLength(header));
        Assert.Equal(24, Kmip.MessageLength(header, 24));
        Assert.ThrowsAny<KmipException>(() => Kmip.MessageLength(header, 23));
        Assert.ThrowsAny<KmipException>(() => Kmip.MessageLength(new byte[7]));
        header[3] = 2; // no structure
        Assert.ThrowsAny<KmipException>(() => Kmip.MessageLength(header));
    }
}
