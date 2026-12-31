#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

public sealed class ServeAndDiagnosticsTest
{
    static ServeAndDiagnosticsTest() => TestServer.EnsureLibraryLoaded();

    [Fact]
    public async Task ListenerAcceptTimeoutAndDisposeInterruptWork()
    {
        var server = TestServer.Get();
        using var listener = Listener.Bind(new ListenerOptions("127.0.0.1:0")
            .WithCertificateFile(server.FilePath("client.pem"))
            .WithKeyFile(server.FilePath("client.key"))
            .WithCaFile(server.FilePath("ca.pem"))
            .WithAcceptTimeout(TimeSpan.FromMilliseconds(150)));

        Assert.True(listener.Port > 0);
        var timeoutEx = Assert.Throws<KmipLibraryException>(() => listener.Accept());
        Assert.Equal(ErrorKind.Timeout, timeoutEx.Kind);

        // Close from another thread while Accept() is waiting.
        using var listener2 = Listener.Bind(new ListenerOptions("127.0.0.1:0")
            .WithCertificateFile(server.FilePath("client.pem"))
            .WithKeyFile(server.FilePath("client.key"))
            .WithCaFile(server.FilePath("ca.pem"))
            .WithAcceptTimeout(TimeSpan.FromSeconds(30)));

        // Nothing public says that Accept waits; its handle is in use then. Closed before, there is nothing to interrupt.
        const BindingFlags Hidden = BindingFlags.Instance | BindingFlags.NonPublic;
        object handle = typeof(Listener).GetField("_lock", Hidden)!.GetValue(listener2)!;
        FieldInfo calls = typeof(HandleLock).GetField("_calls", Hidden)!;
        var closeTask = Task.Run(async () =>
        {
            while ((int)calls.GetValue(handle)! == 0)
            {
                await Task.Delay(5);
            }
            listener2.Dispose();
        });
        var closedEx = Assert.Throws<KmipLibraryException>(() => listener2.Accept());
        Assert.Equal(ErrorKind.ListenerClosed, closedEx.Kind);
        await closeTask;
    }

    /// <summary>
    /// One connection from a client with <paramref name="client"/> to a listener with
    /// <paramref name="options"/>: whether TLS agreed. If not, both sides say so with the kind
    /// <see cref="ErrorKind.Tls"/>.
    /// </summary>
    private static async Task<bool> Handshake(ListenerOptions options, ClientOptions client)
    {
        using var listener = Listener.Bind(options);
        var accepting = Task.Run(() => Record.Exception(() => listener.Accept().Dispose()));
        // One version of KMIP: connecting is the TLS handshake and no more.
        Client? server = null;
        Exception? connecting = Record.Exception(
            () => server = Client.Connect(client.WithPort(listener.Port).WithVersion(KmipVersion.V2_1)));
        // The client stays until the listener has accepted. In TLS 1.3 its handshake ends first, and a listener
        // whose peer hangs up before it has written its session tickets says, on Windows, that the handshake
        // failed.
        Exception? accepted;
        try
        {
            accepted = await accepting.WaitAsync(TimeSpan.FromSeconds(30));
        }
        finally
        {
            server?.Dispose();
        }
        Assert.Equal(connecting is null, accepted is null);
        if (accepted is not null)
        {
            Assert.Equal(ErrorKind.Tls, Assert.IsType<KmipLibraryException>(accepted).Kind);
            Assert.Equal(ErrorKind.Tls, Assert.IsType<KmipLibraryException>(connecting).Kind);
        }
        return accepted is null;
    }

    /// <summary>
    /// The TLS a listener accepts: a client that offers an older version than its minimum, or shares no cipher
    /// suite with it, fails the handshake; one that offers enough connects. The certificates of the tests have
    /// elliptic curve keys.
    /// </summary>
    [Fact]
    public async Task AListenerChoosesItsMinimumTlsVersionAndItsCiphers()
    {
        var server = TestServer.Get();
        ListenerOptions Listening() => new ListenerOptions("127.0.0.1:0")
            .WithCertificateFile(server.FilePath("server.pem"))
            .WithKeyFile(server.FilePath("server.key"))
            .WithCaFiles(server.FilePath("ca.pem"))
            .WithTimeout(TimeSpan.FromSeconds(10));
        ClientOptions AtMost12() => server.Options().WithMaximumTlsVersion(TlsVersion.Tls1_2);
        ClientOptions Only13() => server.Options().WithMinimumTlsVersion(TlsVersion.Tls1_3);

        Assert.True(await Handshake(Listening(), AtMost12()));
        ListenerOptions only13 = Listening().WithMinimumTlsVersion(TlsVersion.Tls1_3);
        Assert.Contains("MinimumTlsVersion", only13.ToString());
        Assert.False(await Handshake(only13, AtMost12()));
        Assert.True(await Handshake(only13, server.Options()));

        ListenerOptions oneCipher = Listening().WithCipherList("ECDHE-ECDSA-AES256-GCM-SHA384");
        Assert.False(await Handshake(oneCipher, AtMost12().WithCipherList("ECDHE-ECDSA-AES128-GCM-SHA256")));
        Assert.True(await Handshake(oneCipher, AtMost12().WithCipherList("ECDHE-ECDSA-AES256-GCM-SHA384")));

        ListenerOptions oneSuite = Listening().WithCipherSuites("TLS_AES_256_GCM_SHA384");
        Assert.False(await Handshake(oneSuite, Only13().WithCipherSuites("TLS_AES_128_GCM_SHA256")));
        Assert.True(await Handshake(oneSuite, Only13().WithCipherSuites("TLS_AES_256_GCM_SHA384")));

        // A list OpenSSL does not have is said when the listener is made.
        var unknown = Assert.Throws<KmipLibraryException>(
            () => Listener.Bind(Listening().WithCipherList("NO-SUCH-CIPHER")));
        Assert.Equal(ErrorKind.Configuration, unknown.Kind);
    }

    private static ListenerOptions Listening(TestServer server, double timeout, double messageTimeout) =>
        new ListenerOptions("127.0.0.1:0")
            .WithCertificateFile(server.FilePath("server.pem"))
            .WithKeyFile(server.FilePath("server.key"))
            .WithCaFile(server.FilePath("ca.pem"))
            .WithTimeout(TimeSpan.FromSeconds(timeout))
            .WithMessageTimeout(TimeSpan.FromSeconds(messageTimeout));

    /// <summary>A connection to <paramref name="listener"/> and the client that made it, at <paramref name="port"/>.</summary>
    private static async Task<(Client Client, Connection Connection)> Connected(TestServer server, Listener listener, int port)
    {
        var accepting = Task.Run(listener.Accept);
        Client client = Client.Connect(server.Options().WithPort(port).WithVersion(KmipVersion.V2_1)
            .WithRetry(Retry.Never()));
        return (client, await accepting.WaitAsync(TimeSpan.FromSeconds(30)));
    }

    /// <summary>
    /// A client whose bytes trickle, each well within the timeout, is cut at the message timeout; one that is only
    /// slow is served.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AMessageHasADeadlineHoweverItsBytesAreSpread(bool honest)
    {
        var server = TestServer.Get();
        int notified = 0;
        var handler = new Handler().OnNotify(_ => Interlocked.Increment(ref notified));
        var options = Listening(server, 60, honest ? 60 : 1);
        Assert.Contains("MessageTimeout", options.ToString());
        using var listener = Listener.Bind(options);
        using var relay = new TricklingRelay(listener.Port);
        var (client, connection) = await Connected(server, listener, relay.Port);
        using (client)
        using (connection)
        {
            relay.Trickle(honest ? 1 : 100);
            var serving = Task.Run(() => connection.Serve(handler));
            var sending = Task.Run(() => client.Notify(new NotifyRequest()
                .WithUniqueIdentifier("changed-key")
                .WithAttributes(new Attributes().AddEnumeration(Tag.State, State.Active))));
            if (honest)
            {
                await sending.WaitAsync(TimeSpan.FromSeconds(60));
                client.Dispose();
                Assert.Equal(ServeEnd.Closed, await serving.WaitAsync(TimeSpan.FromSeconds(30)));
                Assert.Equal(1, notified);
            }
            else
            {
                var slow = await Assert.ThrowsAsync<KmipLibraryException>(
                    () => serving.WaitAsync(TimeSpan.FromSeconds(15)));
                Assert.Equal(ErrorKind.Timeout, slow.Kind);
                Assert.Contains("ListenerOptions.MessageTimeout", slow.Hint);
                await Assert.ThrowsAsync<KmipLibraryException>(() => sending.WaitAsync(TimeSpan.FromSeconds(30)));
                Assert.Equal(0, notified);
            }
        }
    }

    /// <summary>Closing a connection ends a Serve in another thread that has no limit of its own.</summary>
    [Fact]
    public async Task ClosingAConnectionEndsAServeThatWaits()
    {
        var server = TestServer.Get();
        using var listener = Listener.Bind(Listening(server, -1, -1));
        var (client, connection) = await Connected(server, listener, listener.Port);
        using (client)
        {
            // Who asks is what a handler decides on: it knows it while Serve has the connection.
            var seen = new TaskCompletionSource<(string?, byte[]?)>();
            var handler = new Handler().OnNotify(_ => seen.SetResult((connection.Peer, connection.PeerCertificate())));
            var serving = Task.Run(() => connection.Serve(handler));
            await Task.Run(() => client.Notify(new NotifyRequest().WithUniqueIdentifier("changed-key")))
                .WaitAsync(TimeSpan.FromSeconds(30));
            var (peer, certificate) = await seen.Task.WaitAsync(TimeSpan.FromSeconds(15));
            Assert.StartsWith("127.0.0.1:", peer);
            Assert.NotEmpty(certificate!);
            // Answered: it serves, and waits for the next one. Closed before, it would say ObjectDisposedException.
            await Task.Run(() => client.Query(new QueryRequest())).WaitAsync(TimeSpan.FromSeconds(30));
            var disposing = Task.Run(connection.Dispose);
            var closed = await Assert.ThrowsAsync<KmipLibraryException>(
                () => serving.WaitAsync(TimeSpan.FromSeconds(15)));
            Assert.Equal(ErrorKind.Connection, closed.Kind);
            Assert.True(closed.ClosedHere);
            Assert.Contains("closed by this program", closed.Message);
            Assert.Contains("Connection.Dispose()", closed.Hint);
            await disposing.WaitAsync(TimeSpan.FromSeconds(15));
            connection.Dispose();
            Assert.True(connection.IsClosed);
            Assert.Equal(peer, connection.Peer);
            Assert.Equal(certificate, connection.PeerCertificate());
        }
    }

    /// <summary>A program that answers one by one: Receive, Respond and Reply.</summary>
    [Fact]
    public async Task ReceiveAndReplyOneByOne()
    {
        var server = TestServer.Get();
        using var listener = Listener.Bind(Listening(server, 10, 10));
        var (client, connection) = await Connected(server, listener, listener.Port);
        using (connection)
        {
            var answering = Task.Run(() =>
            {
                int answered = 0;
                for (; connection.Receive() is { } request; answered++)
                {
                    connection.Reply(Kmip.Respond(new Handler(), request).Bytes);
                }
                return answered;
            });
            using (client)
            {
                await Task.Run(() => client.Query(new QueryRequest())).WaitAsync(TimeSpan.FromSeconds(30));
                await Task.Run(() => client.Query(new QueryRequest())).WaitAsync(TimeSpan.FromSeconds(30));
            }
            Assert.Equal(2, await answering.WaitAsync(TimeSpan.FromSeconds(30)));
        }
    }

    /// <summary>What a listener over HTTPS answers to requests that cannot be read, and what the program is told.</summary>
    [Theory]
    [InlineData("unreadable", "200:application/json 200:text/xml 200:application/octet-stream", true)]
    [InlineData("unreadable", "400:text/plain 400:text/plain 200:application/octet-stream", false)]
    [InlineData("head", "400:text/plain", false)]
    [InlineData("large", "413:text/plain", false)]
    public async Task CommonListenerThatReadsWhatItCannot(string what, string answers, bool handOver)
    {
        var server = TestServer.Get();
        using var listener = Listener.Bind(Listening(server, 10, 10).WithHttps().WithHandOverUnreadable(handOver));
        string command = $"posts {listener.Port} {what}";
        var posting = Task.Run(() => server.Ask(command));
        using var connection = listener.Accept();
        Assert.Equal(Encoding.Ttlv, connection.Encoding);
        Encoding? inside = null;
        var handler = new Handler().OnMessage(_ => inside = connection.Encoding);
        if (handOver)
        {
            // What cannot be read is answered as what is not KMIP.
            byte[] failure = Kmip.Respond(handler, new byte[1]).Bytes;
            var json = Assert.ThrowsAny<KmipException>(() => connection.Serve(handler));
            Assert.Equal(ErrorKind.InvalidResponse, json.Kind);
            Assert.DoesNotContain("\"secret\"", json.ToString());
            Assert.Equal(Encoding.Json, connection.Encoding);
            connection.Reply(failure);
            var xml = Assert.ThrowsAny<KmipException>(connection.Receive);
            Assert.Equal(ErrorKind.InvalidResponse, xml.Kind);
            Assert.Equal(Encoding.Xml, connection.Encoding);
            connection.Reply(failure);
        }
        if (what == "unreadable")
        {
            Assert.Equal(ServeEnd.Closed, connection.Serve(handler));
            Assert.Equal(Encoding.Ttlv, inside);
        }
        else
        {
            Assert.Equal(ErrorKind.Http, Assert.ThrowsAny<KmipException>(connection.Receive).Kind);
            Assert.Null(connection.Receive());
        }
        Assert.Equal($"posts {answers}", await posting.WaitAsync(TimeSpan.FromSeconds(30)));
        connection.Dispose();
        Assert.Throws<ObjectDisposedException>(() => connection.Encoding);
    }

    /// <summary>The header of a balancer, before the TLS handshake.</summary>
    [Theory]
    [InlineData("balanced", "200:application/octet-stream", null)]
    [InlineData("cut", "closed", ErrorKind.Connection)]
    [InlineData("slow", "closed", ErrorKind.Timeout)]
    public async Task CommonListenerBehindABalancer(string what, string answers, ErrorKind? failure)
    {
        var server = TestServer.Get();
        var options = Listening(server, 10, 10).WithHttps();
        if (what == "slow")
        {
            options.WithHandshakeTimeout(TimeSpan.FromMilliseconds(300));
        }
        using var listener = Listener.Bind(options);
        string command = $"posts {listener.Port} {what}";
        var posting = Task.Run(() => server.Ask(command));
        using var incoming = listener.Incoming();
        using (var tcp = new Socket(new SafeSocketHandle(incoming.SocketHandle, ownsHandle: false)))
        {
            Assert.Equal(listener.Port, ((IPEndPoint)tcp.LocalEndPoint!).Port);
        }
        Assert.Empty(incoming.ReadExactly(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => incoming.ReadExactly(-1));
        if (failure is null)
        {
            byte[] start = incoming.ReadExactly(16);
            Assert.Equal("0D0A0D0A000D0A515549540A2111000C", Convert.ToHexString(start));
            byte[] rest = incoming.ReadExactly((start[14] << 8) | start[15]);
            Assert.Equal("C0000207C00002019D781640", Convert.ToHexString(rest));
            using var connection = incoming.Handshake();
            Assert.Equal(ServeEnd.Closed, connection.Serve(new Handler()));
        }
        else
        {
            Assert.Equal(failure, Assert.ThrowsAny<KmipException>(() => incoming.ReadExactly(16)).Kind);
            incoming.Dispose();
        }
        Assert.Throws<ObjectDisposedException>(() => incoming.ReadExactly(1));
        Assert.Throws<ObjectDisposedException>(() => incoming.SocketHandle);
        Assert.Equal($"posts {answers}", await posting.WaitAsync(TimeSpan.FromSeconds(30)));
    }

    /// <summary>A client that comes back, with a TLS session of another server to offer.</summary>
    [Theory]
    [InlineData("ticket-1.3")]
    [InlineData("ticket-1.2")]
    [InlineData("id-1.2")]
    public async Task CommonListenerWhoseClientComesBack(string session)
    {
        var server = TestServer.Get();
        using var listener = Listener.Bind(Listening(server, 10, 10).WithHttps());
        string command = $"posts {listener.Port} {session}";
        var coming = Task.Run(() => server.Ask(command));
        var certificates = new byte[]?[2];
        for (int i = 0; i < 2; i++)
        {
            using var connection = listener.Accept();
            certificates[i] = connection.PeerCertificate();
            Assert.Equal(ServeEnd.Closed, connection.Serve(new Handler()));
        }
        Assert.NotNull(certificates[0]);
        Assert.Equal(certificates[0], certificates[1]);
        Assert.Equal(
            "posts 200:application/octet-stream 200:application/octet-stream",
            await coming.WaitAsync(TimeSpan.FromSeconds(30)));
    }

    private const string Posted = "posts 200:application/octet-stream";

    /// <summary>What a client that posts to the listener is answered, and the failure of accepting it.</summary>
    private static async Task<(string Answer, string? Refused)> Post(TestServer server, Listener listener, string what)
    {
        string command = $"posts {listener.Port} {what}";
        var posting = Task.Run(() => server.Ask(command));
        string? refused = null;
        try
        {
            using var connection = listener.Accept();
            Assert.Equal(ServeEnd.Closed, connection.Serve(new Handler()));
        }
        catch (KmipException e) when (e.Kind == ErrorKind.Tls)
        {
            refused = e.Message;
        }
        return (await posting.WaitAsync(TimeSpan.FromSeconds(30)), refused);
    }

    /// <summary>The client of the tests has the Common Name `client`, and no host name.</summary>
    [Fact]
    public async Task CommonListenerThatKnowsItsServers()
    {
        var server = TestServer.Get();
        foreach (string[] names in new string[][] { ["client"], ["kms.example.com", "client"] })
        {
            using var listener = Listener.Bind(Listening(server, 10, 10).WithHttps().WithServerNames(names).WithAllowCommonName());
            Assert.Equal((Posted, null), await Post(server, listener, "once"));
        }
        ListenerOptions other = Listening(server, 10, 10).WithHttps().WithServerNames("kms.example.com").WithAllowCommonName();
        Assert.Contains("kms.example.com", other.ToString());
        using var refusing = Listener.Bind(other);
        var (answer, refused) = await Post(server, refusing, "once");
        Assert.Equal("posts closed", answer);
        Assert.Contains("hostname mismatch", refused, StringComparison.OrdinalIgnoreCase);
        using var strict = Listener.Bind(Listening(server, 10, 10).WithHttps().WithServerNames("client"));
        (answer, refused) = await Post(server, strict, "once");
        Assert.Equal("posts closed", answer);
        Assert.Contains("Subject Alternative Name", refused, StringComparison.Ordinal);
    }

    /// <summary>The file of the lists is read again for each connection.</summary>
    [Fact]
    public async Task CommonListenerThatLooksForWhatWasRevoked()
    {
        var server = TestServer.Get();
        byte[] none = File.ReadAllBytes(server.FilePath("ca.crl"));
        byte[] revoked = File.ReadAllBytes(server.FilePath("revoked.crl"));
        string lists = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(lists, none);
            using var listener = Listener.Bind(Listening(server, 10, 10).WithHttps().WithCrlFile(lists));
            Assert.Equal((Posted, null), await Post(server, listener, "once"));
            File.WriteAllBytes(lists, revoked);
            var (answer, refused) = await Post(server, listener, "once");
            Assert.Equal("posts closed", answer);
            Assert.Contains("certificate revoked", refused);
            File.WriteAllBytes(lists, none);
            Assert.Equal((Posted, null), await Post(server, listener, "once"));
        }
        finally
        {
            File.Delete(lists);
        }
        using (var listener = Listener.Bind(Listening(server, 10, 10).WithHttps().WithCrlPem(none)))
        {
            Assert.Equal((Posted, null), await Post(server, listener, "once"));
        }
        using (var listener = Listener.Bind(Listening(server, 10, 10).WithHttps().WithCrlPem(revoked)))
        {
            Assert.Equal("posts closed", (await Post(server, listener, "once")).Answer);
        }
        foreach ((string file, string expected) in new[] { ("ca.crl", Posted), ("revoked.crl", "posts closed") })
        {
            using var listener =
                Listener.Bind(Listening(server, 10, 10).WithHttps().WithCrlFiles(server.FilePath(file)));
            Assert.Equal(expected, (await Post(server, listener, "once")).Answer);
        }
        byte[] both = [.. File.ReadAllBytes(server.FilePath("ca.pem")), .. none];
        var wrong = Assert.ThrowsAny<KmipException>(
            () => Listener.Bind(Listening(server, 10, 10).WithCaFile(null).WithCaPem(both)));
        Assert.Equal("ca_pem", wrong.Values!.Setting);
    }

    /// <summary>A connection that says nothing, and one that posts beside it.</summary>
    [Fact]
    public async Task CommonListenerThatNobodyHolds()
    {
        var server = TestServer.Get();
        using (var listener = Listener.Bind(Listening(server, 10, 10).WithHttps()))
        {
            Assert.Equal((Posted, null), await Post(server, listener, "silent"));
        }
        ListenerOptions one = Listening(server, 10, 10).WithHttps()
            .WithMaxHandshakes(1).WithMaxHandshakesPerAddress(1)
            .WithAcceptTimeout(TimeSpan.FromMilliseconds(300));
        Assert.Contains("MaxHandshakesPerAddress", one.ToString());
        using var limited = Listener.Bind(one);
        string command = $"posts {limited.Port} silent";
        var posting = Task.Run(() => server.Ask(command));
        while (!posting.IsCompleted)
        {
            // Its time ends, or the handshake of the one that says nothing.
            var ended = Assert.ThrowsAny<KmipException>(limited.Accept);
            Assert.True(ended.Kind is ErrorKind.Timeout or ErrorKind.Tls, ended.ToString());
        }
        Assert.Equal("posts closed", await posting);
        string shown = new ListenerOptions("127.0.0.1:0").WithHttps("/kmip?token=hunter2").ToString();
        Assert.Contains("/kmip", shown);
        Assert.DoesNotContain("hunter2", shown);
    }

    /// <summary>A request of more items than the listener takes, and the same with no such limit.</summary>
    [Theory]
    [InlineData(2, false)]
    [InlineData(0, true)]
    public async Task CommonListenerThatTakesSoManyItems(int most, bool told)
    {
        var server = TestServer.Get();
        ListenerOptions options = Listening(server, 10, 10).WithHttps().WithMaxMessageItems((nuint)most);
        Assert.Equal(most != 0, options.ToString().Contains("MaxMessageItems"));
        using var listener = Listener.Bind(options);
        string command = $"posts {listener.Port} once";
        var posting = Task.Run(() => server.Ask(command));
        bool heard = false;
        using (var connection = listener.Accept())
        {
            Assert.Equal(ServeEnd.Closed, connection.Serve(new Handler().OnMessage(_ => heard = true)));
        }
        Assert.Equal(Posted, await posting.WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.Equal(told, heard);
    }

    /// <summary>A handler's function closes the connection it is called for: Serve ends when it returns.</summary>
    [Fact]
    public async Task AHandlerClosesItsConnection()
    {
        var server = TestServer.Get();
        using var listener = Listener.Bind(Listening(server, 10, 10));
        var (client, connection) = await Connected(server, listener, listener.Port);
        using (client)
        {
            bool closedInside = false;
            var handler = new Handler().OnMessage(_ =>
            {
                Assert.Throws<InvalidOperationException>(connection.Receive);
                connection.Dispose();
                closedInside = connection.IsClosed;
            });
            var serving = Task.Run(() => connection.Serve(handler));
            await Assert.ThrowsAnyAsync<KmipException>(
                () => Task.Run(() => client.Query(new QueryRequest())).WaitAsync(TimeSpan.FromSeconds(30)));
            var ended = await Assert.ThrowsAsync<KmipLibraryException>(
                () => serving.WaitAsync(TimeSpan.FromSeconds(30)));
            Assert.True(ended.ClosedHere);
            Assert.True(closedInside);
            Assert.Throws<ObjectDisposedException>(connection.Receive);
            connection.Dispose();
        }
    }

    /// <summary>An Accept that does not wait: at once Timeout if nobody has connected.</summary>
    [Fact]
    public void AcceptWithoutWaiting()
    {
        using var listener = Listener.Bind(Listening(TestServer.Get(), 10, 10).WithAcceptTimeout(TimeSpan.Zero));
        var started = System.Diagnostics.Stopwatch.StartNew();
        Assert.Equal(ErrorKind.Timeout, Assert.Throws<KmipLibraryException>(listener.Accept).Kind);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(5));
    }

    /// <summary>
    /// Who connects and sends a byte of a TLS record now and then is closed in time: no read of it times out.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ASlowHandshakeIsBounded(bool ownTimeout)
    {
        var server = TestServer.Get();
        var bound = TimeSpan.FromSeconds(1);
        var options = new ListenerOptions("127.0.0.1:0")
            .WithCertificateFile(server.FilePath("client.pem"))
            .WithKeyFile(server.FilePath("client.key"))
            .WithCaFile(server.FilePath("ca.pem"));
        // Without one of its own, the listener's timeout bounds the whole handshake.
        options = ownTimeout ? options.WithHandshakeTimeout(bound) : options.WithTimeout(bound);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.WithHandshakeTimeout(TimeSpan.Zero));
        using var listener = Listener.Bind(options);
        using var peer = new TcpClient();
        await peer.ConnectAsync("127.0.0.1", listener.Port);
        using var stop = new CancellationTokenSource();
        Task slow = Task.Run(async () =>
        {
            // A handshake record of 512 bytes, one byte at a time: more than a minute.
            NetworkStream stream = peer.GetStream();
            await stream.WriteAsync(new byte[] { 22, 3, 1, 2, 0, 1, 0, 1, 252 });
            for (int i = 0; i < 400; i++)
            {
                await Task.Delay(200, stop.Token);
                await stream.WriteAsync(new byte[] { 0 });
            }
        });
        var accepting = Task.Run(() => Record.Exception(() => listener.Accept()));
        Assert.IsType<KmipLibraryException>(await accepting.WaitAsync(TimeSpan.FromSeconds(20)));
        await stop.CancelAsync();
        // Cancelled, or the connection was closed under it.
        Assert.NotNull(await Record.ExceptionAsync(() => slow));
    }

    [Fact]
    public void HandlerAnswersServerRequestsAndRedactsUnexpectedExceptions()
    {
        var server = TestServer.Get();
        string? seenPutId = null;
        string? seenNotifyId = null;
        KmipVersion? seenMessageVersion = null;

        var handler = new Handler()
            .OnMessage(v =>
            {
                seenMessageVersion = v;
                if (seenNotifyId is not null) throw new InvalidOperationException("told-once-is-enough");
            })
            .OnPut(put =>
            {
                seenPutId = put.UniqueIdentifier?.Text;
                if (put.UniqueIdentifier?.Text == "refuse-me")
                {
                    throw new KmipRefusal(ResultReason.PermissionDenied, "policy denied");
                }
                if (put.UniqueIdentifier?.Text == "boom")
                {
                    throw new InvalidOperationException("internal-db-password-leak");
                }
            })
            .OnNotify(notify => seenNotifyId = notify.UniqueIdentifier?.Text);

        // Use Client.Over(Kmip.Respond) to send Put, Notify, Query, KmipRefusal, and unexpected exception!
        using var loopback = Client.Over(new RespondTransport(handler), KmipVersion.V2_1);
        loopback.Notify(new NotifyRequest()
            .WithUniqueIdentifier("notified-42")
            .WithAttributes(new Attributes().AddEnumeration(Tag.State, State.Active)));
        Assert.Equal("notified-42", seenNotifyId);
        Assert.Equal(KmipVersion.V2_1, seenMessageVersion);

        Item symKey = Structures.SymmetricKey(Structures.KeyBlock(
            KeyFormatType.Raw, new byte[16], CryptographicAlgorithm.Aes, 128));

        var refused = Assert.Throws<KmipServerException>(() => loopback.Put(new PutRequest()
            .WithUniqueIdentifier("refuse-me")
            .WithPutFunction(PutFunction.New)
            .WithObject(symKey)));
        Assert.Equal(ResultReason.PermissionDenied, refused.ResultReason);
        Assert.Contains("policy denied", refused.ResultMessage ?? refused.Message);

        using var traced = new StringWriter();
        using var listener = new TextWriterTraceListener(TextWriter.Synchronized(traced));
        Trace.Listeners.Add(listener);
        KmipServerException boomEx;
        try
        {
            boomEx = Assert.Throws<KmipServerException>(() => loopback.Put(new PutRequest()
                .WithUniqueIdentifier("boom")
                .WithPutFunction(PutFunction.New)
                .WithObject(symKey)));
        }
        finally
        {
            Trace.Listeners.Remove(listener);
        }
        // What is thrown stays on this side, where it is traced.
        Assert.Contains("a handler failed; the request is refused", traced.ToString());
        Assert.Contains("internal-db-password-leak", traced.ToString());
        Assert.Contains("OnMessage failed: System.InvalidOperationException: told-once-is-enough", traced.ToString());
        Assert.Equal("boom", seenPutId);
        Assert.Equal(ResultReason.GeneralFailure, boomEx.ResultReason);
        Assert.DoesNotContain("internal-db-password-leak", boomEx.Message);
        Assert.DoesNotContain("internal-db-password-leak", boomEx.ResultMessage ?? "");
        Assert.Contains("the client failed to handle the request", boomEx.ResultMessage ?? boomEx.Message);
    }

    [Fact]
    public void TheExtensionsOfAQueryAnswerAreSent()
    {
        var handler = new Handler().OnQuery((_, _, answer) => new QueryResponse(
            answer.Operations, null, null, null, null, null, null, null, null, null, null, null, null,
            null, null, extensions: [Item.Text(0x540001, "ours")]));
        using var loopback = Client.Over(new RespondTransport(handler), KmipVersion.V2_1);
        var extension = Assert.Single(loopback.Query(new QueryRequest()
            .WithQueryFunctions(new[] { QueryFunction.QueryOperations })).Extensions);
        Assert.Equal(0x540001u, extension.Tag);
        Assert.Equal("ours", extension.TextValue);
    }

    /// <summary>What serves has the functions the handler had when it began.</summary>
    [Fact]
    public void AHandlerChangedWhileItServesIsNotNoticed()
    {
        string? given = null;
        var handler = new Handler().OnPut(put => given = put.UniqueIdentifier?.Text);
        handler.OnMessage(_ => handler.OnPut(null));
        using var loopback = Client.Over(new RespondTransport(handler), KmipVersion.V2_1);
        PutRequest put = new PutRequest()
            .WithUniqueIdentifier("k")
            .WithPutFunction(PutFunction.New)
            .WithObject(Structures.SymmetricKey(Structures.KeyBlock(
                KeyFormatType.Raw, new byte[16], CryptographicAlgorithm.Aes, 128)));
        loopback.Put(put);
        Assert.Equal("k", given);
        Assert.Equal(
            ResultReason.OperationNotSupported,
            Assert.Throws<KmipServerException>(() => loopback.Put(put)).ResultReason);
    }

    /// <summary>The correlation value of a call and of a batch arrive in the header.</summary>
    [Fact]
    public void TheClientCorrelationValueArrives()
    {
        var transport = new RespondTransport(new Handler().OnNotify(_ => { }));
        using var client = Client.Over(transport, KmipVersion.V2_1);
        NotifyRequest notify = new NotifyRequest()
            .WithUniqueIdentifier("k")
            .WithAttributes(new Attributes().AddEnumeration(Tag.State, State.Active));
        client.Send(notify, new Call().WithClientCorrelationValue("order-1234"));
        Assert.Equal("order-1234", Told());
        using (var batch = client.Batch().WithClientCorrelationValue("order-5678"))
        {
            batch.Add(notify);
            batch.Send();
        }
        Assert.Equal("order-5678", Told());
        client.Send(notify);
        Assert.Null(Told());

        string? Told() => Item.Decode(Encoding.Ttlv, transport.Last!)
            .Child(Tag.RequestHeader)!.Child(Tag.ClientCorrelationValue)?.TextValue;
    }

    private sealed class RespondTransport(Handler handler) : ITransport
    {
        public byte[]? Last { get; private set; }

        public byte[] Exchange(byte[] request)
        {
            Last = [.. request]; // the library wipes its own
            return Kmip.Respond(handler, request).Bytes;
        }
    }

    [Fact]
    public void ErrorOriginsAndNativeLoggingWork()
    {
        var server = TestServer.Get();

        // Server error
        using (var client = Client.Connect(server.Options()))
        {
            var srv = Assert.Throws<KmipServerException>(() => client.Get("nonexistent-id").Send());
            Assert.Equal(Origin.Server, srv.Origin);
            Assert.Equal(ErrorKind.Server, srv.Kind);
            Assert.False(srv.NothingWasSent);
            Assert.NotEqual(0u, srv.ResultStatus);
            Assert.StartsWith($"KmipServerException[Server]: {srv.Message} (hint: {srv.Hint})", srv.ToString());
            Assert.Contains(nameof(ErrorOriginsAndNativeLoggingWork), srv.ToString());
        }

        // Library error
        var lib = Assert.Throws<KmipLibraryException>(() => Client.Connect(new ClientOptions()));
        Assert.Equal(Origin.Library, lib.Origin);
        Assert.Equal(ErrorKind.InvalidArgument, lib.Kind);
        Assert.True(lib.NothingWasSent);

        // Native logging callback
        var lines = new ConcurrentQueue<(LogLevel Level, string Target, string Message)>();
        Kmip.EnableLogging(LogLevel.Debug, (level, target, msg) => lines.Enqueue((level, target, msg)));
        try
        {
            Assert.Equal(LogLevel.Debug, Kmip.LoggingLevel);
            using var client = Client.Connect(server.Options());
            client.DiscoverVersions(new DiscoverVersionsRequest());
        }
        finally
        {
            Kmip.DisableLogging();
        }
        Assert.Equal(LogLevel.Off, Kmip.LoggingLevel);
        Assert.NotEmpty(lines);

        // A level the library refuses changes nothing: the sink before it stays.
        lines.Clear();
        Kmip.EnableLogging(LogLevel.Debug, (level, target, msg) => lines.Enqueue((level, target, msg)));
        try
        {
            Assert.ThrowsAny<KmipException>(() => Kmip.EnableLogging((LogLevel)99, (_, _, _) => { }));
            Client.Connect(server.Options()).Dispose();
        }
        finally
        {
            Kmip.DisableLogging();
        }
        Assert.NotEmpty(lines);
    }

    /// <summary>The lines of a request come on the thread of the pool, which closing it waits for.</summary>
    [Fact]
    public async Task ASinkDoesNotCloseAnAsyncPool()
    {
        var pool = AsyncPool.Open(TestServer.Get().Options(), 1);
        var said = new ConcurrentQueue<Exception?>();
        Kmip.EnableLogging(LogLevel.Trace, (_, _, _) => said.Enqueue(Record.Exception(pool.Dispose)));
        // If it ran out of time, turning the logs off would wait for that line: the test fails before.
        await pool.QueryAsync(new QueryRequest()).WaitAsync(TimeSpan.FromSeconds(20));
        Kmip.DisableLogging();
        Assert.NotEmpty(said);
        Assert.All(said, refused => Assert.IsType<InvalidOperationException>(refused));
        pool.Dispose();
    }

    /// <summary>A key's whole life and a refused Get, in an encoding: what the logs may not have of it.</summary>
    private static byte[] Lifecycle(Encoding encoding, string password, byte[] plaintext, string missing)
    {
        using var client = Client.Connect(TestServer.Get().HttpsOptions(encoding).WithCredential("logs", password));
        Id key = client.CreateAesKey(256)
            .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt).Send().UniqueIdentifier!;
        client.Activate(key).Send();
        client.Encrypt(key, plaintext).Send();
        byte[] material = client.KeyBytes(client.Get(key).Send().Object!);
        Assert.Throws<KmipServerException>(() => client.Get(missing).Send());
        client.Retire(key, Structures.RevocationReason(RevocationReasonCode.CessationOfOperation)).Send();
        return material;
    }

    /// <summary>The logs are of the process: the other tests may add lines of theirs, never take one.</summary>
    [Fact]
    public void LogsHaveEveryLevelAndNoSecret()
    {
        const string password = "a-password-that-must-not-leak";
        const string missing = "no-object-of-the-logs";
        byte[] plaintext = "PLAINTEXT-THAT-MUST-NOT-LEAK"u8.ToArray();
        var secrets = new ConcurrentBag<byte[]> { plaintext, System.Text.Encoding.ASCII.GetBytes(password) };
        var lines = new ConcurrentQueue<(LogLevel Level, string Target, string Message)>();

        Kmip.EnableLogging(LogLevel.Trace, (level, target, message) => lines.Enqueue((level, target, message)));
        try
        {
            // The three encodings at once.
            Parallel.ForEach(Enum.GetValues<Encoding>(), encoding =>
                secrets.Add(Lifecycle(encoding, password, plaintext, missing)));
        }
        finally
        {
            Kmip.DisableLogging();
        }
        Assert.Equal(5, secrets.Count);
        Assert.Contains(lines, line => line.Target == "KmipKit.client");
        Assert.All(lines, line =>
        {
            Assert.StartsWith("KmipKit", line.Target);
            Assert.Matches(line.Target == "KmipKit.client" ? @"^conn=(\d+|-) " : "", line.Message);
        });
        Assert.Contains(lines, line => line.Message.Contains(" call=", StringComparison.Ordinal));
        foreach (LogLevel level in new[] { LogLevel.Error, LogLevel.Info, LogLevel.Debug, LogLevel.Trace })
        {
            Assert.Contains(lines, line => line.Level == level);
        }
        var refusals = lines.Where(line => line.Level == LogLevel.Error && line.Message.Contains(missing, StringComparison.Ordinal)).ToList();
        Assert.Equal(3, refusals.Count);
        Assert.All(refusals, line =>
        {
            Assert.Contains("KMIP server: Get refused", line.Message);
            // The hint names what C# knows, not C.
            Assert.DoesNotContain("kmip_", line.Message);
        });

        string text = string.Join('\n', lines.Select(line => line.Message));
        foreach (byte[] secret in secrets)
        {
            Assert.DoesNotContain(System.Text.Encoding.Latin1.GetString(secret), text, StringComparison.Ordinal);
            Assert.DoesNotContain(Convert.ToHexString(secret), text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Convert.ToBase64String(secret).TrimEnd('='), text, StringComparison.Ordinal);
        }

        // A level leaves out what is more detailed, and off is off.
        lines.Clear();
        Kmip.EnableLogging(LogLevel.Info, (level, target, message) => lines.Enqueue((level, target, message)));
        try
        {
            Lifecycle(Encoding.Ttlv, password, plaintext, missing);
        }
        finally
        {
            Kmip.DisableLogging();
        }
        Assert.Contains(lines, line => line.Level == LogLevel.Info);
        Assert.DoesNotContain(lines, line => line.Level > LogLevel.Info);
        lines.Clear();
        Lifecycle(Encoding.Ttlv, password, plaintext, missing);
        Assert.Empty(lines);
    }

    [Fact]
    public void IdentifierCheckDetectsMismatchAndCanBeDisabled()
    {
        var server = TestServer.Get();
        using var strict = Client.Connect(server.OtherIdentifierOptions());
        Id id = strict.CreateAesKey(128).WithName("csharp-idcheck").Send().UniqueIdentifier!;

        var mismatch = Assert.Throws<KmipLibraryException>(() => strict.Get(id).Send());
        Assert.Equal(ErrorKind.InvalidResponse, mismatch.Kind);
        Assert.Equal((id.Text, id.Text + "-other"), (mismatch.Values?.RequestedIdentifier, mismatch.Values?.AnsweredIdentifier));
        Assert.Null(mismatch.Values?.Waited);

        var okPerCall = strict.Send(new GetRequest().WithUniqueIdentifier(id), new Call().WithIdentifierCheck(IdentifierCheck.Off));
        Assert.Equal(id.Text + "-other", okPerCall.UniqueIdentifier?.Text);

        strict.SetSettings(new Settings().WithIdentifierCheck(IdentifierCheck.Off));
        var okClient = strict.Get(id).Send();
        Assert.Equal(id.Text + "-other", okClient.UniqueIdentifier?.Text);
    }

    [Fact]
    public void UnreadAnswerCapturesBytesAndErasesCleanly()
    {
        var server = TestServer.Get();

        // Off by default
        using (var off = Client.Connect(server.UnreadableOptions(Encoding.Json)))
        {
            var ex = Assert.Throws<KmipLibraryException>(() => off.Ping(new PingRequest()));
            Assert.Equal(ErrorKind.InvalidResponse, ex.Kind);
            Assert.Null(ex.UnreadAnswer);
        }

        // Enabled via ClientOptions
        using (var on = Client.Connect(server.UnreadableOptions(Encoding.Json).WithKeepUnreadAnswer(4096)))
        {
            var ex = Assert.Throws<KmipLibraryException>(() => on.Ping(new PingRequest()));
            Assert.Equal(ErrorKind.InvalidResponse, ex.Kind);
            Assert.NotNull(ex.UnreadAnswer);
            var unread = ex.UnreadAnswer!;
            Assert.Equal(Encoding.Json, unread.Encoding);
            Assert.NotEmpty(unread.Bytes());
            Assert.True(unread.TotalLength >= (ulong)unread.Bytes().Length);
            Assert.False(string.IsNullOrEmpty(unread.Text()));
            Assert.DoesNotContain(unread.Text(), ex.Message);

            unread.Erase();
            Assert.All(unread.Bytes(), b => Assert.Equal((byte)0, b));
            Assert.All(unread.Text(), c => Assert.Equal('\0', c));
        }
    }

    /// <summary>
    /// A sink that sets another while other threads turn the logs off: whichever the library took last, its lines come.
    /// </summary>
    [Fact]
    public async Task LogsThatAreOnHaveASink()
    {
        ClientOptions options = TestServer.Get().Options();
        for (int round = 0; round < 20; round++)
        {
            int told = 0;
            LogSink last = (_, _, _) => Interlocked.Increment(ref told);
            LogSink first = (_, _, _) => Kmip.EnableLogging(LogLevel.Trace, last);
            Kmip.EnableLogging(LogLevel.Trace, first);
            await Task.WhenAll(
                Task.Run(() => Client.Connect(options).Dispose()),
                Task.Run(Kmip.DisableLogging)).WaitAsync(TimeSpan.FromSeconds(30));
            if (Kmip.LoggingLevel != LogLevel.Off)
            {
                int before = Volatile.Read(ref told);
                Client.Connect(options).Dispose();
                Assert.True(Volatile.Read(ref told) > before, "the logs are on and nobody is told");
            }
            Kmip.DisableLogging();
            Assert.False(Upcalls.IsRegistered(first));
        }
    }

    private static Item Extension(string vendor, bool critical) =>
        Item.Structure(Tag.MessageExtension,
            Item.Text(Tag.VendorIdentification, vendor),
            Item.Bool(Tag.CriticalityIndicator, critical),
            Item.Structure(Tag.VendorExtension, Item.Text(Tag.Comment, "ticket")));

    /// <summary>The answer to a Discover Versions with an extension of "acme" and one of the vendor.</summary>
    private static Item Extended(Handler handler, string vendor, bool critical)
    {
        byte[] request = Item.Structure(Tag.RequestMessage,
            Item.Structure(Tag.RequestHeader,
                Item.Structure(Tag.ProtocolVersion,
                    Item.Integer(Tag.ProtocolVersionMajor, 2), Item.Integer(Tag.ProtocolVersionMinor, 1)),
                Item.Integer(Tag.BatchCount, 1)),
            Item.Structure(Tag.BatchItem,
                Item.Enumeration(Tag.Operation, Operation.DiscoverVersions),
                Item.Structure(Tag.RequestPayload),
                Extension("acme", true),
                Extension(vendor, critical))).Encode(Encoding.Ttlv);
        return Item.Decode(Encoding.Ttlv, Kmip.Respond(handler, request).Bytes).Child(Tag.BatchItem)!;
    }

    /// <summary>The time and the limits of Respond.</summary>
    [Fact]
    public void RespondWithATimeAndLimits()
    {
        byte[] request = Item.Structure(Tag.RequestMessage,
            Item.Structure(Tag.RequestHeader,
                Item.Structure(Tag.ProtocolVersion,
                    Item.Integer(Tag.ProtocolVersionMajor, 2), Item.Integer(Tag.ProtocolVersionMinor, 1)),
                Item.Integer(Tag.BatchCount, 1)),
            Item.Structure(Tag.BatchItem,
                Item.Enumeration(Tag.Operation, Operation.DiscoverVersions),
                Item.Structure(Tag.RequestPayload))).Encode(Encoding.Ttlv);
        var time = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        Item header = Item.Decode(Encoding.Ttlv, Kmip.Respond(new Handler(), request, time).Bytes)
            .Child(Tag.ResponseHeader)!;
        Assert.Equal(1_700_000_000, header.Child(Tag.TimeStamp)!.DateTimeValue);
        Item small = Item.Decode(Encoding.Ttlv, Kmip.Respond(new Handler(), request, maxMessageSize: 40).Bytes);
        AssertRefused(ResultReason.InvalidMessage, small.Child(Tag.BatchItem)!);
    }

    private static void AssertRefused(uint reason, Item answer)
    {
        Assert.Equal(reason, answer.Child(Tag.ResultReason)!.EnumerationValue);
        Assert.Empty(answer.ChildrenWith(Tag.MessageExtension));
    }

    [Fact]
    public void MessageExtensionsOfTheServer()
    {
        var asked = new List<(uint, KmipVersion)>();
        var acme = new Handler().OnMessageExtensions((operation, extensions, version) =>
        {
            asked.Add((operation, version));
            Assert.Equal(2, extensions.Count);
            return extensions[1] switch
            {
                { VendorIdentification: "broken" } => throw new InvalidOperationException("a secret of the program"),
                { CriticalityIndicator: true } => throw new KmipRefusal(ResultReason.UnknownMessageExtension),
                _ => [extensions[0]],
            };
        });
        Item answer = Extended(acme, "other", false);
        // Once for the request, with both.
        Assert.Equal([(Operation.DiscoverVersions, KmipVersion.V2_1)], asked);
        Assert.Null(answer.Child(Tag.ResultReason));
        Assert.Equal([Extension("acme", true)], answer.ChildrenWith(Tag.MessageExtension));
        // One it does not understand and is critical refuses the message; so does a failure.
        AssertRefused(ResultReason.UnknownMessageExtension, Extended(acme, "other", true));
        AssertRefused(ResultReason.GeneralFailure, Extended(acme, "broken", false));
        // Without the function none is understood, and that of "acme" is critical.
        AssertRefused(ResultReason.UnknownMessageExtension, Extended(new Handler(), "other", false));
    }
}
