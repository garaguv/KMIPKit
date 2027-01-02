#nullable enable

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace KmipKit.Verify;

/// <summary>
/// A relay of this program, on its own machine, between the client and the
/// server: it passes the bytes as they are, and closes the connection when a
/// check says. No server is asked to misbehave, and a Create is cut before the
/// server has it, so that no key is left that nobody knows of.
/// </summary>
internal sealed class Relay : IDisposable
{
    /// <summary>What it does with the next bytes.</summary>
    public enum Next
    {
        Pass,

        /// <summary>Closes the connection when the client sends, and the server gets nothing.</summary>
        CutRequest,

        /// <summary>Closes it when the server answers, and the client gets nothing.</summary>
        CutAnswer,
    }

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly List<Socket> _open = new();
    private readonly string _host;
    private readonly int _port;
    private int _next;
    private int _connections;

    public Relay(string host, int port)
    {
        _host = host;
        _port = port;
        _listener.Start();
        Start(Accept);
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <summary>How many connections it has had.</summary>
    public int Connections => Volatile.Read(ref _connections);

    public void Do(Next next) => Volatile.Write(ref _next, (int)next);

    /// <summary>Closes every connection it has now.</summary>
    public void CloseAll()
    {
        lock (_open)
        {
            _open.ForEach(End);
            _open.Clear();
        }
    }

    public void Dispose()
    {
        _listener.Stop();
        CloseAll();
    }

    private static void Start(Action work) => new Thread(() => work()) { IsBackground = true }.Start();

    private void Accept()
    {
        while (true)
        {
            Socket client;
            try
            {
                client = _listener.AcceptSocket();
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException or InvalidOperationException)
            {
                // The check ended.
                return;
            }
            var server = new Socket(SocketType.Stream, ProtocolType.Tcp);
            try
            {
                server.Connect(_host, _port);
            }
            catch (SocketException)
            {
                client.Dispose();
                server.Dispose();
                continue;
            }
            Interlocked.Increment(ref _connections);
            lock (_open)
            {
                _open.Add(client);
                _open.Add(server);
            }
            Start(() => Pass(client, server, Next.CutRequest));
            Start(() => Pass(server, client, Next.CutAnswer));
        }
    }

    /// <summary>Passes bytes from one end to the other, until it is told to cut.</summary>
    private void Pass(Socket from, Socket to, Next cut)
    {
        byte[] bytes = new byte[1 << 14];
        try
        {
            int read;
            while ((read = from.Receive(bytes)) > 0
                && Interlocked.CompareExchange(ref _next, (int)Next.Pass, (int)cut) != (int)cut)
            {
                to.Send(bytes, read, SocketFlags.None);
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // Either end closed it.
        }
        End(from);
        End(to);
    }

    private static void End(Socket socket)
    {
        try
        {
            socket.Shutdown(SocketShutdown.Both);
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // It was closed already.
        }
        socket.Dispose();
    }
}
