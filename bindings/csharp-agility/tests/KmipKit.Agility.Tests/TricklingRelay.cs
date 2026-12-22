using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace KmipKit.Agility.Tests;

/// <summary>
/// A relay to a port of this machine for one connection which, once told to, passes what the client sends a byte at a
/// time: a client whose bytes trickle, whatever TLS puts in them.
/// </summary>
internal sealed class TricklingRelay : IDisposable
{
    private readonly Socket _listening = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
    private readonly Socket _server = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
    private volatile Socket? _client;
    private volatile int _pause;

    internal TricklingRelay(int to)
    {
        _listening.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        _listening.Listen(1);
        InThread(() =>
        {
            _client = _listening.Accept();
            _client.NoDelay = _server.NoDelay = true;
            _server.Connect(IPAddress.Loopback, to);
            InThread(() => Pass(_server, _client, trickles: false));
            Pass(_client, _server, trickles: true);
        });
    }

    /// <summary>Where the client connects.</summary>
    internal int Port => ((IPEndPoint)_listening.LocalEndPoint!).Port;

    /// <summary>From now on, so many milliseconds after each byte the client sends.</summary>
    internal void Trickle(int milliseconds) => _pause = milliseconds;

    /// <summary>Until one end is gone; then both are closed.</summary>
    private void InThread(Action pass) => new Thread(() =>
    {
        try
        {
            pass();
        }
        catch (Exception ended) when (ended is SocketException or ObjectDisposedException)
        {
            Dispose();
        }
    })
    { IsBackground = true }.Start();

    private void Pass(Socket from, Socket into, bool trickles)
    {
        var bytes = new byte[4096];
        int read;
        while ((read = from.Receive(bytes)) > 0)
        {
            for (int sent = 0; sent < read;)
            {
                int pause = trickles ? _pause : 0;
                sent += into.Send(bytes, sent, pause > 0 ? 1 : read - sent, SocketFlags.None);
                Thread.Sleep(pause);
            }
        }
        Dispose();
    }

    public void Dispose()
    {
        _client?.Dispose();
        _server.Dispose();
        _listening.Dispose();
    }
}
