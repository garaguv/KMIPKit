#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>Be the end a KMIP server sends requests to: accept the connections it opens and answer its <em>Put</em>,
/// <em>Notify</em>, <em>Query</em> and <em>Discover Versions</em>.</summary>
/// <remarks>
/// <para>A server pushes objects (<em>Put</em>) and tells that attributes changed (<em>Notify</em>) to clients that listen
/// for it. The program says what to do with those two; the library answers the rest and writes the responses.</para>
/// <code>
/// KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \
///     dotnet run --project bindings/csharp/examples -- ListenerExample
///
/// KMIP_LISTEN            Address and port to listen on.          127.0.0.1:5696
/// KMIP_CERT, KMIP_KEY    PEM files with the certificate this     required
///                        end presents and its key.
/// KMIP_CA                PEM file with the authority that        required
///                        signed the certificates of the servers
///                        to accept.
/// KMIP_SERVER_NAME       The name their certificate must be for. any of that
///                                                                authority
/// </code>
/// <para>It runs until it is stopped.</para>
/// </remarks>
internal static class ListenerExample
{
    internal static int Run()
    {
        try
        {
            Example();
            return 0;
        }
        catch (KmipException error)
        {
            return Common.Report(error);
        }
    }

    private static string Required(string name)
    {
        if (Common.Variable(name) is { } value)
        {
            return value;
        }
        Console.Error.WriteLine($"error: {name} is not set");
        Environment.Exit(2);
        return string.Empty;
    }

    /// <summary>What this program does with what a server sends: it prints it. A real one would store the object, or drop its
    /// copy of what changed. A function that returns accepts the request; one that throws <see cref="Refusal"/> refuses it.
    /// OnQuery is not set: the library answers <em>Query</em> itself.</summary>
    private static Handler Printing() => new Handler()
        .OnPut(request =>
        {
            // The object holds the key material. It is a copy that belongs to the program: it can be kept.
            byte[]? material = request.Object?.Find(Tag.KeyMaterial)?.BytesValue;
            Console.WriteLine($"put: {request.UniqueIdentifier} ({Common.NameOf(Tag.PutFunction, request.PutFunction)}, "
                + $"{Kmip.TagName(request.Object?.Tag ?? 0) ?? "?"}, {material?.Length ?? 0} bytes of key)");
        })
        .OnNotify(request => Console.WriteLine($"notify: {request.UniqueIdentifier} "
            + $"({request.Attributes?.Items.Count ?? 0} attributes changed, {request.DeletedAttributes?.Count ?? 0} deleted)"));

    private static void Example()
    {
        // Like any TLS server, the listener presents a certificate. It accepts only servers whose own certificate is signed by
        // the authority given and, if that authority signs others too, is for the name of the server: what arrives here is
        // key material to trust.
        string address = Common.Variable("KMIP_LISTEN") ?? "127.0.0.1:5696";
        using var listener = Listener.Bind(new ListenerOptions(address)
            .WithCertificateFile(Required("KMIP_CERT"))
            .WithKeyFile(Required("KMIP_KEY"))
            .WithCaFile(Required("KMIP_CA"))
            .WithServerNames(Environment.GetEnvironmentVariable("KMIP_SERVER_NAME") is { } name ? [name] : []));
        // The port is the one asked for, or the one the system chose for port 0.
        Console.WriteLine($"listening on {address} (port {listener.Port})");
        // Ctrl-C: closing the listener ends the accepting, here and in any other thread.
        Console.CancelKeyPress += (_, pressed) =>
        {
            pressed.Cancel = true;
            listener.Dispose();
        };

        Handler handler = Printing();
        while (true)
        {
            Connection connection;
            try
            {
                connection = listener.Accept();
            }
            catch (KmipLibraryException waited) when (waited.Kind == ErrorKind.Timeout)
            {
                // Nobody connected in the accept timeout (5 minutes unless told otherwise): the listener is still usable,
                // accept again.
                continue;
            }
            catch (KmipLibraryException refused) when (refused.Kind == ErrorKind.Tls)
            {
                // A peer that was not accepted: the listener is still usable.
                Console.Error.WriteLine($"not accepted: {refused.Message}");
                continue;
            }
            catch (KmipLibraryException closed) when (closed.Kind == ErrorKind.ListenerClosed)
            {
                return;
            }
            using (connection)
            {
                Console.WriteLine($"connection from {connection.Peer}");
                // Answers every request until the server closes the connection.
                try
                {
                    Console.WriteLine($"the connection ended: {connection.Serve(handler)}");
                }
                catch (KmipException error)
                {
                    Console.Error.WriteLine($"the connection failed: {error.Message}");
                }
            }
        }
    }
}
