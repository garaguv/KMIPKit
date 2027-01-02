#nullable enable

using System;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Verify.Checks;

/// <summary>
/// The connection itself: the versions of TLS the server accepts, the hybrid
/// post-quantum key exchange, and whether the server can be reached at an IPv6
/// address. The KMIP Profiles require TLS 1.2 or later; the library offers
/// nothing older.
/// </summary>
public static class Connection
{
    private const Area TableArea = Area.Connection;

    public static void Run(Session s)
    {
        // [connection/tls-1-2]
        // The server answers a Query to a client that offers TLS 1.2 and nothing newer.
        // No message here: what is tried is the handshake; the request is a Query of the Server
        // Information.
        s.Check(TableArea, "TLS 1.2", "nothing newer offered", "Query (Server Information), offering TLS 1.2 at most",
            c =>
            {
                c.SetReach(new Reach(null, TlsVersion.Tls1_2, null, false, null));
                Query(c);
            });
        // [connection/tls-1-3]
        // The server answers a Query to a client that accepts TLS 1.3 and nothing older.
        // No message here: what is tried is the handshake; the request is a Query of the Server
        // Information.
        s.Check(TableArea, "TLS 1.3", "nothing older accepted", "Query (Server Information), accepting TLS 1.3 only",
            c =>
            {
                c.SetReach(new Reach(TlsVersion.Tls1_3, null, null, false, null));
                Query(c);
            });
        // Where the version cannot be asked the check is tried: an OpenSSL
        // without the group fails it when connecting.
        ulong? number = OpenSslNumber();
        if (number is null || number >= 0x30500000)
        {
            // [connection/tls-1-3-with-x25519mlkem768]
            // The server agrees on X25519MLKEM768, a key exchange with a post-quantum part, when
            // the client offers TLS 1.3 and no other group.
            // No message here: what is tried is the handshake; the request is a Query of the Server
            // Information.
            s.Check(TableArea, "TLS 1.3 with X25519MLKEM768", "the hybrid post-quantum group alone",
                "Query (Server Information), offering TLS 1.3 and the key exchange group X25519MLKEM768 only", c =>
                {
                    c.SetReach(new Reach(TlsVersion.Tls1_3, null, null, false, "X25519MLKEM768"));
                    Query(c);
                    string? group = c.Client().TlsDetails()?.Group;
                    // As the Rust verifier prints an Option: Some("x25519") or None.
                    string agreed = group is null ? "None" : $"Some(\"{group}\")";
                    Session.Ensure(group == "X25519MLKEM768", () => "the connection agreed on " + agreed);
                });
        }
        else
        {
            s.NotRun(TableArea, "TLS 1.3 with X25519MLKEM768", "the hybrid post-quantum group alone",
                "Query (Server Information), offering TLS 1.3 and the key exchange group X25519MLKEM768 only",
                "the OpenSSL of this program is older than 3.5");
        }
        string? address = Ipv6Address();
        if (address is null)
        {
            s.NotRun(TableArea, "IPv6", "an IPv6 address of the server",
                "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host has)",
                "needs --ipv6-host");
            return;
        }
        // [connection/ipv6]
        // The server answers at the IPv6 address of --ipv6-host. Without that option the check is
        // not run.
        // No message here: what is tried is the network; the request is a Query of the Server
        // Information.
        s.Check(TableArea, "IPv6", "an IPv6 address of the server",
            "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host has)", c =>
            {
                c.SetReach(new Reach(null, null, address, false, null));
                c.Note("address: " + address);
                Query(c);
            });
    }

    private static void Query(Session s) =>
        s.Go("Query", new QueryRequest().WithQueryFunctions([QueryFunction.QueryServerInformation]));

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate CULong VersionNumber();

    /// <summary>
    /// OpenSSL_version_num() of the OpenSSL the KMIPKit library uses
    /// (0x30500000 is 3.5.0); null where it cannot be asked.
    /// </summary>
    private static ulong? OpenSslNumber()
    {
        // The library is the one the binding opened; a function looked up in
        // it is looked up in what it depends on too (dlsym; not so on Windows).
        string? named = Environment.GetEnvironmentVariable("KMIPKIT_LIBRARY");
        bool loaded = string.IsNullOrWhiteSpace(named)
            ? NativeLibrary.TryLoad("kmipkit_c", typeof(Client).Assembly, null, out nint library)
            : NativeLibrary.TryLoad(named, out library);
        return loaded && NativeLibrary.TryGetExport(library, "OpenSSL_version_num", out nint function)
            ? Marshal.GetDelegateForFunctionPointer<VersionNumber>(function)().Value
            : null;
    }

    /// <summary>--ipv6-host, else --host if it is an IPv6 address or a name with one; null if none.</summary>
    internal static string? Ipv6Address()
    {
        string? address = Options.Option("ipv6-host");
        if (address is not null)
        {
            return address;
        }
        string? host = Options.Option("host");
        if (host is null)
        {
            return null;
        }
        if (host.Contains(':'))
        {
            return host;
        }
        bool digitsAndDots = host.Length > 0;
        foreach (char c in host)
        {
            if ((c < '0' || c > '9') && c != '.')
            {
                digitsAndDots = false;
                break;
            }
        }
        if (digitsAndDots)
        {
            return null;
        }
        try
        {
            foreach (IPAddress one in Dns.GetHostAddresses(host))
            {
                if (one.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    return one.ToString();
                }
            }
        }
        catch (SocketException)
        {
            return null;
        }
        return null;
    }
}
