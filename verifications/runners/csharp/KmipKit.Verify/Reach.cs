#nullable enable

using KmipKit;

namespace KmipKit.Verify;

/// <summary>
/// How a check about the connection itself reaches the server: the options of
/// the run, changed. <see cref="Run"/> changes nothing.
/// </summary>
/// <param name="MinimumTls">The oldest TLS accepted; null: as the run.</param>
/// <param name="MaximumTls">The newest TLS offered; null: as the run.</param>
/// <param name="Address">Another address of the server; its certificate is still checked against --server-name or --host. Null: --host.</param>
/// <param name="NoCredential">No credential in the requests, even if --username gives one.</param>
/// <param name="Groups">The TLS key exchange groups to offer, in OpenSSL's syntax; null: as the run.</param>
/// <param name="Port">Another port of the server; null: as the run.</param>
public sealed record Reach(TlsVersion? MinimumTls, TlsVersion? MaximumTls, string? Address, bool NoCredential,
    string? Groups, int? Port = null)
{
    /// <summary>The options of the run, unchanged.</summary>
    public static readonly Reach Run = new(null, null, null, false, null);
}
