#nullable enable

using KmipKit;

namespace KmipKit.Verify;

/// <summary>One way of talking to the server: every check runs once per configuration.</summary>
public sealed record Config(KmipVersion Version, Transport Transport)
{
    /// <summary>"2.1 TTLV/TLS".</summary>
    public string Label() => $"{Version.Label()} {Transport.Label()}";

    /// <summary>
    /// Connects in this configuration, changed as <paramref name="reach"/> says, with the
    /// library behaving the way asked.
    /// </summary>
    public Client Connect(Way way, Reach reach) => Transport.Connect(Version, way, reach);
}
