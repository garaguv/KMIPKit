using System;
using System.Collections.Generic;

namespace KmipKit.AspNetCore;

/// <summary>
/// The settings of the section <c>KmipKit</c> (docs/csharp/aspnetcore.md has them all): the same names as the command
/// line <c>kmipkit</c>.
/// </summary>
public sealed class KmipKitOptions
{
    /// <summary>The server. Required.</summary>
    public string? Host { get; set; }

    /// <summary>Its port. Default: 5696, also over HTTPS, which Cosmian KMS has on 9998.</summary>
    public int? Port { get; set; }

    /// <summary>The CA certificates (PEM) the server is verified with. Default: the system's.</summary>
    public string? Ca { get; set; }

    /// <summary>The client certificate (PEM), with <see cref="Key"/>.</summary>
    public string? Cert { get; set; }

    /// <summary>The key of the client certificate (PEM), with <see cref="Cert"/>.</summary>
    public string? Key { get; set; }

    /// <summary>The name the server's certificate is checked against, when it is not the host.</summary>
    public string? ServerName { get; set; }

    /// <summary>The KMIP version: 2.0, 2.1 or 3.0. Default: negotiated.</summary>
    public string? KmipVersion { get; set; }

    /// <summary>The server's profile, product and version: <c>"Cosmian KMS 5.30.0"</c>. Default: standard KMIP.</summary>
    public string? Profile { get; set; }

    /// <summary>A profile file to load first; <see cref="Profile"/> then names it.</summary>
    public string? ProfileFile { get; set; }

    /// <summary><c>ttlv-tls</c> (default), <c>ttlv-https</c>, <c>json-https</c> or <c>xml-https</c>.</summary>
    public string Transport { get; set; } = "ttlv-tls";

    /// <summary>
    /// How long each read and each write may take, and the whole TLS handshake; connecting too, unless
    /// <see cref="ConnectTimeout"/> is set. A whole request has <see cref="ClientOptions.ExchangeTimeout"/>. Default: the
    /// library's.
    /// </summary>
    public TimeSpan? Timeout { get; set; }

    /// <summary>How long opening the TCP connection may take, for each address of the host. Default: <see cref="Timeout"/>.</summary>
    public TimeSpan? ConnectTimeout { get; set; }

    /// <summary>A user name sent with every request.</summary>
    public string? Username { get; set; }

    /// <summary>Its password.</summary>
    public string? Password { get; set; }

    /// <summary>The most connections of the pool at once. Default: 4.</summary>
    public int PoolSize { get; set; } = 4;

    /// <summary>
    /// Metrics and activities of every call and of the pool (<see cref="KmipKit.Telemetry"/>, named <c>kmipkit</c>),
    /// which OpenTelemetry exports when told <c>AddMeter("kmipkit")</c>. Default: false, because each call then
    /// also makes the events of the trace, with the request and the response as text. From 1.2.0 on.
    /// </summary>
    public bool Telemetry { get; set; }

    /// <summary>Connect when the host starts, and fail it if that fails; else at the first use.</summary>
    public bool ConnectAtStart { get; set; }

    /// <summary>The envelope (docs/envelope.md), and the key ring of Data Protection.</summary>
    public EnvelopeOptions Envelope { get; } = new();

    /// <summary>Changes in code to the options made from these settings: a request hook, a trace.</summary>
    public Action<ClientOptions>? Client { get; set; }

    /// <summary>Where it connects, without the password.</summary>
    public override string ToString() =>
        $"KmipKitOptions {{ Host = {Host}, Port = {Port}, Transport = {Transport}, Username = {Username}, Password = {(Password is null ? "none" : "(hidden)")} }}";
}

/// <summary>The settings <c>KmipKit:Envelope</c>.</summary>
public sealed class EnvelopeOptions
{
    /// <summary>The KMS key that wraps the data keys of what is sealed.</summary>
    public string? Key { get; set; }

    /// <summary>Other KMS keys whose sealed data is opened too: the former keys.</summary>
    public List<string> Accept { get; } = new();
}
