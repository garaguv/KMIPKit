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

    /// <summary>The passphrase of the key, when it is encrypted. From 1.5.0 on.</summary>
    public string? KeyPassphrase { get; set; }

    /// <summary>
    /// The client certificate and its key in one PKCS#12 archive, instead of <see cref="Cert"/> and <see cref="Key"/>.
    /// From 1.5.0 on.
    /// </summary>
    public string? Pkcs12 { get; set; }

    /// <summary>The password of the archive. From 1.5.0 on.</summary>
    public string? Pkcs12Password { get; set; }

    /// <summary>The name the server's certificate is checked against, when it is not the host.</summary>
    public string? ServerName { get; set; }

    /// <summary>The oldest TLS accepted: <c>1.2</c> (default) or <c>1.3</c>. From 1.5.0 on.</summary>
    public string? MinimumTlsVersion { get; set; }

    /// <summary>The newest TLS offered: <c>1.2</c> or <c>1.3</c>. Default: the newest OpenSSL has. From 1.5.0 on.</summary>
    public string? MaximumTlsVersion { get; set; }

    /// <summary>The cipher suites of TLS 1.2, as OpenSSL names them, separated by colons. Default: OpenSSL's. From 1.5.0 on.</summary>
    public string? CipherList { get; set; }

    /// <summary>The cipher suites of TLS 1.3, separated by colons. Default: OpenSSL's. From 1.5.0 on.</summary>
    public string? CipherSuites { get; set; }

    /// <summary>The key exchange groups of TLS, separated by colons, the first preferred. Default: OpenSSL's. From 1.5.0 on.</summary>
    public string? Groups { get; set; }

    /// <summary>The signature algorithms of the TLS handshake, separated by colons. Default: OpenSSL's. From 1.5.0 on.</summary>
    public string? SignatureAlgorithms { get; set; }

    /// <summary>
    /// The revocation lists (PEM) the server's certificate and its chain are looked for in, read again for each
    /// connection. Default: nothing is checked. From 1.5.0 on.
    /// </summary>
    public string? CrlFile { get; set; }

    /// <summary>
    /// Takes the certificate of the server by its <i>Common Name</i>, if it has no host name in its <i>Subject
    /// Alternative Name</i>. Default: <c>false</c>, the name is looked for only there. From 2.0.0 on.
    /// </summary>
    public bool AllowCommonName { get; set; }

    internal const string AltNameIsGone = "it is what is always done from 2.0.0 on: take it out; for a certificate with only a "
        + "Common Name, KmipKit:AllowCommonName";

    internal bool RequiresAltName { get; private set; }

    /// <summary>Gone, and refused: the configuration would pass over a name it does not know.</summary>
    [Obsolete(AltNameIsGone, error: true)]
    public bool? RequireSubjectAltName { get => RequiresAltName ? true : null; set => RequiresAltName = value is not null; }

    /// <summary>
    /// Makes a whole TLS handshake for every connection. Default: <c>false</c>, a later connection offers the TLS session
    /// of an earlier one. From 1.6.0 on.
    /// </summary>
    public bool DisableTlsSessionReuse { get; set; }

    /// <summary>The KMIP version: 2.0, 2.1 or 3.0. Default: negotiated.</summary>
    public string? KmipVersion { get; set; }

    /// <summary>The server's profile, product and version: <c>"Cosmian KMS 5.30.0"</c>. Default: standard KMIP.</summary>
    public string? Profile { get; set; }

    /// <summary>A profile file to load first; <see cref="Profile"/> then names it.</summary>
    public string? ProfileFile { get; set; }

    /// <summary><c>ttlv-tls</c> (default), <c>ttlv-https</c>, <c>json-https</c> or <c>xml-https</c>.</summary>
    public string Transport { get; set; } = "ttlv-tls";

    /// <summary>The path of the requests over HTTPS. Default: <c>/kmip</c>. From 1.5.0 on.</summary>
    public string? HttpsPath { get; set; }

    /// <summary>
    /// How long each read and each write may take, and the whole TLS handshake; connecting too, unless
    /// <see cref="ConnectTimeout"/> is set. A whole request has <see cref="ClientOptions.ExchangeTimeout"/>. Default: the
    /// library's.
    /// </summary>
    public TimeSpan? Timeout { get; set; }

    /// <summary>How long opening the TCP connection may take, for each address of the host. Default: <see cref="Timeout"/>.</summary>
    public TimeSpan? ConnectTimeout { get; set; }

    /// <summary>The longest that a request and its whole answer may take. Default: 120 seconds. From 1.5.0 on.</summary>
    public TimeSpan? ExchangeTimeout { get; set; }

    /// <summary>
    /// <c>persistent</c> (default), or <c>per-request</c> for a server that closes the connection after its answer.
    /// From 1.5.0 on.
    /// </summary>
    public string Connection { get; set; } = "persistent";

    /// <summary>A user name sent with every request.</summary>
    public string? Username { get; set; }

    /// <summary>Its password.</summary>
    public string? Password { get; set; }

    /// <summary>
    /// The serial number of a <em>Device</em> credential, sent with every request to a server that knows its clients by
    /// it. Any of its fields but the password sends it. From 1.5.0 on.
    /// </summary>
    public string? DeviceSerialNumber { get; set; }

    /// <summary>The password of the device. From 1.5.0 on.</summary>
    public string? DevicePassword { get; set; }

    /// <summary>The device identifier of the <em>Device</em> credential. From 1.5.0 on.</summary>
    public string? DeviceIdentifier { get; set; }

    /// <summary>The network identifier of the <em>Device</em> credential. From 1.5.0 on.</summary>
    public string? NetworkIdentifier { get; set; }

    /// <summary>The machine identifier of the <em>Device</em> credential. From 1.5.0 on.</summary>
    public string? MachineIdentifier { get; set; }

    /// <summary>The media identifier of the <em>Device</em> credential. From 1.5.0 on.</summary>
    public string? MediaIdentifier { get; set; }

    /// <summary>The most connections of the pool at once. Default: 4.</summary>
    public int PoolSize { get; set; } = 4;

    /// <summary>
    /// The longest a thread waits for a connection when all are in use. Default: until 30 seconds
    /// pass without any coming back; negative: for as long as it takes. From 1.5.0 on.
    /// </summary>
    public TimeSpan? PoolWait { get; set; }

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

    /// <summary>
    /// The suite of what is sealed: 1 (default), or 2 for approved cryptography, which KMIPKit 1.4.0 and earlier do not
    /// open (docs/envelope.md). From 1.5.0 on.
    /// </summary>
    public int Suite { get; set; } = 1;
}
