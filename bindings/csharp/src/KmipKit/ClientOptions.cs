#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;

namespace KmipKit;

/// <summary>
/// Connection, TLS, wire-encoding, retry, profile, and tracing options for a
/// <see cref="Client"/>, <see cref="Pool"/>, or <see cref="AsyncPool"/> (<c>kmip_options</c> in C).
/// Only <see cref="Host"/> is required; unset fields use the library defaults.
/// </summary>
public sealed class ClientOptions
{
    private readonly List<KmipVersion> _versions = new();
    private readonly List<Item> _credentials = new();
    private readonly List<Vendor> _vendors = new();
    private byte[]? _caPem;
    private byte[]? _crlPem;
    private byte[]? _certificatePem;
    private byte[]? _keyPem;
    private byte[]? _pkcs12;
    private int? _keepUnreadAnswer;
    private bool _keepUnreadAnswerDisabled;

    /// <summary>Creates empty connection options.</summary>
    public ClientOptions() { }

    /// <summary>Creates connection options targeting <paramref name="host"/>.</summary>
    public ClientOptions(string host)
    {
        Host = host;
    }

    /// <summary>Server hostname, IPv4 address, or bare IPv6 address (without brackets or port).</summary>
    public string? Host { get; set; }

    /// <summary>Server TCP port. Null uses the default, 5696; zero is refused.</summary>
    public ushort? Port { get; set; }

    /// <summary>Path to a PEM file with trusted CA certificates.</summary>
    public string? CaFile { get; set; }

    /// <summary>
    /// More files like <see cref="CaFile"/>: those of all of them are trusted. From 1.5.0 on.
    /// </summary>
    public IReadOnlyList<string> CaFiles { get; private set; } = [];

    /// <summary>Trusted CA certificates in PEM format, in memory.</summary>
    public byte[]? CaPem
    {
        get => _caPem is null ? null : (byte[])_caPem.Clone();
        set => _caPem = value is null ? null : (byte[])value.Clone();
    }

    /// <summary>Path to the client certificate chain in PEM format.</summary>
    public string? CertificateFile { get; set; }

    /// <summary>Path to the client private key in PEM format.</summary>
    public string? KeyFile { get; set; }

    /// <summary>Client certificate chain in PEM format, in memory.</summary>
    public byte[]? CertificatePem
    {
        get => _certificatePem is null ? null : (byte[])_certificatePem.Clone();
        set => _certificatePem = value is null ? null : (byte[])value.Clone();
    }

    /// <summary>Client private key in PEM format, in memory. The copy kept is erased when another, or null, is set.</summary>
    public byte[]? KeyPem
    {
        get => _keyPem is null ? null : (byte[])_keyPem.Clone();
        set => Show.Keep(ref _keyPem, value);
    }

    /// <summary>Client certificate and key as a PKCS #12 archive. The copy kept is erased when another, or null, is set.</summary>
    public byte[]? Pkcs12
    {
        get => _pkcs12 is null ? null : (byte[])_pkcs12.Clone();
        set => Show.Keep(ref _pkcs12, value);
    }

    /// <summary>Password for <see cref="Pkcs12"/>.</summary>
    public string? Pkcs12Password { get; set; }

    /// <summary>Passphrase for an encrypted private key in <see cref="KeyFile"/> or <see cref="KeyPem"/>.</summary>
    public string? KeyPassphrase { get; set; }

    /// <summary>TLS SNI / certificate hostname if different from <see cref="Host"/>.</summary>
    public string? ServerName { get; set; }

    /// <summary>Skips TLS server certificate verification. For tests only.</summary>
    public bool InsecureSkipVerification { get; set; }

    /// <summary>
    /// Looks for the name of the server only in the Subject Alternative Name of its certificate, as RFC 9525 asks
    /// (default: a certificate that has no host name there is taken by its Common Name). With it, such a certificate
    /// fails with <see cref="ErrorKind.Tls"/>, and the message says so. From 1.6.0 on.
    /// </summary>
    public bool RequireSubjectAltName { get; set; }

    /// <summary>OpenSSL TLS 1.2 cipher list.</summary>
    public string? CipherList { get; set; }

    /// <summary>OpenSSL TLS 1.3 cipher suites.</summary>
    public string? CipherSuites { get; set; }

    /// <summary>
    /// Key exchange groups to offer, in order of preference, in OpenSSL's syntax: <c>"X25519MLKEM768:x25519"</c>
    /// (default: OpenSSL's list). A hybrid post-quantum group needs OpenSSL 3.5 or later; one this OpenSSL does not
    /// have fails with <see cref="ErrorKind.Configuration"/> when connecting. <see cref="Client.TlsDetails"/> says
    /// which one TLS agreed on.
    /// </summary>
    public string? Groups { get; set; }

    /// <summary>
    /// Signature algorithms of the TLS handshake, in order of preference, by the names OpenSSL gives them:
    /// <c>"ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256"</c> (default: OpenSSL's list). They are those the server may
    /// sign with, and those this client signs with if it has a certificate; TLS announces them for the signatures of
    /// the certificates too. <c>mldsa87</c> and its like need OpenSSL 3.5 or later; a name this OpenSSL does not have
    /// fails with <see cref="ErrorKind.Configuration"/> when connecting, and the message says which. From 1.5.0 on.
    /// </summary>
    public string? SignatureAlgorithms { get; set; }

    /// <summary>
    /// PEM file with the certificate revocation lists (CRL) that say whether the server's certificate, or one of its
    /// chain, was revoked: one of each authority of the chain, the root's included, one after another (default:
    /// nothing is checked). With a file, a certificate that was revoked does not connect, and neither does one whose
    /// authority has no list in it, or one out of date or signed by somebody else. The file is read again for each
    /// connection that is opened; the library never downloads a list. With <see cref="InsecureSkipVerification"/>
    /// nothing is checked. From 1.5.0 on.
    /// </summary>
    public string? CrlFile { get; set; }

    /// <summary>
    /// More files like <see cref="CrlFile"/>, each read again as it is: the lists of all of them count. From 1.6.0 on.
    /// </summary>
    public IReadOnlyList<string> CrlFiles { get; private set; } = [];

    /// <summary>
    /// The same as <see cref="CrlFile"/>, in memory: one list or several, one after another. With both, the lists of
    /// both count. They are those of the client, or of the pool, for as long as it lives: with new ones the program
    /// makes another. From 1.5.0 on.
    /// </summary>
    public byte[]? CrlPem
    {
        get => _crlPem is null ? null : (byte[])_crlPem.Clone();
        set => _crlPem = value is null ? null : (byte[])value.Clone();
    }

    /// <summary>
    /// Makes a whole TLS handshake for every connection. By default, the connections of a client, or of a pool, after
    /// the first offer the server a TLS session of the ones before, for five minutes at most, and the handshake is
    /// shorter. A session is only for the same server and these same options, and with a revocation list
    /// none is offered. From 1.6.0 on.
    /// </summary>
    public bool DisableTlsSessionReuse { get; set; }

    /// <summary>Minimum TLS version accepted (default: TLS 1.2).</summary>
    public TlsVersion? MinimumTlsVersion { get; set; }

    /// <summary>Maximum TLS version offered (default: newest OpenSSL supports).</summary>
    public TlsVersion? MaximumTlsVersion { get; set; }

    /// <summary>Sends KMIP messages in HTTPS POST requests instead of raw TLS.</summary>
    public bool Https { get; set; }

    /// <summary>HTTPS request path (default: <c>/kmip</c>). It turns HTTPS on by itself.</summary>
    public string? HttpsPath { get; set; }

    /// <summary>Message wire encoding (default: <see cref="Encoding.Ttlv"/>).</summary>
    public Encoding? Encoding { get; set; }

    /// <summary>
    /// The versions of KMIP to agree on with the server, which is asked which of them it has, also if there is one.
    /// Empty: every one of the library. <see cref="Version"/> asks nothing.
    /// </summary>
    public IReadOnlyList<KmipVersion> Versions => _versions;

    /// <summary>
    /// The version of KMIP to speak, without asking the server whether it has it: one that does not refuses the first
    /// request. <see cref="Versions"/> does nothing then. Null, the default: one is agreed on. From 1.5.0 on.
    /// </summary>
    public KmipVersion? Version { get; set; }

    /// <summary>Per-read/write timeout. Null uses default (30 s); negative waits forever; zero is refused.</summary>
    public TimeSpan? Timeout { get; set; }

    /// <summary>TCP connect timeout. Null uses <see cref="Timeout"/>; negative waits forever; zero is refused.</summary>
    public TimeSpan? ConnectTimeout { get; set; }

    /// <summary>Total request+response exchange timeout. Null uses default (120 s); negative disables the bound; zero is refused.</summary>
    public TimeSpan? ExchangeTimeout { get; set; }

    /// <summary>Maximum accepted message size in bytes (0 uses default, 16 MiB).</summary>
    public nuint MaxMessageSize { get; set; }

    /// <summary>Maximum accepted structure nesting depth (0 uses default, 64; capped at 128).</summary>
    public nuint MaxDepth { get; set; }

    /// <summary>
    /// The most items a message may have, counting each structure and each field. 0 uses the default: 262,144, or one
    /// for each 64 bytes of <see cref="MaxMessageSize"/> if that is more. From 1.6.0 on.
    /// </summary>
    public nuint MaxMessageItems { get; set; }

    /// <summary>How long a pool waits for an idle connection. Null: until 30 seconds pass without any coming back; negative,
    /// as <see cref="System.Threading.Timeout.InfiniteTimeSpan"/>, waits forever; zero does not wait.</summary>
    public TimeSpan? PoolWait { get; set; }

    /// <summary>Username for the KMIP Username and Password credential sent with every request.</summary>
    public string? Username { get; set; }

    /// <summary>Password for the KMIP Username and Password credential.</summary>
    public string? Password { get; set; }

    /// <summary>
    /// More credentials sent with every request, of any type (device, attestation, one-time password, ticket...):
    /// <em>Credential</em> structures, sent after that of <see cref="Username"/>. Every connection made with these
    /// options sends them: those of a pool, synchronous or asynchronous, and those opened again.
    /// </summary>
    public IReadOnlyList<Item> Credentials => _credentials;

    /// <summary>Vendor extension products enabled on this connection.</summary>
    public IReadOnlyList<Vendor> Vendors => _vendors;

    /// <summary>Server compatibility profile.</summary>
    public Profile? Profile { get; set; }

    /// <summary>How KMIP tags are written in JSON and XML.</summary>
    public TagNames? TagNames { get; set; }

    /// <summary>How KMIP enumerations are written in JSON and XML.</summary>
    public EnumerationNames? EnumerationNames { get; set; }

    /// <summary>How KMIP bitmasks are written in JSON and XML.</summary>
    public MaskNames? MaskNames { get; set; }

    /// <summary>How vendor items are written in JSON and XML.</summary>
    public ExtensionNames? ExtensionNames { get; set; }

    /// <summary>How numbers are written in JSON.</summary>
    public JsonNumbers? JsonNumbers { get; set; }

    /// <summary>How Date-Time values are written in JSON.</summary>
    public JsonDateTimes? JsonDateTimes { get; set; }

    /// <summary>Whether structures include their type in JSON and XML.</summary>
    public StructureTypes? StructureTypes { get; set; }

    /// <summary>Whether XML messages include the KMIP namespace.</summary>
    public XmlNamespace? XmlNamespace { get; set; }

    /// <summary>How strictly JSON and XML responses are read.</summary>
    public TextReading? TextReading { get; set; }

    /// <summary>How unreadable response attributes are handled.</summary>
    public UnreadableAttributes? UnreadableAttributes { get; set; }

    /// <summary>Maximum bytes kept of an unreadable server answer (0 disables; null uses default).</summary>
    public int? KeepUnreadAnswer => _keepUnreadAnswer;

    /// <summary>Whether responses must carry the Unique Identifier named in the request.</summary>
    public IdentifierCheck? IdentifierCheck { get; set; }

    /// <summary>How Discover Versions handles unreadable replies during version negotiation.</summary>
    public Negotiation? Negotiation { get; set; }

    /// <summary>Retry policy when a connected client loses its connection.</summary>
    public Retry? Retry { get; set; }

    /// <summary>Retry policy when establishing the initial connection.</summary>
    public Retry? ConnectRetry { get; set; }

    /// <summary>
    /// Fields of the header of every request, such as the <em>Maximum Response Size</em>, but of those that agree on
    /// the version. A call or a batch may say others. Null, the default: none. From 1.4.0 on.
    /// </summary>
    public HeaderFields? HeaderFields { get; set; }

    /// <summary>Connection lifecycle mode (persistent or per-request).</summary>
    public ConnectionMode? Connection { get; set; }

    /// <summary>Callback invoked for trace events (requests, responses, retries, errors).</summary>
    public Action<Event>? Trace { get; set; }

    /// <summary>
    /// A function asked about every request message before it leaves, given without the credentials of its header:
    /// to send it, refuse it (the call throws <see cref="ErrorKind.Refused"/> and nothing is sent) or send it with
    /// fields added (docs/csharp/request-hook.md). What it throws, or a null it returns, refuses the request. Every
    /// client of a pool made with these options asks it, perhaps several at once; an <see cref="AsyncPool"/> asks it
    /// on the library's thread. It must be quick, must not block, and must not use the client it was given to.
    /// Null, the default: nothing is asked.
    /// </summary>
    public Func<Item, Verdict>? RequestHook { get; set; }

    /// <summary>Sets <see cref="Host"/>.</summary>
    public ClientOptions WithHost(string host) { Host = host; return this; }

    /// <summary>Sets <see cref="Port"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException">It is 0, or no port.</exception>
    public ClientOptions WithPort(int? port)
    {
        if (port is <= 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port), $"not a port: {port}");
        }
        Port = (ushort?)port;
        return this;
    }

    /// <summary>Sets <see cref="CaFile"/>.</summary>
    public ClientOptions WithCaFile(string? path) { CaFile = path; return this; }

    /// <summary>Sets <see cref="CaFiles"/>.</summary>
    public ClientOptions WithCaFiles(params string[] paths) { CaFiles = [.. paths ?? []]; return this; }

    /// <summary>Sets <see cref="CaPem"/>.</summary>
    public ClientOptions WithCaPem(byte[]? pem) { CaPem = pem; return this; }

    /// <summary>Sets <see cref="CertificateFile"/>.</summary>
    public ClientOptions WithCertificateFile(string? path) { CertificateFile = path; return this; }

    /// <summary>Sets <see cref="KeyFile"/>.</summary>
    public ClientOptions WithKeyFile(string? path) { KeyFile = path; return this; }

    /// <summary>Sets <see cref="CertificatePem"/>.</summary>
    public ClientOptions WithCertificatePem(byte[]? pem) { CertificatePem = pem; return this; }

    /// <summary>Sets <see cref="KeyPem"/>.</summary>
    public ClientOptions WithKeyPem(byte[]? pem) { KeyPem = pem; return this; }

    /// <summary>Sets <see cref="Pkcs12"/> and <see cref="Pkcs12Password"/>.</summary>
    public ClientOptions WithPkcs12(byte[]? archive, string? password)
    {
        Pkcs12 = archive;
        Pkcs12Password = password;
        return this;
    }

    /// <summary>Sets <see cref="KeyPassphrase"/>.</summary>
    public ClientOptions WithKeyPassphrase(string? passphrase) { KeyPassphrase = passphrase; return this; }

    /// <summary>Sets <see cref="ServerName"/>.</summary>
    public ClientOptions WithServerName(string? name) { ServerName = name; return this; }

    /// <summary>Sets <see cref="InsecureSkipVerification"/>.</summary>
    public ClientOptions WithInsecureSkipVerification(bool insecure = true) { InsecureSkipVerification = insecure; return this; }

    /// <summary>Sets <see cref="RequireSubjectAltName"/>.</summary>
    public ClientOptions WithRequireSubjectAltName(bool required = true) { RequireSubjectAltName = required; return this; }

    /// <summary>Sets <see cref="CipherList"/>.</summary>
    public ClientOptions WithCipherList(string? ciphers) { CipherList = ciphers; return this; }

    /// <summary>Sets <see cref="CipherSuites"/>.</summary>
    public ClientOptions WithCipherSuites(string? suites) { CipherSuites = suites; return this; }

    /// <summary>Sets <see cref="Groups"/>.</summary>
    public ClientOptions WithGroups(string? groups) { Groups = groups; return this; }

    /// <summary>Sets <see cref="SignatureAlgorithms"/>.</summary>
    public ClientOptions WithSignatureAlgorithms(string? algorithms) { SignatureAlgorithms = algorithms; return this; }

    /// <summary>Sets <see cref="CrlFile"/>.</summary>
    public ClientOptions WithCrlFile(string? path) { CrlFile = path; return this; }

    /// <summary>Sets <see cref="CrlFiles"/>.</summary>
    public ClientOptions WithCrlFiles(params string[] paths) { CrlFiles = [.. paths ?? []]; return this; }

    /// <summary>Sets <see cref="CrlPem"/>.</summary>
    public ClientOptions WithCrlPem(byte[]? pem) { CrlPem = pem; return this; }

    /// <summary>Sets <see cref="DisableTlsSessionReuse"/>.</summary>
    public ClientOptions WithDisableTlsSessionReuse(bool disable = true) { DisableTlsSessionReuse = disable; return this; }

    /// <summary>Sets <see cref="MinimumTlsVersion"/>.</summary>
    public ClientOptions WithMinimumTlsVersion(TlsVersion? version) { MinimumTlsVersion = version; return this; }

    /// <summary>Sets <see cref="MaximumTlsVersion"/>.</summary>
    public ClientOptions WithMaximumTlsVersion(TlsVersion? version) { MaximumTlsVersion = version; return this; }

    /// <summary>Sets <see cref="Https"/>.</summary>
    public ClientOptions WithHttps(bool https = true) { Https = https; return this; }

    /// <summary>Sets <see cref="HttpsPath"/>.</summary>
    public ClientOptions WithHttpsPath(string? path) { HttpsPath = path; return this; }

    /// <summary>Sets <see cref="Encoding"/>.</summary>
    public ClientOptions WithEncoding(Encoding? encoding) { Encoding = encoding; return this; }

    /// <summary>Sets <see cref="Versions"/>.</summary>
    public ClientOptions WithVersions(params KmipVersion[] versions)
    {
        _versions.Clear();
        if (versions is not null)
        {
            _versions.AddRange(versions);
        }
        return this;
    }

    /// <summary>Sets <see cref="Version"/>.</summary>
    public ClientOptions WithVersion(KmipVersion? version) { Version = version; return this; }

    /// <summary>Sets <see cref="Timeout"/>.</summary>
    public ClientOptions WithTimeout(TimeSpan? timeout)
    {
        Timeout = NotZero(timeout, nameof(timeout));
        return this;
    }

    /// <summary>Sets <see cref="ConnectTimeout"/>.</summary>
    public ClientOptions WithConnectTimeout(TimeSpan? timeout)
    {
        ConnectTimeout = NotZero(timeout, nameof(timeout));
        return this;
    }

    /// <summary>Sets <see cref="ExchangeTimeout"/>.</summary>
    public ClientOptions WithExchangeTimeout(TimeSpan? timeout)
    {
        ExchangeTimeout = NotZero(timeout, nameof(timeout));
        return this;
    }

    /// <summary>Sets <see cref="MaxMessageSize"/>.</summary>
    public ClientOptions WithMaxMessageSize(nuint bytes) { MaxMessageSize = bytes; return this; }

    /// <summary>Sets <see cref="MaxDepth"/>.</summary>
    public ClientOptions WithMaxDepth(nuint depth) { MaxDepth = depth; return this; }

    /// <summary>Sets <see cref="MaxMessageItems"/>. From 1.6.0 on.</summary>
    public ClientOptions WithMaxMessageItems(nuint items) { MaxMessageItems = items; return this; }

    /// <summary>Sets <see cref="PoolWait"/>.</summary>
    public ClientOptions WithPoolWait(TimeSpan? wait) { PoolWait = wait; return this; }

    /// <summary>Sets <see cref="Username"/> and <see cref="Password"/>.</summary>
    public ClientOptions WithCredential(string? username, string? password)
    {
        Username = username;
        Password = password;
        return this;
    }

    /// <summary>
    /// Adds a <em>Credential</em> structure to <see cref="Credentials"/>. An item that is not one fails when
    /// connecting, with <see cref="ErrorKind.InvalidArgument"/>.
    /// </summary>
    public ClientOptions WithCredential(Item credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        _credentials.Add(credential);
        return this;
    }

    /// <summary>Adds a vendor product to <see cref="Vendors"/>.</summary>
    public ClientOptions WithVendor(Vendor vendor)
    {
        ArgumentNullException.ThrowIfNull(vendor);
        _vendors.Add(vendor);
        return this;
    }

    /// <summary>Sets <see cref="Profile"/>.</summary>
    public ClientOptions WithProfile(Profile? profile) { Profile = profile; return this; }

    /// <summary>Sets <see cref="TagNames"/>.</summary>
    public ClientOptions WithTagNames(TagNames? names) { TagNames = names; return this; }

    /// <summary>Sets <see cref="EnumerationNames"/>.</summary>
    public ClientOptions WithEnumerationNames(EnumerationNames? names) { EnumerationNames = names; return this; }

    /// <summary>Sets <see cref="MaskNames"/>.</summary>
    public ClientOptions WithMaskNames(MaskNames? names) { MaskNames = names; return this; }

    /// <summary>Sets <see cref="ExtensionNames"/>.</summary>
    public ClientOptions WithExtensionNames(ExtensionNames? names) { ExtensionNames = names; return this; }

    /// <summary>Sets <see cref="JsonNumbers"/>.</summary>
    public ClientOptions WithJsonNumbers(JsonNumbers? numbers) { JsonNumbers = numbers; return this; }

    /// <summary>Sets <see cref="JsonDateTimes"/>.</summary>
    public ClientOptions WithJsonDateTimes(JsonDateTimes? dateTimes) { JsonDateTimes = dateTimes; return this; }

    /// <summary>Sets <see cref="StructureTypes"/>.</summary>
    public ClientOptions WithStructureTypes(StructureTypes? types) { StructureTypes = types; return this; }

    /// <summary>Sets <see cref="XmlNamespace"/>.</summary>
    public ClientOptions WithXmlNamespace(XmlNamespace? xmlNamespace) { XmlNamespace = xmlNamespace; return this; }

    /// <summary>Sets <see cref="TextReading"/>.</summary>
    public ClientOptions WithTextReading(TextReading? reading) { TextReading = reading; return this; }

    /// <summary>Sets <see cref="UnreadableAttributes"/>.</summary>
    public ClientOptions WithUnreadableAttributes(UnreadableAttributes? what) { UnreadableAttributes = what; return this; }

    /// <summary>Sets <see cref="KeepUnreadAnswer"/> (0 disables; negative throws; null leaves off).</summary>
    public ClientOptions WithKeepUnreadAnswer(int? bytes)
    {
        if (bytes is null)
        {
            _keepUnreadAnswer = null;
            _keepUnreadAnswerDisabled = false;
        }
        else if (bytes.Value < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(bytes), "KeepUnreadAnswer cannot be negative");
        }
        else if (bytes.Value == 0)
        {
            _keepUnreadAnswer = 0;
            _keepUnreadAnswerDisabled = true;
        }
        else
        {
            _keepUnreadAnswer = bytes.Value;
            _keepUnreadAnswerDisabled = false;
        }
        return this;
    }

    /// <summary>Sets <see cref="IdentifierCheck"/>.</summary>
    public ClientOptions WithIdentifierCheck(IdentifierCheck? check) { IdentifierCheck = check; return this; }

    /// <summary>Applies all non-null fields from <paramref name="settings"/>.</summary>
    public ClientOptions WithSettings(Settings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (settings.TagNames.HasValue) TagNames = settings.TagNames;
        if (settings.EnumerationNames.HasValue) EnumerationNames = settings.EnumerationNames;
        if (settings.MaskNames.HasValue) MaskNames = settings.MaskNames;
        if (settings.ExtensionNames.HasValue) ExtensionNames = settings.ExtensionNames;
        if (settings.JsonNumbers.HasValue) JsonNumbers = settings.JsonNumbers;
        if (settings.JsonDateTimes.HasValue) JsonDateTimes = settings.JsonDateTimes;
        if (settings.StructureTypes.HasValue) StructureTypes = settings.StructureTypes;
        if (settings.XmlNamespace.HasValue) XmlNamespace = settings.XmlNamespace;
        if (settings.TextReading.HasValue) TextReading = settings.TextReading;
        if (settings.UnreadableAttributes.HasValue) UnreadableAttributes = settings.UnreadableAttributes;
        if (settings.IdentifierCheck.HasValue) IdentifierCheck = settings.IdentifierCheck;
        if (settings.KeepUnreadAnswerValue < 0) WithKeepUnreadAnswer(0);
        else if (settings.KeepUnreadAnswerValue > 0) WithKeepUnreadAnswer((int)settings.KeepUnreadAnswerValue);
        return this;
    }

    /// <summary>Sets <see cref="Negotiation"/>.</summary>
    public ClientOptions WithNegotiation(Negotiation? negotiation) { Negotiation = negotiation; return this; }

    /// <summary>Sets <see cref="Retry"/>.</summary>
    public ClientOptions WithRetry(Retry? retry) { Retry = retry; return this; }

    /// <summary>Sets <see cref="ConnectRetry"/>.</summary>
    public ClientOptions WithConnectRetry(Retry? retry) { ConnectRetry = retry; return this; }

    /// <summary>Sets <see cref="HeaderFields"/>.</summary>
    public ClientOptions WithHeaderFields(HeaderFields? fields) { HeaderFields = fields; return this; }

    /// <summary>Sets <see cref="Connection"/>.</summary>
    public ClientOptions WithConnection(ConnectionMode? connection) { Connection = connection; return this; }

    /// <summary>Sets <see cref="Trace"/>.</summary>
    public ClientOptions WithTrace(Action<Event>? trace) { Trace = trace; return this; }

    /// <summary>Sets <see cref="RequestHook"/>.</summary>
    public ClientOptions WithRequestHook(Func<Item, Verdict>? hook) { RequestHook = hook; return this; }

    internal static TimeSpan? NotZero(TimeSpan? duration, string name)
    {
        if (duration.HasValue && duration.Value == TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                name,
                $"{name} of zero would fail at once: a negative TimeSpan waits forever, null is the default");
        }
        return duration;
    }

    // Zero is not to wait: KMIP_NO_WAIT.
    internal static long PoolWaitToMillis(TimeSpan? wait) => wait == TimeSpan.Zero ? long.MinValue : ToMillis(wait);

    internal static long ToMillis(TimeSpan? duration)
    {
        if (!duration.HasValue)
        {
            return 0;
        }
        if (duration.Value < TimeSpan.Zero)
        {
            return -1;
        }
        // A part of a millisecond is a whole one.
        (long whole, long rest) = Math.DivRem(duration.Value.Ticks, TimeSpan.TicksPerMillisecond);
        return Math.Max(rest > 0 ? whole + 1 : whole, 1);
    }

    internal unsafe nint Write(MarshalArena arena, nint traceUser, nint hookUser)
    {
        if (Host is null)
        {
            throw KmipException.OfBinding(ErrorKind.InvalidArgument, "the options do not name the host");
        }
        return Fill(arena, traceUser, hookUser);
    }

    /// <summary>
    /// Checks the settings of TLS without connecting: it reads the files and gives everything to OpenSSL, as
    /// <see cref="Client.Connect(ClientOptions)"/> would, and keeps nothing. Nothing is sent and no name is looked up:
    /// the host is not needed. Whether the server accepts them only connecting says. A private key that OpenSSL reads from a
    /// device, with a provider of its own, is asked for: its module is loaded, and may log in. From 1.5.0 on.
    /// </summary>
    /// <exception cref="KmipLibraryException">
    /// Of kind <see cref="ErrorKind.Configuration"/> if one cannot be used: <see cref="ErrorValues.Setting"/> of its
    /// <see cref="KmipException.Values"/> says which.
    /// </exception>
    public void CheckTls()
    {
        using var arena = new MarshalArena();
        nint error = arena.AllocPointer();
        KmipException.Check(Native.kmip_options_check_tls(Fill(arena, 0, 0), error), error);
    }

    private unsafe nint Fill(MarshalArena arena, nint traceUser, nint hookUser)
    {
        ArgumentOutOfRangeException.ThrowIfEqual(Port ?? 1, 0, nameof(Port));
        NotZero(Timeout, nameof(Timeout));
        NotZero(ConnectTimeout, nameof(ConnectTimeout));
        NotZero(ExchangeTimeout, nameof(ExchangeTimeout));

        var o = (KmipOptions*)arena.Alloc((nuint)sizeof(KmipOptions));
        o->Size = (nuint)sizeof(KmipOptions);
        o->Host = arena.WriteText(Host, "ClientOptions.Host");
        o->Port = Port ?? 0;
        o->CaFile = arena.WriteText(CaFile, "ClientOptions.CaFile");
        o->CaFiles = arena.WriteTexts(CaFiles, "ClientOptions.CaFiles");
        o->CaPem = arena.WriteBytes(_caPem);
        o->CertificateFile = arena.WriteText(CertificateFile, "ClientOptions.CertificateFile");
        o->KeyFile = arena.WriteText(KeyFile, "ClientOptions.KeyFile");
        o->CertificatePem = arena.WriteBytes(_certificatePem);
        o->KeyPem = arena.WriteBytes(_keyPem);
        o->Pkcs12 = arena.WriteBytes(_pkcs12);
        o->Pkcs12Password = arena.WriteText(Pkcs12Password, "ClientOptions.Pkcs12Password");
        o->KeyPassphrase = arena.WriteText(KeyPassphrase, "ClientOptions.KeyPassphrase");
        o->ServerName = arena.WriteText(ServerName, "ClientOptions.ServerName");
        o->InsecureSkipVerification = InsecureSkipVerification ? (byte)1 : (byte)0;
        o->RequireSubjectAltName = RequireSubjectAltName ? (byte)1 : (byte)0;
        o->CipherList = arena.WriteText(CipherList, "ClientOptions.CipherList");
        o->CipherSuites = arena.WriteText(CipherSuites, "ClientOptions.CipherSuites");
        o->Groups = arena.WriteText(Groups, "ClientOptions.Groups");
        o->SignatureAlgorithms = arena.WriteText(SignatureAlgorithms, "ClientOptions.SignatureAlgorithms");
        o->CrlFile = arena.WriteText(CrlFile, "ClientOptions.CrlFile");
        o->CrlFiles = arena.WriteTexts(CrlFiles, "ClientOptions.CrlFiles");
        o->CrlPem = arena.WriteBytes(_crlPem);
        o->DisableTlsSessionReuse = DisableTlsSessionReuse ? (byte)1 : (byte)0;
        o->MinimumTlsVersion = (uint)(MinimumTlsVersion ?? 0);
        o->MaximumTlsVersion = (uint)(MaximumTlsVersion ?? 0);
        o->Https = Https ? (byte)1 : (byte)0;
        o->HttpsPath = arena.WriteText(HttpsPath, "ClientOptions.HttpsPath");
        o->Encoding = (uint)(Encoding ?? 0);
        if (Version is { } version)
        {
            o->Version = (uint)version;
        }
        if (_versions.Count > 0)
        {
            uint[] nums = new uint[_versions.Count];
            for (int i = 0; i < _versions.Count; i++)
            {
                nums[i] = (uint)_versions[i];
            }
            o->Versions = arena.WriteUIntList(nums);
        }
        o->TimeoutMs = ToMillis(Timeout);
        o->ConnectTimeoutMs = ToMillis(ConnectTimeout);
        o->ExchangeTimeoutMs = ToMillis(ExchangeTimeout);
        o->MaxMessageSize = MaxMessageSize;
        o->MaxDepth = MaxDepth;
        o->MaxMessageItems = MaxMessageItems;
        o->PoolWaitMs = PoolWaitToMillis(PoolWait);
        o->Username = arena.WriteText(Username, "ClientOptions.Username");
        o->Password = arena.WriteText(Password, "ClientOptions.Password");
        o->Credentials = arena.WriteItems(_credentials.Count == 0 ? null : _credentials);
        o->Vendors = arena.WriteVendors(_vendors, "ClientOptions.Vendors");
        o->ExtensionNames = (uint)(ExtensionNames ?? 0);
        o->EnumerationNames = (uint)(EnumerationNames ?? 0);
        o->UnreadableAttributes = (uint)(UnreadableAttributes ?? 0);
        o->TagNames = (uint)(TagNames ?? 0);
        o->MaskNames = (uint)(MaskNames ?? 0);
        o->JsonNumbers = (uint)(JsonNumbers ?? 0);
        o->JsonDateTimes = (uint)(JsonDateTimes ?? 0);
        o->StructureTypes = (uint)(StructureTypes ?? 0);
        o->XmlNamespace = (uint)(XmlNamespace ?? 0);
        o->TextReading = (uint)(TextReading ?? 0);
        o->Negotiation = (uint)(Negotiation ?? 0);
        o->KeepUnreadAnswer = _keepUnreadAnswerDisabled ? -1 : (_keepUnreadAnswer ?? 0);
        o->IdentifierCheck = (uint)(IdentifierCheck ?? 0);
        if (Profile is not null)
        {
            o->ProfileProduct = arena.WriteText(Profile.Product, "ClientOptions.Profile");
            o->ProfileVersion = arena.WriteText(Profile.Version, "ClientOptions.Profile");
        }
        o->Retry = arena.WriteRetry(Retry);
        o->ConnectRetry = arena.WriteRetry(ConnectRetry);
        o->HeaderFields = arena.WriteHeaderFields(HeaderFields);
        o->Connection = (uint)(Connection ?? 0);
        if (Trace is not null && traceUser != 0)
        {
            o->Trace = Upcalls.TracePtr;
            o->TraceUser = traceUser;
        }
        if (hookUser != 0)
        {
            o->RequestHook = Upcalls.RequestHookPtr;
            o->RequestHookUser = hookUser;
        }
        return (nint)o;
    }

    /// <summary>
    /// Formats the options without exposing secrets (keys, passphrases, PKCS #12, passwords, or the query of
    /// <see cref="HttpsPath"/>).
    /// </summary>
    public override string ToString() => Show.Structure(
        "ClientOptions",
        "Host", Host,
        "Port", Port,
        "CaFile", CaFile,
        "CaFiles", CaFiles.Count == 0 ? null : CaFiles,
        "CaPem", _caPem,
        "CertificateFile", CertificateFile,
        "KeyFile", KeyFile,
        "CertificatePem", _certificatePem,
        "KeyPem", _keyPem is null ? null : "<set>",
        "Pkcs12", _pkcs12 is null ? null : "<set>",
        "KeyPassphrase", KeyPassphrase is null ? null : "<set>",
        "ServerName", ServerName,
        "InsecureSkipVerification", InsecureSkipVerification ? true : null,
        "RequireSubjectAltName", RequireSubjectAltName ? true : null,
        "CipherList", CipherList,
        "CipherSuites", CipherSuites,
        "Groups", Groups,
        "SignatureAlgorithms", SignatureAlgorithms,
        "CrlFile", CrlFile,
        "CrlFiles", CrlFiles.Count == 0 ? null : CrlFiles,
        "CrlPem", _crlPem,
        "DisableTlsSessionReuse", DisableTlsSessionReuse ? true : null,
        "MinimumTlsVersion", MinimumTlsVersion,
        "MaximumTlsVersion", MaximumTlsVersion,
        "Https", Https ? true : null,
        "HttpsPath", Show.WithoutQuery(HttpsPath),
        "Encoding", Encoding,
        "Versions", _versions.Count == 0 ? null : _versions,
        "Version", Version,
        "Timeout", Timeout,
        "ConnectTimeout", ConnectTimeout,
        "ExchangeTimeout", ExchangeTimeout,
        "MaxMessageSize", MaxMessageSize == 0 ? null : MaxMessageSize,
        "MaxDepth", MaxDepth == 0 ? null : MaxDepth,
        "MaxMessageItems", MaxMessageItems == 0 ? null : MaxMessageItems,
        "PoolWait", PoolWait,
        "Username", Username,
        "Password", Password is null ? null : "<set>",
        "Credentials", _credentials.Count == 0 ? null : "<set>",
        "Vendors", _vendors.Count == 0 ? null : _vendors,
        "Profile", Profile,
        "TagNames", TagNames,
        "EnumerationNames", EnumerationNames,
        "MaskNames", MaskNames,
        "ExtensionNames", ExtensionNames,
        "JsonNumbers", JsonNumbers,
        "JsonDateTimes", JsonDateTimes,
        "StructureTypes", StructureTypes,
        "XmlNamespace", XmlNamespace,
        "TextReading", TextReading,
        "UnreadableAttributes", UnreadableAttributes,
        "KeepUnreadAnswer", _keepUnreadAnswer,
        "IdentifierCheck", IdentifierCheck,
        "Negotiation", Negotiation,
        "Retry", Retry,
        "ConnectRetry", ConnectRetry,
        "HeaderFields", HeaderFields,
        "Connection", Connection);
}
