#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;

namespace KmipKit.Agility;

/// <summary>
/// How a <see cref="CentralServer"/> starts. It needs a certificate, given in one of three ways (<see cref="CertificateFile"/>
/// and <see cref="KeyFile"/>, <see cref="CertificatePem"/> and <see cref="KeyPem"/>, or <see cref="Pkcs12"/>), and the
/// authorities of the clients (<see cref="CaFile"/>, <see cref="CaPem"/> or both). Every other setting has a default.
/// </summary>
/// <param name="folder">The folder of the policies.</param>
public sealed class CentralOptions(string folder)
{
    /// <summary>With the certificate, its key and the authorities in PEM files.</summary>
    /// <param name="folder">The folder of the policies.</param>
    /// <param name="certificateFile">The server's certificate, PEM.</param>
    /// <param name="keyFile">Its key, PEM.</param>
    /// <param name="caFile">The authorities of the clients' certificates, PEM: every client shows a certificate.</param>
    public CentralOptions(string folder, string certificateFile, string keyFile, string caFile)
        : this(folder)
    {
        ArgumentNullException.ThrowIfNull(certificateFile);
        ArgumentNullException.ThrowIfNull(keyFile);
        ArgumentNullException.ThrowIfNull(caFile);
        CertificateFile = certificateFile;
        KeyFile = keyFile;
        CaFile = caFile;
    }

    /// <summary>The folder of the policies.</summary>
    public string Folder { get; } = folder;

    /// <summary>The server's certificate, and the chain after it: a PEM file, with <see cref="KeyFile"/>.</summary>
    public string? CertificateFile { get; init; }

    /// <summary>Its key, a PEM file. If it is encrypted, <see cref="KeyPassphrase"/> is its passphrase.</summary>
    public string? KeyFile { get; init; }

    /// <summary>
    /// The certificate, and the chain after it, in memory (PEM), with <see cref="KeyPem"/>. From 1.4.0 on, with
    /// kmipkit_agility_c 1.3.0 or later, as the five settings after it.
    /// </summary>
    public byte[]? CertificatePem { get; init; }

    /// <summary>Its key, in memory (PEM).</summary>
    public byte[]? KeyPem { get; init; }

    /// <summary>The certificate, its chain and its key as a PKCS#12 archive.</summary>
    public byte[]? Pkcs12 { get; init; }

    /// <summary>The password of <see cref="Pkcs12"/>; null for an empty one.</summary>
    public string? Pkcs12Password { get; init; }

    /// <summary>
    /// The passphrase of the key, if it is encrypted. An encrypted key without it is an error of
    /// <see cref="CentralServer.Start"/>: nothing asks for it on the terminal.
    /// </summary>
    public string? KeyPassphrase { get; init; }

    /// <summary>The authorities of the clients' certificates, in memory (PEM).</summary>
    public byte[]? CaPem { get; init; }

    /// <summary>The authorities of the clients' certificates, a PEM file: every client shows a certificate.</summary>
    public string? CaFile { get; init; }

    /// <summary>Where it listens; <c>0.0.0.0:5696</c> by default. Port 0 is any free port.</summary>
    public string? Address { get; init; }

    /// <summary>How often it reads the folder; every second by default.</summary>
    public TimeSpan? Every { get; init; }

    /// <summary>How often it asks each client something; every 10 seconds by default.</summary>
    public TimeSpan? PingEvery { get; init; }

    /// <summary>Publish only policies signed by one of these keys.</summary>
    public IReadOnlyList<TrustedKey>? SignedBy { get; init; }

    /// <summary>The file of the assignments; <c>clients.yaml</c> in the folder by default.</summary>
    public string? Clients { get; init; }

    /// <summary>The state folder; <c>.state</c> in the folder by default.</summary>
    public string? State { get; init; }

    /// <summary>TLS handshakes at once; 64 by default (or 0).</summary>
    public int Handshakes { get; init; }

    /// <summary>TLS handshakes at once from one address; 8 by default (or 0).</summary>
    public int HandshakesPerAddress { get; init; }

    /// <summary>How long a handshake may take; 5 seconds by default.</summary>
    public TimeSpan? HandshakeTimeout { get; init; }

    /// <summary>
    /// How long a whole message may take on a connection, from its first byte to its last, however its bytes are
    /// spread; 120 seconds by default. Past it the connection is closed, so that whoever sends a byte now and then
    /// cannot hold it. From 1.2.0 on: with a kmipkit_agility_c older than 1.1.0, which would ignore it,
    /// <see cref="CentralServer.Start"/> throws <see cref="NotSupportedException"/>. Negative, no bound beyond
    /// <see cref="Timeout"/> (from 1.4.0 on).
    /// </summary>
    public TimeSpan? MessageTimeout { get; init; }

    /// <summary>
    /// How long to wait for each read and write on a connection, and so for the next request of a program; 30 seconds by
    /// default. Negative, for ever. From 1.4.0 on, with kmipkit_agility_c 1.3.0 or later, as the three settings after it.
    /// </summary>
    public TimeSpan? Timeout { get; init; }

    /// <summary>
    /// How long each wait for a connection lasts before the server waits again; 5 minutes by default. Negative, for as long
    /// as it takes.
    /// </summary>
    public TimeSpan? AcceptTimeout { get; init; }

    /// <summary>The largest message accepted, in bytes; 16 MiB by default (or 0).</summary>
    public int MaxMessageSize { get; init; }

    /// <summary>The deepest nesting accepted, at most 128; 64 by default (or 0).</summary>
    public int MaxDepth { get; init; }

    /// <summary>Connections open at once; 2048 by default (or 0).</summary>
    public int MaxConnections { get; init; }

    /// <summary>
    /// The oldest TLS accepted from whoever connects: one that offers only older versions fails the handshake.
    /// Null, the default: TLS 1.2. From 1.2.0 on, as <see cref="MessageTimeout"/>.
    /// </summary>
    public TlsVersion? MinimumTlsVersion { get; init; }

    /// <summary>
    /// The TLS 1.2 ciphers accepted, in OpenSSL's syntax (<c>"ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256"</c>).
    /// Whoever connects and shares none fails the handshake; a list OpenSSL does not accept fails
    /// <see cref="CentralServer.Start"/> with <see cref="AgilityStatus.Configuration"/>. Null, the default: those of
    /// Mozilla's "intermediate" configuration for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305). The suites
    /// of TLS 1.3 are another setting, <see cref="CipherSuites"/>. From 1.2.0 on, as <see cref="MessageTimeout"/>.
    /// </summary>
    public string? CipherList { get; init; }

    /// <summary>
    /// The TLS 1.3 cipher suites accepted, in OpenSSL's syntax (<c>"TLS_AES_256_GCM_SHA384"</c>). Null, the default:
    /// <c>TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256</c>. From 1.2.0 on, as
    /// <see cref="MessageTimeout"/>.
    /// </summary>
    public string? CipherSuites { get; init; }
}

/// <summary>
/// A central server of policies (docs/agility/central-server.md): it serves the policies of its folder to the programs
/// <c>clients.yaml</c> names, by the Common Name of their certificates, and pushes each new version. It serves on threads
/// of its own until it is disposed.
/// </summary>
public sealed unsafe class CentralServer : NativeObject
{
    private CentralServer(nint pointer)
        : base(pointer, AgilityNative.kmip_agility_central_free)
    {
        Address = NativeRead.Text(AgilityNative.kmip_agility_central_address(Handle))!;
        Port = AgilityNative.kmip_agility_central_port(Handle);
    }

    /// <summary>Where it listens (<c>127.0.0.1:5696</c>): with port 0 asked for, the port given.</summary>
    public string Address { get; }

    /// <summary>Its port.</summary>
    public ushort Port { get; }

    /// <summary>
    /// Starts one: it reads the folder and <c>clients.yaml</c>, and fails if they cannot be published, or if it cannot
    /// listen.
    /// </summary>
    public static CentralServer Start(CentralOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.MessageTimeout is not null || options.MinimumTlsVersion is not null
            || options.CipherList is not null || options.CipherSuites is not null)
        {
            AgilityNative.RequireCentralSettings();
        }
        long message = Given.Limit(options.MessageTimeout);
        long timeout = Given.Limit(options.Timeout);
        long accept = Given.Limit(options.AcceptTimeout);
        nuint size = Count(options.MaxMessageSize);
        nuint depth = Count(options.MaxDepth);
        if (message < 0 || timeout != 0 || accept != 0 || size != 0 || depth != 0)
        {
            // It came with them: an older library would pass over them.
            AgilityNative.RequireFrom130("kmip_agility_status_has_trouble");
        }
        if (options.CertificatePem is not null || options.KeyPem is not null || options.Pkcs12 is not null
            || options.Pkcs12Password is not null || options.KeyPassphrase is not null || options.CaPem is not null)
        {
            AgilityNative.RequireCentralInMemory();
        }
        using var arena = new MarshalArena();
        using var holds = new Holds();
        KmipAgilityCentralOptions made = default;
        made.Size = (nuint)sizeof(KmipAgilityCentralOptions);
        made.Folder = arena.Required(options.Folder);
        made.CertificateFile = arena.WriteText(options.CertificateFile, nameof(options.CertificateFile));
        made.KeyFile = arena.WriteText(options.KeyFile, nameof(options.KeyFile));
        made.CaFile = arena.WriteText(options.CaFile, nameof(options.CaFile));
        made.CertificatePem = arena.WriteBytes(options.CertificatePem);
        made.KeyPem = arena.WriteBytes(options.KeyPem);
        made.Pkcs12 = arena.WriteBytes(options.Pkcs12);
        made.Pkcs12Password = arena.WriteText(options.Pkcs12Password, nameof(options.Pkcs12Password));
        made.KeyPassphrase = arena.WriteText(options.KeyPassphrase, nameof(options.KeyPassphrase));
        made.CaPem = arena.WriteBytes(options.CaPem);
        made.Address = arena.WriteText(options.Address, nameof(options.Address));
        made.EveryMs = Given.Millis(options.Every);
        made.PingMs = Given.Millis(options.PingEvery);
        (made.SignedBy, made.SignedByCount) = holds.Pointers(arena, options.SignedBy);
        made.ClientsFile = arena.WriteText(options.Clients, nameof(options.Clients));
        made.StateFolder = arena.WriteText(options.State, nameof(options.State));
        made.Handshakes = Count(options.Handshakes);
        made.HandshakesPerAddress = Count(options.HandshakesPerAddress);
        made.HandshakeTimeoutMs = Given.Millis(options.HandshakeTimeout);
        made.MaxConnections = Count(options.MaxConnections);
        made.CipherList = arena.WriteText(options.CipherList, nameof(options.CipherList));
        made.CipherSuites = arena.WriteText(options.CipherSuites, nameof(options.CipherSuites));
        made.MinimumTlsVersion = (uint)(options.MinimumTlsVersion ?? 0);
        made.MessageTimeoutMs = unchecked((ulong)message);
        made.TimeoutMs = timeout;
        made.AcceptTimeoutMs = accept;
        made.MaxMessageSize = size;
        made.MaxDepth = depth;
        AgilityException.Check(
            AgilityNative.kmip_agility_central_start((nint)(&made), out nint server, out nint error), error);
        return new CentralServer(server);
    }

    private static nuint Count(int count, [CallerArgumentExpression(nameof(count))] string name = "")
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count, name);
        return (nuint)count;
    }

    /// <summary>
    /// Reads the folder now, as it does every so often, and pushes what changed. It returns the names of the policies with
    /// a new version.
    /// </summary>
    public IReadOnlyList<string> Refresh()
    {
        AgilityException.Check(AgilityNative.kmip_agility_central_refresh(Handle, out nint names, out nint error), error);
        return AgilityNative.Strings(names);
    }

    /// <summary>
    /// The policies it gives, by name, the deprecated ones too. From 1.4.0 on, with kmipkit_agility_c 1.3.0 or later.
    /// </summary>
    public IReadOnlyList<PublishedPolicy> Policies()
    {
        AgilityNative.RequireFrom130("kmip_agility_central_policies");
        AgilityException.Check(
            AgilityNative.kmip_agility_central_policies(Handle, out nint names, out nint identifiers, out nint error), error);
        IReadOnlyList<string> named = AgilityNative.Strings(names);
        IReadOnlyList<string> versions = AgilityNative.Strings(identifiers);
        return named.Select((name, index) => new PublishedPolicy(name, versions[index])).ToList();
    }

    /// <summary>
    /// What it knows now, in the JSON of its <c>status.json</c>: the policies and their state, each program and the state
    /// of each of its policies there. <see cref="CentralStatus.Of"/> reads it.
    /// </summary>
    public string Status()
    {
        AgilityException.Check(AgilityNative.kmip_agility_central_status(Handle, out nint json, out nint error), error);
        return AgilityNative.Owned(json);
    }

    /// <summary>
    /// What it knows of each connection, those open and the last 256 that ended, in the order they were accepted: from
    /// where each program connects, whether it listens, and the version of each policy it was sent. From 1.4.0 on, with
    /// kmipkit_agility_c 1.3.0 or later.
    /// </summary>
    public IReadOnlyList<ClientReport> Clients()
    {
        AgilityNative.RequireFrom130("kmip_agility_central_clients");
        AgilityException.Check(AgilityNative.kmip_agility_central_clients(Handle, out nint json, out nint error), error);
        return Json.Read(AgilityNative.Owned(json), ClientReport.All);
    }

    /// <summary>
    /// Asks the programs that listen, and whose Common Name matches <paramref name="cn"/>, whether the KMSs they registered
    /// (<see cref="Store.CheckWith(string, ServerConnection)"/>) can make the keys of <paramref name="policy"/>. No program
    /// applies it. It returns one answer for each program, in the order of the names.
    /// </summary>
    /// <param name="policy">The text of a policy, which need not be published nor signed.</param>
    /// <param name="cn">The Common Names, where <c>*</c> stands for any text.</param>
    /// <param name="wait">How long the answers are waited for, an hour at most; zero does not wait.</param>
    /// <exception cref="AgilityException"><see cref="AgilityStatus.InvalidPolicy"/> if the policy is not valid.</exception>
    public IReadOnlyList<CheckAnswer> Check(string policy, string cn, TimeSpan wait)
    {
        using var arena = new MarshalArena();
        AgilityException.Check(
            AgilityNative.kmip_agility_central_check(
                Handle, arena.Required(policy), arena.Required(cn), Given.Millis(wait), out nint json, out nint error),
            error);
        return Json.Read(AgilityNative.Owned(json), CheckAnswer.All);
    }
}

/// <summary>
/// The commands of whoever administers a central server's folder: check it, deprecate a policy, restore it, ask what the
/// KMSs of the programs can do (docs/agility/central-server.md). A policy is never deleted: deprecated, it is no longer
/// applied.
/// </summary>
public static class Admin
{
    /// <summary>
    /// Checks a folder as a central server would publish it, without starting anything: each file, that no two say the same
    /// name, the assignments, and with the server's state folder, that no serial goes down. It returns one line per
    /// mistake, as a compiler writes them; none if it can be published.
    /// </summary>
    /// <param name="folder">The folder.</param>
    /// <param name="clients">The assignments; null for <c>clients.yaml</c> in the folder.</param>
    /// <param name="keys">The keys policies must be signed by; null or none: no signature asked for.</param>
    /// <param name="state">The server's state folder, or null.</param>
    public static IReadOnlyList<string> Validate(
        string folder, string? clients = null, IReadOnlyList<TrustedKey>? keys = null, string? state = null)
    {
        using var arena = new MarshalArena();
        using var holds = new Holds();
        (nint signers, nuint count) = holds.Pointers(arena, keys);
        AgilityException.Check(
            AgilityNative.kmip_agility_validate(
                arena.Required(folder),
                arena.WriteText(clients, nameof(clients)),
                signers,
                count,
                arena.WriteText(state, nameof(state)),
                out nint mistakes,
                out nint error),
            error);
        return AgilityNative.Strings(mistakes);
    }

    /// <summary>
    /// Deprecates the policy <paramref name="name"/> of <paramref name="folder"/>: a new version of its file, with
    /// <c>deprecated: true</c> and its serial raised by one. <paramref name="signing"/> is the key a signed file is signed
    /// again with. It returns the file written.
    /// </summary>
    /// <exception cref="AgilityException"><see cref="AgilityStatus.Failed"/> if it cannot be written.</exception>
    public static string Deprecate(string folder, string name, SigningKey? signing = null) =>
        Mark(AgilityNative.kmip_agility_deprecate, folder, name, signing);

    /// <summary>
    /// Restores the deprecated policy <paramref name="name"/> of <paramref name="folder"/>, as <see cref="Deprecate"/>
    /// deprecates one.
    /// </summary>
    /// <exception cref="AgilityException"><see cref="AgilityStatus.Failed"/> if it cannot be written.</exception>
    public static string Restore(string folder, string name, SigningKey? signing = null) =>
        Mark(AgilityNative.kmip_agility_restore, folder, name, signing);

    /// <summary>
    /// Has the central server that runs with the state folder <paramref name="state"/>, in this process or another, do what
    /// <see cref="CentralServer.Check"/> does, as the command <c>kmipkit-agility-server check</c>: the question is left in
    /// that folder, where the caller must be able to write.
    /// </summary>
    /// <param name="state">The server's state folder.</param>
    /// <param name="policy">The text of a policy, which need not be published nor signed.</param>
    /// <param name="cn">The Common Names, where <c>*</c> stands for any text.</param>
    /// <param name="wait">How long the answers are waited for, an hour at most.</param>
    /// <exception cref="AgilityException">
    /// <see cref="AgilityStatus.Failed"/> if the policy is not valid or no server answers.
    /// </exception>
    public static IReadOnlyList<CheckAnswer> CheckWithServer(string state, string policy, string cn, TimeSpan wait)
    {
        using var arena = new MarshalArena();
        AgilityException.Check(
            AgilityNative.kmip_agility_check_with_server(
                arena.Required(state),
                arena.Required(policy),
                arena.Required(cn),
                Given.Millis(wait),
                out nint json,
                out nint error),
            error);
        return Json.Read(AgilityNative.Owned(json), CheckAnswer.All);
    }

    private delegate uint Command(nint folder, nint name, nint signing, out nint written, out nint error);

    private static string Mark(Command command, string folder, string name, SigningKey? signing)
    {
        using var arena = new MarshalArena();
        using var holds = new Holds();
        AgilityException.Check(
            command(arena.Required(folder), arena.Required(name), holds.Pointer(signing), out nint written, out nint error),
            error);
        return AgilityNative.Owned(written);
    }
}
