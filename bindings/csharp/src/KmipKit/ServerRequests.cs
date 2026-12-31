#nullable enable

using System;
using System.Collections.Generic;
using System.Threading;
using KmipKit.Types;

namespace KmipKit;

/// <summary>
/// Callbacks answering server-to-client KMIP requests (<c>kmip_handler</c> in C):
/// used with <see cref="Client.Serve"/>, <see cref="Connection.Serve"/>, and <see cref="Kmip.Respond(Handler, byte[], DateTimeOffset?, nuint, nuint)"/>.
/// Throw <see cref="KmipRefusal"/> to refuse a request with a specific Result Reason and message;
/// any other exception is written to <see cref="System.Diagnostics.Trace"/> and turned into a generic General Failure without leaking details.
/// </summary>
public sealed class Handler
{
    /// <summary>Callback invoked for a server-to-client Put request.</summary>
    public Action<PutRequest>? PutHandler { get; set; }

    /// <summary>Callback invoked for a server-to-client Notify request.</summary>
    public Action<NotifyRequest>? NotifyHandler { get; set; }

    /// <summary>Callback invoked for a server-to-client Query request.</summary>
    public Func<QueryRequest, KmipVersion, QueryResponse, QueryResponse?>? QueryHandler { get; set; }

    /// <summary>
    /// Callback invoked for a server-to-client Discover Versions request, which asks which versions of KMIP the client
    /// speaks. The answer it is given has those of the library that the server lists, or all if it lists none; it may
    /// return one with fewer. From 1.7.0 on.
    /// </summary>
    public Func<DiscoverVersionsRequest, KmipVersion, DiscoverVersionsResponse, DiscoverVersionsResponse?>?
        DiscoverVersionsHandler { get; set; }

    /// <summary>
    /// Callback invoked for a server-to-client Set Endpoint Role request, which asks this program to take a role on the
    /// connection. The roles of the request and of the answer are of this end, not of the server: the end that is
    /// <c>EndpointRole.Client</c> sends the next request. A server that is done asks for <c>Client</c>, and the answer
    /// it is given has it: return it, and the next request is yours (<see cref="ServeEnd.RolesRestored"/>). Throw a
    /// <see cref="KmipRefusal"/>, or answer <c>Server</c>, and it is still the server's. From 1.7.0 on.
    /// </summary>
    public Func<SetEndpointRoleRequest, KmipVersion, SetEndpointRoleResponse, SetEndpointRoleResponse?>?
        SetEndpointRoleHandler { get; set; }

    /// <summary>Callback invoked when each server message arrives, before its items are dispatched.</summary>
    public Action<KmipVersion>? MessageHandler { get; set; }

    /// <summary>
    /// Callback invoked for each request that has Message Extensions, what vendors add to it, with all of them, before
    /// any request of the message is performed. It is given the operation of the request (<see cref="Spec.Operation"/>),
    /// the extensions in their order and the KMIP version of the message,
    /// and returns the Message Extensions to put in the response, or null. If it does not understand one that is
    /// critical, or any of them, it throws a <see cref="KmipRefusal"/> with
    /// <see cref="Spec.ResultReason.UnknownMessageExtension"/>: they are ignored if none is critical, and the whole
    /// message is refused if one is, as KMIP asks. Any other refusal refuses the whole message, of which
    /// nothing is performed. Null: none is understood. From 1.5.0 on.
    /// </summary>
    public Func<uint, IReadOnlyList<MessageExtension>, KmipVersion, IReadOnlyList<MessageExtension>?>?
        MessageExtensionsHandler { get; set; }

    /// <summary>Fluent setter for <see cref="PutHandler"/>.</summary>
    public Handler OnPut(Action<PutRequest>? handler) { PutHandler = handler; return this; }

    /// <summary>Fluent setter for <see cref="NotifyHandler"/>.</summary>
    public Handler OnNotify(Action<NotifyRequest>? handler) { NotifyHandler = handler; return this; }

    /// <summary>Fluent setter for <see cref="QueryHandler"/>.</summary>
    public Handler OnQuery(Func<QueryRequest, KmipVersion, QueryResponse, QueryResponse?>? handler)
    {
        QueryHandler = handler;
        return this;
    }

    /// <summary>Fluent setter for <see cref="DiscoverVersionsHandler"/>.</summary>
    public Handler OnDiscoverVersions(
        Func<DiscoverVersionsRequest, KmipVersion, DiscoverVersionsResponse, DiscoverVersionsResponse?>? handler)
    {
        DiscoverVersionsHandler = handler;
        return this;
    }

    /// <summary>Fluent setter for <see cref="SetEndpointRoleHandler"/>.</summary>
    public Handler OnSetEndpointRole(
        Func<SetEndpointRoleRequest, KmipVersion, SetEndpointRoleResponse, SetEndpointRoleResponse?>? handler)
    {
        SetEndpointRoleHandler = handler;
        return this;
    }

    /// <summary>Fluent setter for <see cref="MessageHandler"/>.</summary>
    public Handler OnMessage(Action<KmipVersion>? handler) { MessageHandler = handler; return this; }

    /// <summary>Fluent setter for <see cref="MessageExtensionsHandler"/>.</summary>
    public Handler OnMessageExtensions(
        Func<uint, IReadOnlyList<MessageExtension>, KmipVersion, IReadOnlyList<MessageExtension>?>? handler)
    {
        MessageExtensionsHandler = handler;
        return this;
    }

    internal unsafe ServeEnd Serve(Func<nint, nint, nint, uint> call)
    {
        return WithNative((arena, handlerPtr) =>
        {
            nint howPtr = arena.Alloc((nuint)sizeof(uint));
            nint errPtr = arena.AllocPointer();
            KmipException.Check(call(handlerPtr, howPtr, errPtr), errPtr);
            return (ServeEnd)(*(uint*)howPtr);
        });
    }

    /// <summary>The bytes of a handler that the library knows; 0 if it is one that does not say it.</summary>
    private static nuint HandlerSize()
    {
        try
        {
            return Native.kmip_handler_size();
        }
        catch (EntryPointNotFoundException)
        {
            return 0;
        }
    }

    internal unsafe T WithNative<T>(Func<MarshalArena, nint, T> action)
    {
        // The functions it has now: one changed while it serves is not used.
        var set = (Handler)MemberwiseClone();
        if ((set.DiscoverVersionsHandler is not null || set.SetEndpointRoleHandler is not null)
            && HandlerSize() < (nuint)sizeof(KmipHandler))
        {
            throw new InvalidOperationException(
                "this kmipkit_c does not know OnDiscoverVersions nor OnSetEndpointRole: it is older than this package");
        }
        using var state = new HandlerState(set);
        nint user = Upcalls.Register(state);
        try
        {
            using var arena = new MarshalArena();
            var h = (KmipHandler*)arena.Alloc((nuint)sizeof(KmipHandler));
            h->Size = (nuint)sizeof(KmipHandler);
            h->User = user;
            h->OnPut = set.PutHandler is null ? 0 : Upcalls.OnPutPtr;
            h->OnNotify = set.NotifyHandler is null ? 0 : Upcalls.OnNotifyPtr;
            h->OnQuery = set.QueryHandler is null ? 0 : Upcalls.OnQueryPtr;
            h->OnDiscoverVersions =
                set.DiscoverVersionsHandler is null ? 0 : Upcalls.OnDiscoverVersionsPtr;
            h->OnSetEndpointRole =
                set.SetEndpointRoleHandler is null ? 0 : Upcalls.OnSetEndpointRolePtr;
            h->OnMessage = set.MessageHandler is null ? 0 : Upcalls.OnMessagePtr;
            h->OnMessageExtensions = set.MessageExtensionsHandler is null ? 0 : Upcalls.OnMessageExtensionsPtr;
            return action(arena, (nint)h);
        }
        finally
        {
            Upcalls.Unregister(user);
        }
    }
}

/// <summary>Options for binding a <see cref="Listener"/> (<c>kmip_listener_options</c> in C).</summary>
public sealed class ListenerOptions
{
    private byte[]? _certificatePem;
    private byte[]? _keyPem;
    private byte[]? _pkcs12;
    private byte[]? _caPem;
    private byte[]? _crlPem;

    /// <summary>Creates listener options bound to <paramref name="address"/> (e.g., <c>"127.0.0.1:0"</c>).</summary>
    public ListenerOptions(string address)
    {
        ArgumentNullException.ThrowIfNull(address);
        Address = address;
    }

    /// <summary>Bind address and port (<c>"host:port"</c>).</summary>
    public string Address { get; }

    /// <summary>Path to the listener certificate PEM file.</summary>
    public string? CertificateFile { get; set; }

    /// <summary>Path to the listener private key PEM file.</summary>
    public string? KeyFile { get; set; }

    /// <summary>Listener certificate PEM bytes in memory.</summary>
    public byte[]? CertificatePem
    {
        get => _certificatePem is null ? null : (byte[])_certificatePem.Clone();
        set => _certificatePem = value is null ? null : (byte[])value.Clone();
    }

    /// <summary>Listener private key PEM bytes in memory. The copy kept is erased when another, or null, is set.</summary>
    public byte[]? KeyPem
    {
        get => _keyPem is null ? null : (byte[])_keyPem.Clone();
        set => Show.Keep(ref _keyPem, value);
    }

    /// <summary>Listener certificate and key as PKCS #12 archive. The copy kept is erased when another, or null, is set.</summary>
    public byte[]? Pkcs12
    {
        get => _pkcs12 is null ? null : (byte[])_pkcs12.Clone();
        set => Show.Keep(ref _pkcs12, value);
    }

    /// <summary>Password for <see cref="Pkcs12"/>.</summary>
    public string? Pkcs12Password { get; set; }

    /// <summary>Passphrase for an encrypted private key.</summary>
    public string? KeyPassphrase { get; set; }

    /// <summary>
    /// Path to a PEM file of CAs trusted for peer server certificates. EVERY certificate of those CAs is accepted, also
    /// the one of another client of the KMS, unless <see cref="ServerNames"/> says which. A revocation list in it is
    /// refused: it goes in <see cref="CrlFile"/>.
    /// </summary>
    public string? CaFile { get; set; }

    /// <summary>
    /// More files like <see cref="CaFile"/>: those of all of them are accepted. From 1.5.0 on.
    /// </summary>
    public IReadOnlyList<string> CaFiles { get; private set; } = [];

    /// <summary>PEM bytes of CAs trusted for peer server certificates.</summary>
    public byte[]? CaPem
    {
        get => _caPem is null ? null : (byte[])_caPem.Clone();
        set => _caPem = value is null ? null : (byte[])value.Clone();
    }

    /// <summary>
    /// The names of the servers accepted, host names or IP addresses: only one whose certificate is for any of them is,
    /// as a client looks for the name of its server (in the Subject Alternative Name, unless
    /// <see cref="AllowCommonName"/> says otherwise). The rest fail the handshake, although a CA of these options signed their
    /// certificate. None, the default: every certificate of those CAs is accepted, which is enough only if they sign
    /// nothing but the certificates of the servers. From 1.6.0 on.
    /// </summary>
    public IReadOnlyList<string> ServerNames { get; private set; } = [];

    /// <summary>
    /// Whether the <see cref="ServerNames"/> are looked for in the Common Name too, of a certificate that has no host name in
    /// its Subject Alternative Name, as <see cref="ClientOptions.AllowCommonName"/>. From 2.0.0 on.
    /// </summary>
    public bool AllowCommonName { get; set; }

    /// <summary>
    /// PEM file with the certificate revocation lists (CRL) that the certificate of whoever connects, and every one of
    /// its chain, is looked for in, as <see cref="ClientOptions.CrlFile"/> says for a client. It is read again for each
    /// connection, and the CAs with it. WHILE IT CANNOT BE USED, OR ITS Next Update HAS PASSED, NOBODY IS ACCEPTED: each
    /// handshake fails, and says why. Null, the default: nothing is checked. From 1.6.0 on.
    /// </summary>
    public string? CrlFile { get; set; }

    /// <summary>
    /// More files like <see cref="CrlFile"/>, each read again as it is: the lists of all of them count. From 1.6.0 on.
    /// </summary>
    public IReadOnlyList<string> CrlFiles { get; private set; } = [];

    /// <summary>
    /// The same lists as those of <see cref="CrlFile"/>, in memory: they are those of the listener while it lives. With
    /// both, every list counts. From 1.6.0 on.
    /// </summary>
    public byte[]? CrlPem
    {
        get => _crlPem is null ? null : (byte[])_crlPem.Clone();
        set => _crlPem = value is null ? null : (byte[])value.Clone();
    }

    /// <summary>
    /// How many servers may be between connecting and the end of their TLS handshake at once: those of
    /// <see cref="Listener.Accept"/>, and each <see cref="Incoming"/> until its handshake ends or it is disposed. Who
    /// connects past it is closed at once. 0: the default, 64; <see cref="nuint.MaxValue"/>: no limit. From 1.6.0 on.
    /// </summary>
    public nuint MaxHandshakes { get; set; }

    /// <summary>
    /// How many of those of <see cref="MaxHandshakes"/> may come from one address, or from one network of 64 bits of
    /// IPv6. Behind a balancer or a NAT every server may come from the same: raise it there. 0: the default, 16;
    /// <see cref="nuint.MaxValue"/>: no limit. From 1.6.0 on.
    /// </summary>
    public nuint MaxHandshakesPerAddress { get; set; }

    /// <summary>Accepts any peer regardless of client certificate. For tests only.</summary>
    public bool InsecureAcceptAnyone { get; set; }

    /// <summary>
    /// Whether a listener with these options asks whoever connects for a certificate that its authorities sign: true
    /// unless <see cref="InsecureAcceptAnyone"/> is set. For a program that takes its options from elsewhere and must not
    /// start open to anyone. From 1.4.0 on.
    /// </summary>
    public bool VerifiesClients => !InsecureAcceptAnyone;

    /// <summary>Message wire encoding (default: <see cref="Encoding.Ttlv"/>).</summary>
    public Encoding? Encoding { get; set; }

    /// <summary>Expects KMIP messages inside HTTPS POST requests.</summary>
    public bool Https { get; set; }

    /// <summary>HTTPS path (default: <c>/kmip</c>). It turns HTTPS on by itself.</summary>
    public string? HttpsPath { get; set; }

    /// <summary>
    /// How long to wait for a server to speak. Null uses default (30 s); negative waits forever; zero is refused. Its
    /// TLS handshake has another limit, <see cref="HandshakeTimeout"/>.
    /// </summary>
    public TimeSpan? Timeout { get; set; }

    /// <summary>
    /// How long the whole TLS handshake with a server that connected may take, however its reads and writes are
    /// spread: past it, the handshake fails and the connection is closed. Null uses <see cref="Timeout"/>, and 30
    /// seconds at most; negative: no bound beyond <see cref="Timeout"/> for each read and write, and then
    /// <see cref="Listener.Accept"/> makes one handshake after another: a server that says nothing holds the rest; zero
    /// is refused.
    /// </summary>
    public TimeSpan? HandshakeTimeout { get; set; }

    /// <summary>
    /// How long a whole message may take on a connection, from its first byte to its last, however its bytes are
    /// spread: what is received, and the answer sent. Past it, <see cref="Connection.Serve"/> fails with
    /// <see cref="ErrorKind.Timeout"/> and the connection is closed. The wait for the next message is not in it: that
    /// is <see cref="Timeout"/>, which is also the longest between two bytes. Null uses the default (120 s,
    /// or <see cref="Timeout"/> if that is longer or for ever); negative: no bound beyond <see cref="Timeout"/> for
    /// each read and write; zero is refused. From 1.2.0 on.
    /// </summary>
    public TimeSpan? MessageTimeout { get; set; }

    /// <summary>
    /// The oldest TLS accepted from whoever connects: one that offers only older versions fails the handshake.
    /// Null, the default: TLS 1.2. From 1.2.0 on, as <see cref="MessageTimeout"/>.
    /// </summary>
    public TlsVersion? MinimumTlsVersion { get; set; }

    /// <summary>
    /// The TLS 1.2 ciphers accepted, in OpenSSL's syntax (<c>"ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256"</c>).
    /// Whoever connects and shares none fails the handshake; a list OpenSSL does not accept fails
    /// <see cref="Listener.Bind"/> with <see cref="ErrorKind.Configuration"/>. Null, the default: those of Mozilla's
    /// "intermediate" configuration for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305). The suites of
    /// TLS 1.3 are another setting, <see cref="CipherSuites"/>. From 1.2.0 on, as <see cref="MessageTimeout"/>.
    /// </summary>
    public string? CipherList { get; set; }

    /// <summary>
    /// The TLS 1.3 cipher suites accepted, in OpenSSL's syntax (<c>"TLS_AES_256_GCM_SHA384"</c>). Null, the default:
    /// <c>TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256</c>. From 1.2.0 on, as
    /// <see cref="MessageTimeout"/>.
    /// </summary>
    public string? CipherSuites { get; set; }

    /// <summary>
    /// How long <see cref="Listener.Accept"/> waits for a server to connect. Null: 5 minutes. Zero: it does not wait,
    /// and takes one that has already connected. Negative: for as long as it takes.
    /// </summary>
    public TimeSpan? AcceptTimeout { get; set; }

    /// <summary>Maximum accepted message size in bytes.</summary>
    public nuint MaxMessageSize { get; set; }

    /// <summary>Maximum accepted structure nesting depth.</summary>
    public nuint MaxDepth { get; set; }

    /// <summary>
    /// The most items a request may have, counting each structure and each field. 0 uses the default: 262,144, or one
    /// for each 64 bytes of <see cref="MaxMessageSize"/> if that is more. From 1.6.0 on.
    /// </summary>
    public nuint MaxMessageItems { get; set; }

    /// <summary>JSON/XML formatting and vendor naming options.</summary>
    public Naming? Naming { get; set; }

    /// <summary>
    /// Whether the program is told of a request over HTTPS whose JSON or XML cannot be read. False, the default: it is
    /// not, and whoever sent it is answered <c>400 Bad Request</c>. True: <see cref="Connection.Receive"/> throws a
    /// <see cref="KmipException"/> with <see cref="ErrorKind.InvalidResponse"/>, as it does without HTTPS, and the
    /// connection goes on: the program answers with <see cref="Connection.Reply"/>, which writes in the encoding of the
    /// request (<see cref="Connection.Encoding"/>), and receives again. From 1.5.0 on.
    /// </summary>
    public bool HandOverUnreadable { get; set; }

    public ListenerOptions WithCertificateFile(string? path) { CertificateFile = path; return this; }
    public ListenerOptions WithKeyFile(string? path) { KeyFile = path; return this; }
    public ListenerOptions WithCertificatePem(byte[]? pem) { CertificatePem = pem; return this; }
    public ListenerOptions WithKeyPem(byte[]? pem) { KeyPem = pem; return this; }
    public ListenerOptions WithPkcs12(byte[]? archive, string? password) { Pkcs12 = archive; Pkcs12Password = password; return this; }
    public ListenerOptions WithKeyPassphrase(string? passphrase) { KeyPassphrase = passphrase; return this; }
    public ListenerOptions WithCaFile(string? path) { CaFile = path; return this; }

    /// <summary>Sets <see cref="CaFiles"/>.</summary>
    public ListenerOptions WithCaFiles(params string[] paths) { CaFiles = [.. paths ?? []]; return this; }
    public ListenerOptions WithCaPem(byte[]? pem) { CaPem = pem; return this; }

    /// <summary>Sets <see cref="AllowCommonName"/>.</summary>
    public ListenerOptions WithAllowCommonName(bool allow = true) { AllowCommonName = allow; return this; }

    /// <summary>Sets <see cref="ServerNames"/>.</summary>
    public ListenerOptions WithServerNames(params string[] names) { ServerNames = [.. names ?? []]; return this; }

    /// <summary>Sets <see cref="CrlFile"/>.</summary>
    public ListenerOptions WithCrlFile(string? path) { CrlFile = path; return this; }

    /// <summary>Sets <see cref="CrlFiles"/>.</summary>
    public ListenerOptions WithCrlFiles(params string[] paths) { CrlFiles = [.. paths ?? []]; return this; }

    /// <summary>Sets <see cref="CrlPem"/>.</summary>
    public ListenerOptions WithCrlPem(byte[]? pem) { CrlPem = pem; return this; }

    /// <summary>Sets <see cref="MaxHandshakes"/>.</summary>
    public ListenerOptions WithMaxHandshakes(nuint handshakes) { MaxHandshakes = handshakes; return this; }

    /// <summary>Sets <see cref="MaxHandshakesPerAddress"/>.</summary>
    public ListenerOptions WithMaxHandshakesPerAddress(nuint handshakes) { MaxHandshakesPerAddress = handshakes; return this; }
    public ListenerOptions WithInsecureAcceptAnyone(bool anyone = true) { InsecureAcceptAnyone = anyone; return this; }
    public ListenerOptions WithEncoding(Encoding? encoding) { Encoding = encoding; return this; }
    public ListenerOptions WithHttps(string? path = null) { Https = true; HttpsPath = path; return this; }
    public ListenerOptions WithTimeout(TimeSpan? timeout) { Timeout = ClientOptions.NotZero(timeout, nameof(timeout)); return this; }
    public ListenerOptions WithHandshakeTimeout(TimeSpan? timeout) { HandshakeTimeout = ClientOptions.NotZero(timeout, nameof(timeout)); return this; }
    public ListenerOptions WithMessageTimeout(TimeSpan? timeout) { MessageTimeout = ClientOptions.NotZero(timeout, nameof(timeout)); return this; }
    public ListenerOptions WithMinimumTlsVersion(TlsVersion? version) { MinimumTlsVersion = version; return this; }
    public ListenerOptions WithCipherList(string? ciphers) { CipherList = ciphers; return this; }
    public ListenerOptions WithCipherSuites(string? suites) { CipherSuites = suites; return this; }
    public ListenerOptions WithAcceptTimeout(TimeSpan? timeout) { AcceptTimeout = timeout; return this; }
    public ListenerOptions WithMaxMessageSize(nuint bytes) { MaxMessageSize = bytes; return this; }
    public ListenerOptions WithMaxDepth(nuint depth) { MaxDepth = depth; return this; }

    /// <summary>Sets <see cref="MaxMessageItems"/>. From 1.6.0 on.</summary>
    public ListenerOptions WithMaxMessageItems(nuint items) { MaxMessageItems = items; return this; }
    public ListenerOptions WithNaming(Naming? naming) { Naming = naming; return this; }
    public ListenerOptions WithHandOverUnreadable(bool handOver = true) { HandOverUnreadable = handOver; return this; }

    internal unsafe nint Write(MarshalArena arena)
    {
        ClientOptions.NotZero(Timeout, nameof(Timeout));
        ClientOptions.NotZero(HandshakeTimeout, nameof(HandshakeTimeout));
        ClientOptions.NotZero(MessageTimeout, nameof(MessageTimeout));
        var o = (KmipListenerOptions*)arena.Alloc((nuint)sizeof(KmipListenerOptions));
        o->Size = (nuint)sizeof(KmipListenerOptions);
        o->Address = arena.WriteText(Address, "ListenerOptions.Address");
        o->CertificateFile = arena.WriteText(CertificateFile, "ListenerOptions.CertificateFile");
        o->KeyFile = arena.WriteText(KeyFile, "ListenerOptions.KeyFile");
        o->CertificatePem = arena.WriteBytes(_certificatePem);
        o->KeyPem = arena.WriteBytes(_keyPem);
        o->Pkcs12 = arena.WriteBytes(_pkcs12);
        o->Pkcs12Password = arena.WriteText(Pkcs12Password, "ListenerOptions.Pkcs12Password");
        o->KeyPassphrase = arena.WriteText(KeyPassphrase, "ListenerOptions.KeyPassphrase");
        o->CaFile = arena.WriteText(CaFile, "ListenerOptions.CaFile");
        o->CaFiles = arena.WriteTexts(CaFiles, "ListenerOptions.CaFiles");
        o->CaPem = arena.WriteBytes(_caPem);
        o->InsecureAcceptAnyone = InsecureAcceptAnyone ? (byte)1 : (byte)0;
        o->Encoding = (uint)(Encoding ?? 0);
        o->Https = Https ? (byte)1 : (byte)0;
        o->HttpsPath = arena.WriteText(HttpsPath, "ListenerOptions.HttpsPath");
        o->TimeoutMs = ClientOptions.ToMillis(Timeout);
        o->MaxMessageSize = MaxMessageSize;
        o->MaxDepth = MaxDepth;
        o->AcceptTimeoutMs = ClientOptions.ToMillis(AcceptTimeout);
        if (AcceptTimeout == TimeSpan.Zero)
        {
            // KMIP_NO_WAIT
            o->AcceptTimeoutMs = long.MinValue;
        }
        o->Naming = arena.WriteNaming(Naming);
        o->HandOverUnreadable = HandOverUnreadable ? (byte)1 : (byte)0;
        o->HandshakeTimeoutMs = ClientOptions.ToMillis(HandshakeTimeout);
        o->MessageTimeoutMs = ClientOptions.ToMillis(MessageTimeout);
        o->CipherList = arena.WriteText(CipherList, "ListenerOptions.CipherList");
        o->CipherSuites = arena.WriteText(CipherSuites, "ListenerOptions.CipherSuites");
        o->MinimumTlsVersion = (uint)(MinimumTlsVersion ?? 0);
        o->ServerNames = arena.WriteTexts(ServerNames, "ListenerOptions.ServerNames");
        o->AllowCommonName = AllowCommonName ? (byte)1 : (byte)0;
        o->CrlFile = arena.WriteText(CrlFile, "ListenerOptions.CrlFile");
        o->CrlFiles = arena.WriteTexts(CrlFiles, "ListenerOptions.CrlFiles");
        o->CrlPem = arena.WriteBytes(_crlPem);
        o->MaxHandshakes = MaxHandshakes;
        o->MaxHandshakesPerAddress = MaxHandshakesPerAddress;
        o->MaxMessageItems = MaxMessageItems;
        return (nint)o;
    }

    /// <inheritdoc />
    public override string ToString() => Show.Structure(
        "ListenerOptions",
        "Address", Address,
        "CertificateFile", CertificateFile,
        "KeyFile", KeyFile,
        "CertificatePem", _certificatePem,
        "KeyPem", _keyPem is null ? null : "<set>",
        "Pkcs12", _pkcs12 is null ? null : "<set>",
        "KeyPassphrase", KeyPassphrase is null ? null : "<set>",
        "CaFile", CaFile,
        "CaFiles", CaFiles.Count == 0 ? null : CaFiles,
        "CaPem", _caPem,
        "InsecureAcceptAnyone", InsecureAcceptAnyone ? true : null,
        "Encoding", Encoding,
        "Https", Https ? true : null,
        "HttpsPath", Show.WithoutQuery(HttpsPath),
        "Timeout", Timeout,
        "AcceptTimeout", AcceptTimeout,
        "HandshakeTimeout", HandshakeTimeout,
        "MessageTimeout", MessageTimeout,
        "MinimumTlsVersion", MinimumTlsVersion,
        "CipherList", CipherList,
        "CipherSuites", CipherSuites,
        "MaxMessageSize", MaxMessageSize == 0 ? null : MaxMessageSize,
        "MaxDepth", MaxDepth == 0 ? null : MaxDepth,
        "Naming", Naming,
        "HandOverUnreadable", HandOverUnreadable ? true : null,
        "ServerNames", ServerNames.Count == 0 ? null : ServerNames,
        "AllowCommonName", AllowCommonName ? true : null,
        "CrlFile", CrlFile,
        "CrlFiles", CrlFiles.Count == 0 ? null : CrlFiles,
        "CrlPem", _crlPem,
        "MaxHandshakes", MaxHandshakes == 0 ? null : MaxHandshakes,
        "MaxHandshakesPerAddress", MaxHandshakesPerAddress == 0 ? null : MaxHandshakesPerAddress,
        "MaxMessageItems", MaxMessageItems == 0 ? null : MaxMessageItems);
}

/// <summary>
/// TLS listener accepting inbound KMIP server-to-client connections (<c>kmip_listener</c> in C).
/// </summary>
public sealed class Listener : IDisposable
{
    private readonly HandleLock _lock;
    private readonly nint _rawHandle;
    private readonly object _closeSignalSync = new();
    private bool _signaled;

    private Listener(nint handle)
    {
        _rawHandle = handle;
        Port = Native.kmip_listener_port(handle);
        Address = NativeRead.OwnedText(Native.kmip_listener_address(handle));
        _lock = new HandleLock(handle, Native.kmip_listener_free, "listener");
    }

    ~Listener() => _lock.FreeFromFinalizer(this);

    /// <summary>Binds a TLS listener with <paramref name="options"/>.</summary>
    public static unsafe Listener Bind(ListenerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        nint outPtr = arena.AllocPointer();
        nint errPtr = arena.AllocPointer();
        KmipException.Check(Native.kmip_listener_bind(options.Write(arena), outPtr, errPtr), errPtr);
        return new Listener(*(nint*)outPtr);
    }

    /// <summary>Whether the listener has been closed.</summary>
    public bool IsClosed => _lock.IsClosed;

    /// <summary>The bound TCP port (useful when binding to port 0), also after it is closed.</summary>
    public int Port { get; }

    /// <summary>
    /// The whole address it listens at (<c>"127.0.0.1:5697"</c>), with the port the system chose when binding to port 0,
    /// or null if it cannot be known. Also after it is closed. From 1.4.0 on.
    /// </summary>
    public string? Address { get; }

    /// <summary>
    /// Waits for a KMIP server to connect and completes the TLS handshake.
    /// Throws <see cref="KmipException"/> with <see cref="ErrorKind.Timeout"/> on accept timeout, with
    /// <see cref="ErrorKind.Tls"/> if a server is not accepted or does not finish its handshake in time, and with
    /// <see cref="ErrorKind.ListenerClosed"/> when closed. After the first two THE LISTENER IS STILL USABLE: a loop that
    /// serves accepts again. Anybody who reaches the port can cause the second.
    /// </summary>
    /// <remarks>
    /// The handshakes of several servers go on beside each other, and the first that ends is the one given: a server that
    /// connects and says nothing holds no other (from 1.6.0 on).
    /// </remarks>
    public Connection Accept() => Next(Native.kmip_listener_accept, handle => new Connection(handle));

    /// <summary>
    /// Waits for a KMIP server to connect, as <see cref="Accept"/> does, and gives it before the TLS handshake: look at
    /// who connected (<see cref="Incoming.Peer"/>) and make the handshake (<see cref="Incoming.Handshake"/>) in a thread
    /// of the connection's own. From 1.4.0 on.
    /// </summary>
    public Incoming Incoming()
    {
        return Next(Native.kmip_listener_incoming, handle => new Incoming(handle));
    }

    private unsafe T Next<T>(Func<nint, nint, nint, uint> accept, Func<nint, T> made)
    {
        if (IsClosed)
        {
            throw KmipException.OfBinding(
                ErrorKind.ListenerClosed,
                "the listener was closed",
                "the listener was closed (Listener.Dispose()): stop accepting. To accept again, bind a new listener.");
        }
        try
        {
            return _lock.Use(h =>
            {
                using var arena = new MarshalArena();
                nint outPtr = arena.AllocPointer();
                nint errPtr = arena.AllocPointer();
                KmipException.Check(accept(h, outPtr, errPtr), errPtr);
                return made(*(nint*)outPtr);
            });
        }
        catch (ObjectDisposedException)
        {
            throw KmipException.OfBinding(
                ErrorKind.ListenerClosed,
                "the listener was closed",
                "the listener was closed (Listener.Dispose()): stop accepting. To accept again, bind a new listener.");
        }
    }

    /// <summary>
    /// Signals any waiting <see cref="Accept"/> calls to stop immediately and frees the listener.
    /// The connections already accepted are not touched.
    /// </summary>
    public void Dispose()
    {
        // Signal kmip_listener_close first so any in-progress Accept() unblocks promptly.
        lock (_closeSignalSync)
        {
            if (!_signaled && !_lock.IsClosed)
            {
                _signaled = true;
                Native.kmip_listener_close(_rawHandle);
            }
        }
        _lock.Close();
        GC.SuppressFinalize(this);
    }

    /// <inheritdoc />
    public override string ToString()
    {
        if (IsClosed)
        {
            return "Listener[closed]";
        }
        try
        {
            return $"Listener[port={Port}]";
        }
        catch (ObjectDisposedException)
        {
            return "Listener[closed]";
        }
    }
}

/// <summary>
/// A server that connected to a <see cref="Listener"/>, before the TLS handshake (<see cref="Listener.Incoming"/>;
/// <c>kmip_incoming</c> in C). Any thread may make the handshake, not only the one that accepted it. From 1.4.0 on.
/// </summary>
public sealed class Incoming : IDisposable
{
    private nint _handle;
    /// <summary>Held while the library reads: it is not freed, nor its handshake made, meanwhile.</summary>
    private readonly object _reading = new();

    internal Incoming(nint handle)
    {
        _handle = handle;
        Peer = NativeRead.OwnedText(Native.kmip_incoming_peer(handle));
    }

    ~Incoming() => Native.kmip_incoming_free(_handle);

    /// <summary>
    /// Peer socket address (e.g., <c>"127.0.0.1:40312"</c>), or null. It answers also once this is disposed.
    /// </summary>
    public string? Peer { get; }

    /// <summary>
    /// The socket of the connection, for an option of it that the listener has no setting for: a file descriptor or, on
    /// Windows, a <c>SOCKET</c>. <c>new Socket(new SafeSocketHandle(incoming.SocketHandle, ownsHandle: false))</c> has the
    /// methods for its options. It stays the library's: do not close, read nor write it, and do not use it once this is
    /// disposed or has made the handshake. From 1.6.0 on.
    /// </summary>
    public nint SocketHandle
    {
        get
        {
            lock (_reading)
            {
                ObjectDisposedException.ThrowIf(_handle == 0, this);
                nint socket = (nint)Native.kmip_incoming_socket(_handle);
                GC.KeepAlive(this);
                return socket;
            }
        }
    }

    /// <summary>
    /// Reads the next <paramref name="length"/> bytes of what comes before the TLS handshake: the header by which a
    /// balancer tells who connected (the PROXY protocol). It takes that many from the connection, and none beyond. Call
    /// it as many times as the header needs, and ask for no byte that is not of it: ONE BYTE TOO MANY AND THE HANDSHAKE
    /// FAILS. A length that comes in the header is of whoever sent it: put a bound on it first.
    /// </summary>
    /// <remarks>
    /// The first of these reads starts the time of the handshake (<see cref="ListenerOptions.HandshakeTimeout"/>), which
    /// is for all of them and the handshake together: past it, this throws <see cref="KmipException"/> with
    /// <see cref="ErrorKind.Timeout"/>. If the other end closes the connection before, it is
    /// <see cref="ErrorKind.Connection"/>. After either the connection is of no use: dispose of this, which in another
    /// thread waits for the read. From 1.5.0 on.
    /// </remarks>
    public unsafe byte[] ReadExactly(int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        lock (_reading)
        {
            ObjectDisposedException.ThrowIf(_handle == 0, this);
            byte[] data = new byte[length];
            nint error = 0;
            fixed (byte* at = data)
            {
                KmipException.Check(
                    Native.kmip_incoming_read_exactly(_handle, (nint)at, (nuint)length, (nint)(&error)),
                    (nint)(&error));
            }
            GC.KeepAlive(this);
            return data;
        }
    }

    /// <summary>
    /// Makes the TLS handshake, within <see cref="ListenerOptions.HandshakeTimeout"/>; the listener may be closed
    /// meanwhile. This is disposed from then on, whether it fails or not. Throws <see cref="KmipException"/> with
    /// <see cref="ErrorKind.Tls"/> if the server is not accepted, or not in time.
    /// </summary>
    public unsafe Connection Handshake()
    {
        using var arena = new MarshalArena();
        nint outPtr = arena.AllocPointer();
        nint errPtr = arena.AllocPointer();
        nint handle = Take();
        ObjectDisposedException.ThrowIf(handle == 0, this);
        GC.SuppressFinalize(this);
        KmipException.Check(Native.kmip_incoming_handshake(handle, outPtr, errPtr), errPtr);
        return new Connection(*(nint*)outPtr);
    }

    /// <summary>Whether this is disposed: by <see cref="Dispose"/>, or by its handshake.</summary>
    public bool IsClosed => Volatile.Read(ref _handle) == 0;

    /// <summary>Closes the connection if its handshake was not made; nothing otherwise.</summary>
    public void Dispose()
    {
        Native.kmip_incoming_free(Take());
        GC.SuppressFinalize(this);
    }

    /// <summary>The handle, of whoever takes it from now on; 0 if it was taken.</summary>
    private nint Take()
    {
        lock (_reading)
        {
            return Interlocked.Exchange(ref _handle, 0);
        }
    }
}

/// <summary>An inbound server-to-client connection accepted by a <see cref="Listener"/> (<c>kmip_connection</c> in C).</summary>
public sealed class Connection : IDisposable
{
    private readonly HandleLock _lock;
    private readonly byte[]? _peerCertificate;

    internal unsafe Connection(nint handle)
    {
        _lock = new HandleLock(handle, Native.kmip_connection_free, "connection", oneAtATime: true);
        // Read once, now: Serve has the connection for as long as it lasts.
        Peer = NativeRead.OwnedText(Native.kmip_connection_peer(handle));
        using var arena = new MarshalArena();
        KmipBuffer* buf = arena.AllocBuffer();
        Native.kmip_connection_peer_certificate(handle, (nint)buf);
        try
        {
            byte[]? der = NativeRead.Buffer(buf);
            _peerCertificate = der is null || der.Length == 0 ? null : der;
        }
        finally
        {
            Native.kmip_buffer_free((nint)buf);
        }
    }

    ~Connection() => _lock.FreeFromFinalizer(this);

    /// <summary>Whether the connection is closed.</summary>
    public bool IsClosed => _lock.IsClosed;

    /// <summary>
    /// Peer socket address (e.g., <c>"127.0.0.1:40312"</c>), or null. It and <see cref="PeerCertificate"/> answer in any
    /// thread, in a function of the handler too, and also once the connection is closed.
    /// </summary>
    public string? Peer { get; }

    /// <summary>DER-encoded certificate presented by the peer server, or null. The array is the caller's.</summary>
    public byte[]? PeerCertificate() => (byte[]?)_peerCertificate?.Clone();

    /// <summary>
    /// The encoding of the last request that was received, or that could not be read: the one its response goes in.
    /// Over HTTPS each request chooses it, and it is TTLV before the first; without HTTPS it is that of the listener's
    /// options. It answers in any thread, in a function of the handler too. From 1.5.0 on. Throws
    /// <see cref="ObjectDisposedException"/> if this is closed.
    /// </summary>
    public Encoding Encoding
    {
        get
        {
            return (Encoding)_lock.Peek(Native.kmip_connection_encoding);
        }
    }

    /// <summary>
    /// Serves requests sent by the peer server using <paramref name="handler"/>. With
    /// <see cref="ListenerOptions.HandOverUnreadable"/>, a request over HTTPS that cannot be read ends it with
    /// <see cref="ErrorKind.InvalidResponse"/>, unanswered: the connection goes on, <see cref="Reply"/> answers it, and
    /// this can be called again. Fails with
    /// <see cref="ErrorKind.Connection"/> and <see cref="KmipException.ClosedHere"/> if this program closes the
    /// connection (<see cref="Dispose"/>), and with
    /// <see cref="ErrorKind.Timeout"/> if a message takes longer than <see cref="ListenerOptions.MessageTimeout"/>.
    /// </summary>
    public ServeEnd Serve(Handler handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        return _lock.Use(h => handler.Serve((handlerPtr, howPtr, errPtr) =>
            Native.kmip_connection_serve(h, handlerPtr, howPtr, errPtr)));
    }

    /// <summary>
    /// Waits for the next request message of the server, for a program that answers them one by one instead of with
    /// <see cref="Serve"/>: with <see cref="Kmip.Respond(Handler, byte[], DateTimeOffset?, nuint, nuint)"/> and <see cref="Reply"/>. In TTLV whatever the encoding of
    /// the connection; null if the server closed the connection. The times and the limits are those of the listener's
    /// options. After an exception the connection is of no more use, but for a request that cannot be read with
    /// <see cref="ListenerOptions.HandOverUnreadable"/>: <see cref="Reply"/> answers that one. Over HTTPS, one whose head
    /// cannot be read, or that is too large, is answered <c>400 Bad Request</c> or <c>413 Content Too Large</c> before
    /// this fails with <see cref="ErrorKind.Http"/>, and the next call gives null. From 1.5.0 on.
    /// </summary>
    public unsafe byte[]? Receive()
    {
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            KmipBuffer* request = arena.AllocBuffer();
            nint errPtr = arena.AllocPointer();
            try
            {
                KmipException.Check(Native.kmip_connection_receive(h, (nint)request, errPtr), errPtr);
                return request->Data == 0 ? null : NativeRead.Buffer(request);
            }
            finally
            {
                Native.kmip_buffer_free((nint)request);
            }
        });
    }

    /// <summary>
    /// Sends the response to the request <see cref="Receive"/> gave, in TTLV: it is written in the encoding of the
    /// connection. What <see cref="KmipKit.Reply.Role"/> says is for the program to follow. From 1.5.0 on, as
    /// <see cref="Receive"/>.
    /// </summary>
    public unsafe void Reply(byte[] response)
    {
        ArgumentNullException.ThrowIfNull(response);
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_connection_reply(h, arena.WriteBytes(response), errPtr), errPtr);
        });
    }

    /// <summary>
    /// Closes the connection. A <see cref="Serve"/> in another thread, whatever it waits for, fails with
    /// <see cref="ErrorKind.Connection"/> at once, or as soon as the handler's function it is in returns, and this
    /// waits for that. A handler's function may call it for its own connection: it returns at once, and
    /// <see cref="Serve"/> fails when that function has returned.
    /// </summary>
    public void Dispose()
    {
        if (_lock.CloseFromInside(Native.kmip_connection_close))
        {
            return;
        }
        _lock.IfOpen(Native.kmip_connection_close);
        _lock.Close();
        GC.SuppressFinalize(this);
    }

    /// <inheritdoc />
    public override string ToString()
    {
        if (IsClosed)
        {
            return "Connection[closed]";
        }
        try
        {
            return $"Connection[{Peer}]";
        }
        catch (ObjectDisposedException)
        {
            return "Connection[closed]";
        }
        catch (InvalidOperationException)
        {
            return "Connection[serving]";
        }
    }
}
