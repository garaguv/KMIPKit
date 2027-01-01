#nullable enable

using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Threading;

namespace KmipKit;

/// <summary>
/// A synchronous connection to a KMIP server (<c>kmip_client</c> in C), or a connection lent by a <see cref="Pool"/>.
/// A request that is made is sent with <c>Send</c> (<see cref="IOperations"/>); the name of an operation prepares it.
/// </summary>
public sealed partial class Client : IOperations, IDisposable
{
    private readonly HandleLock _lock;
    private readonly Pool? _pool;
    private Registration _trace;
    private Registration _hook;
    /// <summary>The transport of the program, which the library closes; null for TLS.</summary>
    private readonly Registration? _transport;

    private Client(nint handle, Registration trace, Registration hook, Pool? pool = null, Registration? transport = null)
    {
        _trace = trace;
        _hook = hook;
        _pool = pool;
        _transport = transport;
        Version = KmipVersionExtensions.FromNumber(Native.kmip_client_version(handle));
        _lock = new HandleLock(handle, Free, "client", oneAtATime: true);
    }

    ~Client() => _lock.FreeFromFinalizer(this);

    private void Free(nint handle)
    {
        Native.kmip_client_free(handle);
        _trace.Release();
        _hook.Release();
        _transport?.Release();
        _pool?.ReleaseChild(this);
    }

    /// <summary>
    /// Gives this client to another library of KMIPKit, which closes it: <paramref name="take"/> is given its
    /// <c>kmip_relay</c>. To the program it is closed from here on.
    /// </summary>
    internal unsafe void Relay(Action<nint> take)
    {
        nint handle = _lock.Take();
        GC.SuppressFinalize(this);
        KmipRelay relay = default;
        relay.Size = (nuint)sizeof(KmipRelay);
        nint error = 0;
        uint status = Native.kmip_client_relay(handle, (nint)(&relay), (nint)(&error));
        if (status != 0)
        {
            Free(handle);
            KmipException.Check(status, (nint)(&error));
        }
        relay.Close = Upcalls.TransportClosePtr;
        relay.CloseUser = Upcalls.Register(new Relayed(this, handle));
        take((nint)(&relay));
    }

    /// <summary>What another library closes when it is done with a client; until then it keeps what C calls for it.</summary>
    private sealed class Relayed(Client client, nint handle) : IDisposable
    {
        public void Dispose() => client.Free(handle);
    }

    internal static Client Lent(nint handle, Pool pool) =>
        new(handle, new Registration(null), new Registration(null), pool);

    /// <summary>
    /// Connects to a KMIP server: performs the TLS handshake and, unless <see cref="ClientOptions.Version"/> says it,
    /// negotiates the KMIP protocol version.
    /// </summary>
    public static unsafe Client Connect(ClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        Library.EnsureLoaded();
        var trace = new Registration(options.Trace);
        var hook = new Registration(options.RequestHook);
        try
        {
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_connect(options.Write(arena, trace.User, hook.User), outPtr, errPtr);
            KmipException.Check(status, errPtr);
            return new Client(*(nint*)outPtr, trace, hook);
        }
        catch
        {
            trace.Release();
            hook.Release();
            throw;
        }
    }

    /// <summary>
    /// Creates a client over a caller-supplied <see cref="ITransport"/> (e.g., a tunnel or test double).
    /// </summary>
    public static unsafe Client Over(ITransport transport, KmipVersion? version = null)
    {
        ArgumentNullException.ThrowIfNull(transport);
        Library.EnsureLoaded();
        var given = new Registration(transport);
        try
        {
            using var arena = new MarshalArena();
            var cTransport = (KmipTransport*)arena.Alloc((nuint)sizeof(KmipTransport));
            cTransport->Size = (nuint)sizeof(KmipTransport);
            cTransport->User = given.User;
            cTransport->Exchange = Upcalls.TransportExchangePtr;
            cTransport->Close = Upcalls.TransportClosePtr;
            cTransport->Encoding = (uint)transport.Encoding;
            cTransport->TlsDetails = Upcalls.TransportTlsDetailsPtr;
            cTransport->LimitNextExchange = Upcalls.TransportLimitPtr;
            if (transport is IResponder responder)
            {
                cTransport->MaxMessageSize = responder.MaxMessageSize;
                cTransport->MaxDepth = responder.MaxDepth;
                cTransport->MaxMessageItems = responder.MaxMessageItems;
                cTransport->Receive = Upcalls.TransportReceivePtr;
                cTransport->Reply = Upcalls.TransportReplyPtr;
            }

            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_client_over(
                (nint)cTransport,
                version.HasValue ? (uint)version.Value : 0u,
                outPtr,
                errPtr);
            KmipException.Check(status, errPtr);
            return new Client(*(nint*)outPtr, new Registration(null), new Registration(null), transport: given);
        }
        catch
        {
            given.Release();
            throw;
        }
    }

    private static long s_made;

    /// <summary>Which client of the process it is: in this order a call that needs two takes them.</summary>
    internal long Order { get; } = System.Threading.Interlocked.Increment(ref s_made);

    internal T WithHandle<T>(Func<nint, T> action) => _lock.Use(action);
    internal bool IsInCallHere => _lock.IsInCallHere;

    /// <summary>Whether this client has been disposed.</summary>
    public bool IsClosed => _lock.IsClosed;

    /// <summary>The KMIP protocol version of this client, also after it is closed.</summary>
    public KmipVersion Version { get; }

    /// <summary>
    /// What TLS agreed on for the connection this client has open. Over HTTPS, that of the last connection opened;
    /// with a connection for each request, that of the last one closed after its request.
    /// Null when no connection is open (after a failure, until the next request opens another) or the transport is not TLS.
    /// </summary>
    public unsafe TlsDetails? TlsDetails() =>
        _lock.Use(h =>
        {
            nint version = 0, suite = 0, group = 0;
            Native.kmip_client_copy_tls_details(h, (nint)(&version), (nint)(&suite), (nint)(&group));
            return KmipKit.TlsDetails.Of(version, suite, group);
        });

    /// <summary>Sends a request and waits for its response.</summary>
    public TResponse Send<TResponse>(Request<TResponse> request) where TResponse : Response =>
        Send(request, null);

    /// <summary>Sends a request with per-call overrides and waits for its response.</summary>
    public unsafe TResponse Send<TResponse>(Request<TResponse> request, Call? call) where TResponse : Response
    {
        ArgumentNullException.ThrowIfNull(request);
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint reqPtr = request.Write(arena);
            nint respPtr = arena.Alloc(request.ResponseSize);
            *(nuint*)respPtr = request.ResponseSize;
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_send_with(
                h,
                request.Operation,
                reqPtr,
                arena.WriteCall(call),
                respPtr,
                errPtr);
            try
            {
                KmipException.Check(status, errPtr);
                return request.ReadResponse(respPtr);
            }
            finally
            {
                Native.kmip_response_free(respPtr);
            }
        });
    }

    /// <summary>Runs <paramref name="body"/> as a call of this client.</summary>
    internal T Within<T>(Func<nint, T> body) => _lock.Use(body);

    /// <summary>
    /// <em>Encrypt</em> of data that is given in parts, for what is not whole in memory. The data of
    /// <paramref name="request"/>, if it has any, is the first.
    /// The parameters have to say the <em>Block Cipher Mode</em>, and the <em>Tag Length</em> of GCM; and the request the
    /// IV, unless they ask the server for a random one. Rust: <c>client.encrypt(id, data).in_parts()</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="call">What each part is sent with, or null for nothing more.</param>
    /// <exception cref="KmipException">The data cannot go in parts: nothing is sent.</exception>
    public EncryptParts EncryptParts(EncryptRequest request, Call? call = null) => new(this, request, call);

    /// <summary>
    /// <em>Decrypt</em> of data that is given in parts, for what is not whole in memory. The data of
    /// <paramref name="request"/>, if it has any, is the first.
    /// Nothing says that the plaintext is right until it is finished: see <see cref="Unverified"/>. Rust: <c>client.decrypt(id, data).in_parts()</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="call">What each part is sent with, or null for nothing more.</param>
    /// <exception cref="KmipException">The data cannot go in parts: nothing is sent.</exception>
    public DecryptParts DecryptParts(DecryptRequest request, Call? call = null) => new(this, request, call);

    /// <summary>
    /// <em>Sign</em> of data that is given in parts, for what is not whole in memory. The data of
    /// <paramref name="request"/>, if it has any, is the first. Rust: <c>client.sign(id, data).in_parts()</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="call">What each part is sent with, or null for nothing more.</param>
    /// <exception cref="KmipException">The data cannot go in parts: nothing is sent.</exception>
    public Parts<SignResponse> SignParts(SignRequest request, Call? call = null) => new(this, request, call);

    /// <summary>
    /// <em>Signature Verify</em> of data that is given in parts, for what is not whole in memory. The data of
    /// <paramref name="request"/>, if it has any, is the first. Rust: <c>client.signature_verify(id, data, signature).in_parts()</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="call">What each part is sent with, or null for nothing more.</param>
    /// <exception cref="KmipException">The data cannot go in parts: nothing is sent.</exception>
    public Parts<SignatureVerifyResponse> SignatureVerifyParts(SignatureVerifyRequest request, Call? call = null) => new(this, request, call);

    /// <summary>
    /// <em>MAC</em> of data that is given in parts, for what is not whole in memory. The data of
    /// <paramref name="request"/>, if it has any, is the first. Rust: <c>client.mac(id, data).in_parts()</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="call">What each part is sent with, or null for nothing more.</param>
    /// <exception cref="KmipException">The data cannot go in parts: nothing is sent.</exception>
    public Parts<MacResponse> MacParts(MacRequest request, Call? call = null) => new(this, request, call);

    /// <summary>
    /// <em>MAC Verify</em> of data that is given in parts, for what is not whole in memory. The data of
    /// <paramref name="request"/>, if it has any, is the first. Rust: <c>client.mac_verify(id, data, mac).in_parts()</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="call">What each part is sent with, or null for nothing more.</param>
    /// <exception cref="KmipException">The data cannot go in parts: nothing is sent.</exception>
    public Parts<MacVerifyResponse> MacVerifyParts(MacVerifyRequest request, Call? call = null) => new(this, request, call);

    /// <summary>
    /// <em>Hash</em> of data that is given in parts, for what is not whole in memory. The data of
    /// <paramref name="request"/>, if it has any, is the first. Rust: <c>client.hash(parameters, data).in_parts()</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="call">What each part is sent with, or null for nothing more.</param>
    /// <exception cref="KmipException">The data cannot go in parts: nothing is sent.</exception>
    public Parts<HashResponse> HashParts(HashRequest request, Call? call = null) => new(this, request, call);

    /// <summary>Sends a request and returns the raw decoded Response Payload <see cref="Item"/>.</summary>
    public Item SendRaw(Request request, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        return Payload((h, arena, outPtr, errPtr) => Native.kmip_send_raw(
            h,
            request.Operation,
            request.Write(arena),
            arena.WriteCall(call),
            outPtr,
            errPtr));
    }

    /// <summary>
    /// Asks for an operation by its number, with a payload the program writes itself, and returns the payload of the
    /// response as the server sent it: a <em>Response Payload</em> item with its fields. The operation is one of a vendor,
    /// which KMIP does not define, or, from 1.5.0 on, one of KMIP: for a field that its own request does not have.
    /// </summary>
    /// <remarks>
    /// It is a call as any other: the version, the credentials and the header of the connection, with what
    /// <paramref name="call"/> says, its errors, its trace. The fields are sent as given: the library checks none of
    /// them. An operation of KMIP is sent again (<see cref="ClientOptions.Retry"/>), and its answer compared with the
    /// object it named (<see cref="IdentifierCheck"/>), as its own request is. The library cannot know what one of a
    /// vendor does, so that is only sent again if nothing of it had been sent. A number of neither, or an operation the
    /// version of the connection does not have, fails with <see cref="ErrorKind.InvalidRequest"/>, and nothing is sent.
    /// From 1.4.0 on.
    /// </remarks>
    /// <param name="operation">Its number: of a vendor, 0x80000000 to 0x8FFFFFFF, or of KMIP (<see cref="Spec.Operation"/>).</param>
    /// <param name="payload">The fields of its <em>Request Payload</em>, in order.</param>
    /// <param name="call">What it is sent with, or null.</param>
    public Item SendOperation(uint operation, IReadOnlyList<Item> payload, Call? call = null)
    {
        return Payload((h, arena, outPtr, errPtr) => Native.kmip_send_operation(
            h,
            operation,
            arena.WriteVendorPayload(payload),
            arena.WriteCall(call),
            outPtr,
            errPtr));
    }

    /// <summary>
    /// Sends a whole request message that the program encoded itself, through the connection of the client, and gives the
    /// answer, whatever it says: to send again a message that was kept, or to see what a server does with one that is not
    /// valid. From 1.5.0 on.
    /// </summary>
    /// <remarks>
    /// <b>The credentials of the client are not added</b>, nor anything of its header: the message is sent as it is, and
    /// the library does not check it. A refusal of the server is an answer as any other. A connection in JSON or XML
    /// translates both. The limits of time and size of the connection hold, a lost one is opened again, and the trace is
    /// told. The message is never sent again once it may have reached the server. The request hook is shown it, and lets it
    /// go or refuses it: with one that would add fields it is not sent (<see cref="ErrorKind.Refused"/>).
    /// </remarks>
    /// <param name="message">The request message, in TTLV.</param>
    /// <param name="call">
    /// Its time limit (<see cref="Call.WithExchangeTimeout"/>) and the settings of JSON and XML, or null. Anything else it
    /// says is refused (<see cref="ErrorKind.InvalidRequest"/>), and nothing is sent.
    /// </param>
    /// <returns>The answer, in TTLV.</returns>
    public unsafe byte[] Exchange(byte[] message, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(message);
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            var answer = arena.AllocBuffer();
            nint errPtr = arena.AllocPointer();
            try
            {
                KmipException.Check(
                    Native.kmip_client_exchange(
                        h, arena.WriteBytes(message).Data, (nuint)message.Length, arena.WriteCall(call), (nint)answer, errPtr),
                    errPtr);
                return NativeRead.Buffer(answer);
            }
            finally
            {
                Native.kmip_buffer_free((nint)answer);
            }
        });
    }

    /// <summary>What <paramref name="send"/> answers: a payload, as an item.</summary>
    private Item Payload(Func<nint, MarshalArena, nint, nint, uint> send)
    {
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            KmipException.Check(send(h, arena, outPtr, errPtr), errPtr);
            unsafe
            {
                nint itemPtr = *(nint*)outPtr;
                try
                {
                    return Item.FromNative(itemPtr);
                }
                finally
                {
                    Native.kmip_item_free(itemPtr);
                }
            }
        });
    }

    /// <summary>Validates a request locally against the connection's KMIP version, vendors, and limits without sending it.</summary>
    public void ValidateRequest(Request request, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_request_validate(
                h,
                request.Operation,
                request.Write(arena),
                arena.WriteCall(call),
                errPtr);
            KmipException.Check(status, errPtr);
        });
    }

    /// <summary>Returns the redacted human-readable preview of the message that would be sent, without sending it.</summary>
    public unsafe string PreviewRequest(Request request, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint textPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_request_preview(
                h,
                request.Operation,
                request.Write(arena),
                arena.WriteCall(call),
                textPtr,
                errPtr);
            KmipException.Check(status, errPtr);
            return NativeRead.OwnedText(*(nint*)textPtr) ?? string.Empty;
        });
    }

    /// <summary>Queries the server for its identity and returns matching profiles.</summary>
    public unsafe DetectedProfile DetectProfile()
    {
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_profile_detect(h, outPtr, errPtr);
            KmipException.Check(status, errPtr);
            nint detectedPtr = *(nint*)outPtr;
            try
            {
                return DetectedProfile.Read(detectedPtr);
            }
            finally
            {
                Native.kmip_detected_free(detectedPtr);
            }
        });
    }

    /// <summary>
    /// Adds a KMIP Credential item sent with every subsequent request, for one the program gets once connected, such
    /// as the ticket of a <em>Login</em>. One it has from the start goes in <see cref="ClientOptions.Credentials"/>.
    /// </summary>
    public void AddCredential(Item credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_client_add_credential(h, arena.WriteItem(credential), errPtr), errPtr);
        });
    }

    /// <summary>Removes every credential equal to <paramref name="credential"/>; returns true if at least one was removed.</summary>
    public unsafe bool RemoveCredential(Item credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint removedPtr = arena.Alloc(1);
            nint errPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_client_remove_credential(h, arena.WriteItem(credential), removedPtr, errPtr), errPtr);
            return *(byte*)removedPtr != 0;
        });
    }

    /// <summary>Registers a vendor extension product on this connection.</summary>
    public unsafe void AddVendor(Vendor vendor)
    {
        ArgumentNullException.ThrowIfNull(vendor);
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            var v = (KmipVendor*)arena.Alloc((nuint)sizeof(KmipVendor));
            *v = arena.WriteVendor(vendor, "vendor");
            nint errPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_client_add_vendor(h, (nint)v, errPtr), errPtr);
        });
    }

    /// <summary>Updates connection settings from now on.</summary>
    public void SetSettings(Settings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_client_set_settings(h, arena.WriteSettings(settings), errPtr), errPtr);
        });
    }

    /// <summary>Returns the effective settings of this connection.</summary>
    public unsafe Settings Settings()
    {
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            var s = (KmipSettings*)arena.Alloc((nuint)sizeof(KmipSettings));
            s->Size = (nuint)sizeof(KmipSettings);
            nint errPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_client_settings(h, (nint)s, errPtr), errPtr);
            return KmipKit.Settings.FromNative(*s);
        });
    }

    /// <summary>Sets or clears the trace callback for subsequent requests.</summary>
    public void SetTrace(Action<Event>? trace)
    {
        _lock.Use(h =>
        {
            var given = new Registration(trace);
            try
            {
                using var arena = new MarshalArena();
                nint errPtr = arena.AllocPointer();
                KmipException.Check(
                    Native.kmip_client_set_trace(h, trace is null ? 0 : Upcalls.TracePtr, given.User, errPtr),
                    errPtr);
            }
            catch
            {
                given.Release();
                throw;
            }
            _trace.Release();
            _trace = given;
        });
    }

    /// <summary>
    /// Sets the function asked about every request message from now on (<see cref="ClientOptions.RequestHook"/>);
    /// null stops asking, and every request is sent as the program wrote it. A client lent by a <see cref="Pool"/>
    /// gets the pool's back when it is disposed.
    /// </summary>
    public void SetRequestHook(Func<Item, Verdict>? hook)
    {
        _lock.Use(h =>
        {
            var given = new Registration(hook);
            try
            {
                using var arena = new MarshalArena();
                nint errPtr = arena.AllocPointer();
                KmipException.Check(
                    Native.kmip_client_set_request_hook(h, hook is null ? 0 : Upcalls.RequestHookPtr, given.User, errPtr),
                    errPtr);
            }
            catch
            {
                given.Release();
                throw;
            }
            _hook.Release();
            _hook = given;
        });
    }

    /// <summary>
    /// Revokes the object if it is Active (or deactivates in KMIP 3.0 for non-compromise reasons), then destroys it.
    /// </summary>
    public RetireCall<DestroyResponse> Retire(string id, Item reason) =>
        Retire(Id.Of(id), reason);

    /// <summary>
    /// Retires the object of any <see cref="Id"/>: in KMIP 3.0, also a Reference or a Name. A place in a batch
    /// (<see cref="Id.Placeholder"/>, <see cref="Id.Index"/>) names nothing here, and the call fails with
    /// <see cref="ErrorKind.InvalidRequest"/>.
    /// </summary>
    public RetireCall<DestroyResponse> Retire(Id id, Item reason) =>
        new((of, why, state, _) => SendRetire(of, why, state), id, reason);

    /// <summary>
    /// Makes a secret for the holder of the private key of <paramref name="publicKey"/>, an ML-KEM key of the server, and
    /// derives from it an AES key that stays in the server. The other side makes the same key from
    /// <see cref="SharedKey.Encapsulated"/> with <c>DecapsulateAesKey</c> and the same information. KMIP 3.0. From 2.0.0 on.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Nothing says who the other side is.</b> Anyone with the public key can do this, and bytes that were changed on the
    /// way give another key and no error (FIPS 203): it is seen when the first message does not open. The pair needs the
    /// usage <em>Key Agreement</em>. <b>It was only tried on test servers.</b>
    /// </para>
    /// <para>
    /// A convenience of this library over <em>Encapsulate</em> and <em>Derive Key</em> with HKDF, not an operation of KMIP.
    /// The secret and the key are made <em>Sensitive</em> and not <em>Extractable</em>, and if the server does not say so of
    /// either it is an error, and both are destroyed. The secret is destroyed at the end. A failure after the first request
    /// has <see cref="ErrorValues.Interrupted"/>, and in <see cref="ErrorValues.Left"/> what could not be destroyed. If the
    /// key is good and the secret could not be destroyed, it is no error: it is in <see cref="SharedKey.Left"/>. Rust:
    /// <c>client.encapsulate_aes_key(id, bits, information)</c>.
    /// </para>
    /// </remarks>
    /// <param name="publicKey">The ML-KEM public key of the other side, in this server.</param>
    /// <param name="bits">How long the key is: 128, 192 or 256; the same on both sides.</param>
    /// <param name="information">What the key is for: not empty, no secret, and the same on both sides.</param>
    /// <param name="usage">
    /// What the key may be used for (<see cref="Spec.CryptographicUsageMask"/>); null: <em>Encrypt</em> and <em>Decrypt</em>.
    /// </param>
    /// <param name="call">What each request is sent with. What is of one request alone is refused.</param>
    public SharedKey EncapsulateAesKey(
        Id publicKey, int bits, byte[] information, uint? usage = null, Call? call = null) =>
        Shared(new SharedKeyRequest(publicKey, null, bits, information, usage, call));

    /// <inheritdoc cref="EncapsulateAesKey(Id, int, byte[], uint?, Call?)"/>
    public SharedKey EncapsulateAesKey(
        string publicKey, int bits, byte[] information, uint? usage = null, Call? call = null) =>
        EncapsulateAesKey(Id.Of(publicKey), bits, information, usage, call);

    /// <summary>
    /// Makes, with an ML-KEM private key of the server, the AES key of who sent <paramref name="encapsulated"/>, as
    /// <c>EncapsulateAesKey</c> says, with <em>Decapsulate</em>. KMIP 3.0. Rust:
    /// <c>client.decapsulate_aes_key(id, encapsulated, bits, information)</c>. From 2.0.0 on.
    /// </summary>
    /// <param name="privateKey">The ML-KEM private key.</param>
    /// <param name="encapsulated">What the other side sent.</param>
    /// <param name="bits">How long the key is: 128, 192 or 256; the same on both sides.</param>
    /// <param name="information">What the key is for: not empty, no secret, and the same on both sides.</param>
    /// <param name="usage">
    /// What the key may be used for (<see cref="Spec.CryptographicUsageMask"/>); null: <em>Encrypt</em> and <em>Decrypt</em>.
    /// </param>
    /// <param name="call">What each request is sent with. What is of one request alone is refused.</param>
    public SharedKey DecapsulateAesKey(
        Id privateKey, byte[] encapsulated, int bits, byte[] information, uint? usage = null, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(encapsulated);
        return Shared(new SharedKeyRequest(privateKey, encapsulated, bits, information, usage, call));
    }

    private SharedKey Shared(SharedKeyRequest request) =>
        Filled((nuint)Unsafe.SizeOf<KmipSharedKey>(), SharedKey.Read, request.Blocking);

    /// <inheritdoc cref="DecapsulateAesKey(Id, byte[], int, byte[], uint?, Call?)"/>
    public SharedKey DecapsulateAesKey(
        string privateKey, byte[] encapsulated, int bits, byte[] information, uint? usage = null, Call? call = null) =>
        DecapsulateAesKey(Id.Of(privateKey), encapsulated, bits, information, usage, call);

    /// <summary>
    /// Waits for the answer of a request that the server performs asynchronously: <paramref name="value"/> is
    /// <see cref="KmipException.CorrelationValue"/> of an error of the kind <see cref="ErrorKind.Pending"/>. It sends
    /// <em>Poll</em> until the server has the answer, a convenience of this library and not an operation of KMIP.
    /// From 2.0.0 on.
    /// </summary>
    /// <remarks>
    /// Every error has the value, to wait again with. <see cref="ErrorKind.Pending"/>: the time ended, and the server
    /// had not done it. <see cref="ErrorKind.Cancelled"/>: <paramref
    /// name="cancellationToken"/> said so; a <em>Poll</em> under way ends by its own limit. Any other has
    /// <see cref="ErrorValues.Interrupted"/>: if <see cref="ErrorValues.Done"/> has a <em>Poll</em>, the answer may have
    /// been lost with it. A <em>Poll</em> is never sent again by <see cref="Retry"/>.
    /// </remarks>
    /// <param name="value">The <em>Asynchronous Correlation Value</em>.</param>
    /// <param name="upTo">
    /// How long all of it may take: opening a connection, each <em>Poll</em> and the pauses. Zero is one <em>Poll</em>;
    /// <see cref="Timeout.InfiniteTimeSpan"/>, no limit. Any other negative is a time that has ended: <see
    /// cref="ErrorKind.Pending"/>, and nothing is sent.
    /// </param>
    /// <param name="cancellationToken">Stops the wait.</param>
    /// <param name="every">The pause between two; null: 200 ms, doubling up to 5 seconds.</param>
    /// <param name="silence">
    /// How long without any answer of the server before it gives up; null: 60 seconds. <see
    /// cref="Timeout.InfiniteTimeSpan"/>, never.
    /// </param>
    /// <param name="call">What each <em>Poll</em> is sent with: settings, a time limit and fields of the header.</param>
    public PollResponse WaitFor(
        byte[] value,
        TimeSpan upTo,
        CancellationToken cancellationToken = default,
        TimeSpan? every = null,
        TimeSpan? silence = null,
        Call? call = null)
    {
        var waiting = new Waiting(value, upTo, every, silence, call);
        return _lock.Use(h => waiting.Blocking(
            () => cancellationToken.IsCancellationRequested,
            (bytes, len, how, with, polled, error) =>
                Native.kmip_wait_for(h, bytes, len, how, with, polled, error)));
    }

    /// <summary>
    /// Says what <see cref="Purge"/> would do to the object, and changes nothing: it reads who the server is, what it
    /// does and what the object is. From 2.0.0 on.
    /// </summary>
    /// <remarks>
    /// <code>
    /// PurgePlan plan = client.PlanPurge(key);
    /// Console.WriteLine(plan);
    /// if (yes)
    /// {
    ///     Purged purged = client.Purge(plan);
    /// }
    /// </code>
    /// The steps depend on the <em>State</em>: <em>Deactivate</em> if it is <em>Active</em>, or <em>Revoke</em> if
    /// <paramref name="reason"/> is a compromise; <em>Destroy</em>, unless it is destroyed already; and
    /// <em>Obliterate</em>. The reason is sent only with the first.
    /// <para>
    /// KMIP 3.0 only: before it there is no <em>Obliterate</em>, and it is <see cref="ErrorKind.InvalidRequest"/> with
    /// nothing sent; so is a server that does not list one of the steps in its <em>Query</em>. A type, a state, a date
    /// or a name that the server does not say, or that cannot be read, is <see cref="ErrorKind.InvalidResponse"/>.
    /// </para>
    /// </remarks>
    /// <param name="id">The object.</param>
    /// <param name="reason">A <em>Revocation Reason</em>, or null.</param>
    /// <param name="call">What each request is sent with: settings, a time limit and fields of the header.</param>
    public PurgePlan PlanPurge(Id id, Item? reason = null, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(id);
        return Filled((nuint)Unsafe.SizeOf<KmipPurgePlan>(), PurgePlan.Read, (h, arena, plan, error) =>
            Native.kmip_plan_purge(
                h, arena.IdPointer(id, nameof(id)), arena.WriteItem(reason), arena.WriteCall(call), plan, error));
    }

    /// <summary>
    /// Destroys the object of <paramref name="plan"/> and has the server erase all trace of it, <strong>for
    /// ever</strong>: the steps of the plan, all of them and no other. From 2.0.0 on.
    /// </summary>
    /// <remarks>
    /// Before the first it reads again who the server is and what the object is. If anything is not as in the plan
    /// (another server or version, another state, a name that it did not have, no such object), it is
    /// <see cref="ErrorKind.PlanChanged"/>, and nothing was touched. Every step is sent once. If one is refused or has no
    /// answer no other is sent, and the error has <see cref="ErrorValues.Interrupted"/>, with what was done and whether
    /// it is sure. After either, make another plan.
    /// <para>
    /// <strong>KMIP has no request that compares and destroys.</strong> Between the last reading and <em>Destroy</em>
    /// there is a moment in which another program can begin to use the object, or give it a name, and it is destroyed
    /// all the same; or put another in its place with the same identifier, and then that one is. While a purge runs,
    /// nobody else should change the object.
    /// </para>
    /// <para>
    /// <strong>What only the object opens is lost</strong>: data, and every key that was wrapped with it, which KMIP
    /// does not list. The audit log and the backups of the server stay, and so do the links of other objects to it, the
    /// keys derived from it and the copies given out or wrapped.
    /// </para>
    /// </remarks>
    /// <param name="plan">What <see cref="PlanPurge"/> gave.</param>
    /// <param name="call">What each request is sent with: settings, a time limit and fields of the header.</param>
    public Purged Purge(PurgePlan plan, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(plan);
        return Filled((nuint)Unsafe.SizeOf<KmipPurged>(), Purged.Read, (h, arena, purged, error) =>
            Native.kmip_purge(h, plan.Write(arena), arena.WriteCall(call), purged, error));
    }

    /// <summary>
    /// Replaces a key with a new one of the same kind, which takes its name: a symmetric key with <em>Re-key</em>, and a
    /// pair, by its private key, with <em>Re-key Key Pair</em>. From 2.0.0 on.
    /// </summary>
    /// <remarks>
    /// <code>
    /// RotatedKey rotated = client.RotateKey(Id.Name("payments"));
    /// foreach (KeyProblem problem in rotated.Problems)
    /// {
    ///     Console.Error.WriteLine(problem.Message);
    /// }
    /// </code>
    /// By a name, the library looks for the one <em>Active</em> key that has it, in every version of KMIP, and it is an
    /// error if there is none or more than one.
    /// <para>
    /// Before anything changes it reads the key. It is <see cref="ErrorKind.Refused"/>, and nothing was done, if it is not
    /// <em>Active</em>; if it was replaced already, and then the error says by which key; if it is neither a symmetric key
    /// nor the private key of a pair; or if the new key could not protect data, since <em>Re-key</em> gives it the
    /// <em>Protect Stop Date</em> and the <em>Deactivation Date</em> of the old one. What the server does not say and has
    /// to be known is <see cref="ErrorKind.InvalidResponse"/>.
    /// </para>
    /// <para>
    /// <strong>Once the new key is made it does not fail</strong>: what goes wrong then is in
    /// <see cref="RotatedKey.Problems"/>. Look at them: with <see cref="KeyProblemKind.NameNotMoved"/>, say, the new key is
    /// not the one that the name leads to. The new key is activated if the server did not, but not if its algorithm, its
    /// length or its usage are others.
    /// </para>
    /// <para>
    /// <strong>The old key stays</strong> as the server leaves it, neither revoked nor destroyed: what was encrypted with
    /// it needs it. Keep with the data the identifier of the key that encrypted it, which <em>Encrypt</em> answers with:
    /// the name leads to another key now.
    /// </para>
    /// <para>
    /// The <em>Re-key</em> is sent once, on the connection on which the key was read. If it has no clear answer, the error
    /// has <see cref="ErrorValues.Interrupted"/>, and its text says how to know whether there is a new key. Rotate a key
    /// from one place: two programs that do it at once may replace it twice. This looks at no policy.
    /// </para>
    /// </remarks>
    /// <param name="key">The key, or an <see cref="Id.Name"/>; of a pair, the private one.</param>
    /// <param name="call">What each request is sent with: settings, a time limit and fields of the header.</param>
    public RotatedKey RotateKey(Id key, Call? call = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Filled((nuint)Unsafe.SizeOf<KmipRotatedKey>(), RotatedKey.Read, (h, arena, rotated, error) =>
            Native.kmip_rotate_key(h, arena.IdPointer(key, nameof(key)), arena.WriteCall(call), rotated, error));
    }

    /// <summary>What <paramref name="send"/> fills, a structure of this size.</summary>
    private unsafe T Filled<T>(nuint size, Func<nint, T> read, Func<nint, MarshalArena, nint, nint, uint> send) =>
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint answer = arena.Alloc(size);
            *(nuint*)answer = size;
            nint error = arena.AllocPointer();
            uint status = send(h, arena, answer, error);
            try
            {
                KmipException.Check(status, error);
                return read(answer);
            }
            finally
            {
                Native.kmip_response_free(answer);
            }
        });

    private unsafe DestroyResponse SendRetire(Id id, Item reason, uint state)
    {
        var destroy = new DestroyRequest();
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint respPtr = arena.Alloc(destroy.ResponseSize);
            *(nuint*)respPtr = destroy.ResponseSize;
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_retire(
                h,
                arena.IdPointer(id, "id"),
                arena.WriteItem(reason),
                state,
                respPtr,
                errPtr);
            try
            {
                KmipException.Check(status, errPtr);
                return destroy.ReadResponse(respPtr);
            }
            finally
            {
                Native.kmip_response_free(respPtr);
            }
        });
    }

    /// <summary>Starts a new empty <see cref="Batch"/> for this client.</summary>
    public Batch Batch()
    {
        return _lock.Use(h =>
        {
            nint batchPtr = Native.kmip_batch_new(h);
            if (batchPtr == 0)
            {
                throw new InvalidOperationException("the library made no batch");
            }
            return new Batch(batchPtr, this, null);
        });
    }

    /// <summary>Exchanges endpoint roles with the server and serves server-to-client requests with <paramref name="handler"/>.</summary>
    public ServeEnd Serve(Handler handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        return _lock.Use(h => handler.Serve((handlerPtr, howPtr, errPtr) =>
            Native.kmip_client_serve(h, handlerPtr, howPtr, errPtr)));
    }

    /// <summary>Extracts raw key or secret bytes from a KMIP managed object returned by this client.</summary>
    public byte[] KeyBytes(Item managedObject) => Kmip.ObjectKeyBytes(managedObject, Version);

    /// <summary>Creates a Unique Identifier item encoded for this client's KMIP version.</summary>
    public Item UniqueIdentifier(uint tag, string text) => Item.UniqueIdentifier(tag, text, Version);

    /// <summary>Refuses new calls: its pool is being closed, and disposes of it once the one under way ends.</summary>
    internal void Stop() => _lock.Stop(static _ => { });

    /// <summary>Closes the connection or returns it to its <see cref="Pool"/>.</summary>
    public void Dispose()
    {
        _lock.Close();
        GC.SuppressFinalize(this);
    }

    /// <inheritdoc />
    public override string ToString()
    {
        if (IsClosed)
        {
            return "Client[closed]";
        }
        try
        {
            return $"Client[{Version}]";
        }
        catch (ObjectDisposedException)
        {
            return "Client[closed]";
        }
        catch (InvalidOperationException)
        {
            return "Client[in a call]";
        }
    }
}
