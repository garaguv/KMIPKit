package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.ref.Reference;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * A connection to a KMIP server ({@code kmip_client} in C), or one lent by a
 * {@link Pool}.
 *
 * <pre>{@code
 * try (Client client = Client.connect(options)) {
 *     CreateResponse created = client.createAesKey(256, KeyPurpose.ENCRYPT).name("backups").send();
 *     System.out.println("created " + created.uniqueIdentifier());
 * }
 * }</pre>
 *
 * <p>The name of an operation prepares its request ({@link Shortcuts}), as the
 * Rust client's call does ({@code create_aes_key} is {@code createAesKey}), and
 * its {@code send()} sends it. A request that is made is sent with
 * {@link #send(Request)} ({@link Operations}), of any operation. A failure is a
 * {@link KmipException} that says what kind it was.
 *
 * <p>A client is for one thread at a time; used by several, each call waits
 * for the one before to end. For several threads, a {@link Pool}. Closing it
 * closes the connection, or gives it back to its pool; a client lost without
 * being closed is closed by the garbage collector, some time later.
 */
public final class Client implements Operations, Shortcuts, AutoCloseable {
    private final Handle handle;
    private final ReentrantLock lock = new ReentrantLock();
    /** What keeps its trace and its request hook alive. */
    private Upcalls.Given trace;
    private Upcalls.Given hook;
    private final Pool pool;

    private final KmipVersion version;

    private Client(MemorySegment pointer, Upcalls.Given trace, Upcalls.Given hook, Pool pool) {
        this.trace = trace;
        this.hook = hook;
        this.pool = pool;
        this.version = KmipVersion.of(Native.kmip_client_version(pointer));
        // What the cleaner runs must not refer to this client; it keeps the
        // pool, which must outlive the clients it lent.
        Holder holder = new Holder(trace.user(), hook.user());
        this.handle = new Handle(this, pointer, freed -> {
            Native.kmip_client_free(freed);
            holder.release();
        }, pool);
        this.holder = holder;
    }

    /** The registrations the cleaner releases, which may change. */
    private static final class Holder {
        private volatile MemorySegment traceUser;
        private volatile MemorySegment hookUser;

        Holder(MemorySegment traceUser, MemorySegment hookUser) {
            this.traceUser = traceUser;
            this.hookUser = hookUser;
        }

        void release() {
            Upcalls.unregister(traceUser);
            Upcalls.unregister(hookUser);
        }
    }

    private final Holder holder;

    /**
     * Connects to a server: TLS, and unless the options name one version,
     * the agreement on the version of KMIP.
     *
     * @param options where and how
     * @return the connection
     * @throws KmipException if it cannot connect
     */
    public static Client connect(ClientOptions options) {
        Upcalls.Given trace = new Upcalls.Given(options.trace());
        Upcalls.Given hook = new Upcalls.Given(options.requestHook());
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            int status = Native.kmip_connect(options.write(marshal, trace.user(), hook.user()), out, error);
            KmipException.check(status, error);
            return new Client(out.get(ADDRESS, 0), trace, hook, null);
        } catch (Throwable failure) {
            trace.release();
            hook.release();
            throw failure;
        }
    }

    /**
     * A client over a transport of the caller instead of TLS: a tunnel, a test
     * double.
     *
     * <p>The client cannot open the transport again, and repeats nothing.
     * Once an exchange fails (the transport throws, or answers null), the
     * transport is closed ({@link Transport#close()} is called then, not
     * when the client is closed), and every later call fails with
     * {@link ErrorKind#CONNECTION} without sending anything: make a new
     * client over a new transport then. An answer that comes back keeps the
     * transport, even one that cannot be read.
     *
     * @param transport what carries the messages
     * @param version the version of KMIP to speak, or null to ask the server
     * @return the client, which closes the transport when it is closed, if
     *     no failed exchange closed it before
     * @throws KmipException if the version cannot be agreed
     */
    public static Client over(Transport transport, KmipVersion version) {
        Objects.requireNonNull(transport, "transport");
        MemorySegment user = Upcalls.register(transport);
        try (Marshal marshal = new Marshal()) {
            MemorySegment structure = marshal.sized(Structs.KMIP_TRANSPORT);
            structure.set(ADDRESS, Layouts.offset(Structs.KMIP_TRANSPORT, "user"), user);
            structure.set(ADDRESS, Layouts.offset(Structs.KMIP_TRANSPORT, "exchange"),
                Upcalls.Transports.EXCHANGE);
            structure.set(ADDRESS, Layouts.offset(Structs.KMIP_TRANSPORT, "close"), Upcalls.Transports.CLOSE);
            structure.set(JAVA_INT, Layouts.offset(Structs.KMIP_TRANSPORT, "encoding"),
                transport.encoding().number());
            structure.set(ADDRESS, Layouts.offset(Structs.KMIP_TRANSPORT, "tls_details"),
                Upcalls.Transports.TLS_DETAILS);
            structure.set(ADDRESS, Layouts.offset(Structs.KMIP_TRANSPORT, "limit_next_exchange"),
                Upcalls.Transports.LIMIT);
            if (transport instanceof Responder responder) {
                long size = Marshal.size(responder.maxMessageSize(), "maxMessageSize");
                long depth = Marshal.size(responder.maxDepth(), "maxDepth");
                long items = Marshal.size(responder.maxMessageItems(), "maxMessageItems");
                structure.set(JAVA_LONG, Layouts.offset(Structs.KMIP_TRANSPORT, "max_message_size"), size);
                structure.set(JAVA_LONG, Layouts.offset(Structs.KMIP_TRANSPORT, "max_depth"), depth);
                structure.set(JAVA_LONG, Layouts.offset(Structs.KMIP_TRANSPORT, "max_message_items"), items);
                structure.set(ADDRESS, Layouts.offset(Structs.KMIP_TRANSPORT, "receive"),
                    Upcalls.Transports.RECEIVE);
                structure.set(ADDRESS, Layouts.offset(Structs.KMIP_TRANSPORT, "reply"),
                    Upcalls.Transports.REPLY);
            }
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            int status = Native.kmip_client_over(structure, version == null ? 0 : version.number(), out, error);
            KmipException.check(status, error);
            return new Client(out.get(ADDRESS, 0), new Upcalls.Given(null), new Upcalls.Given(null), null);
        } catch (Throwable failure) {
            Upcalls.unregister(user);
            throw failure;
        }
    }

    /**
     * Gives this client to another library of KMIPKit, which closes it: {@code take}
     * is given its {@code kmip_relay}. To the program it is closed from here on.
     */
    void relay(Consumer<MemorySegment> take) {
        refuseReentry();
        lock.lock();
        try (Marshal marshal = new Marshal()) {
            MemorySegment pointer = handle.take("client");
            MemorySegment relay = marshal.sized(Structs.KMIP_RELAY);
            MemorySegment error = marshal.pointer();
            Relayed relayed = new Relayed(this, pointer);
            try {
                KmipException.check(Native.kmip_client_relay(pointer, relay, error), error);
            } catch (Throwable failure) {
                relayed.close();
                throw failure;
            }
            relay.set(ADDRESS, Layouts.offset(Structs.KMIP_RELAY, "close"), Upcalls.Transports.CLOSE);
            relay.set(ADDRESS, Layouts.offset(Structs.KMIP_RELAY, "close_user"), Upcalls.register(relayed));
            take.accept(relay);
        } finally {
            lock.unlock();
        }
    }

    /**
     * A client that another library has: what it calls to close it, and until then
     * what keeps the client, and so its trace and its request hook.
     */
    record Relayed(Client client, MemorySegment pointer) {
        void close() {
            Native.kmip_client_free(pointer);
            client.holder.release();
            if (client.pool != null) {
                client.pool.returned(client);
            }
        }
    }

    /** A client a pool lent. */
    static Client lent(MemorySegment pointer, Pool pool) {
        return new Client(pointer, new Upcalls.Given(null), new Upcalls.Given(null), pool);
    }

    /**
     * Runs {@code body} with the pointer, one thread at a time.
     *
     * @throws IllegalStateException if this thread is already in a call of
     *     this client: a function the library called during it (a trace, a
     *     transport, a handler) that uses the client again, which would change
     *     or free it under the call
     */
    <T> T with(Supplier<T> body) {
        refuseReentry();
        lock.lock();
        try {
            handle.get("client");
            return body.get();
        } finally {
            lock.unlock();
            // Until here the cleaner must not free what the call uses.
            Reference.reachabilityFence(this);
        }
    }

    /** Runs {@code body} when no call of this client is under way, also if it is closed. */
    void alone(Runnable body) {
        refuseReentry();
        lock.lock();
        try {
            body.run();
        } finally {
            lock.unlock();
        }
    }

    /** Whether this thread is in a call of this client. */
    boolean inCall() {
        return lock.isHeldByCurrentThread();
    }

    /** Fails in a function that a call of this client on this thread is calling. */
    void refuseReentry() {
        if (lock.isHeldByCurrentThread()) {
            throw new IllegalStateException("the client is in a call on this thread: a function the library "
                + "calls (trace, request hook, transport, handler) cannot use or close the client it runs under");
        }
    }

    MemorySegment pointer() {
        if (pool != null && pool.isClosed()) {
            throw new IllegalStateException("the client is closed: its pool was");
        }
        return handle.get("client");
    }

    @Override
    public <R extends Response> R send(Request<R> request) {
        return send(request, null);
    }

    /**
     * Sends a request with what {@code call} adds to it (the <em>Asynchronous
     * Indicator</em>, fields of a vendor, values sent as given) and waits for
     * the answer.
     *
     * @param <R> the response of the operation
     * @param request the request
     * @param call what it is sent with, or null for nothing more
     * @return the response
     * @throws KmipException if it could not be sent, or the server refused it
     */
    public <R extends Response> R send(Request<R> request, Call call) {
        return with(() -> Sending.send(pointer(), request, call));
    }

    /**
     * {@link #sendRaw(Request, Call)} without a call.
     *
     * @param request the request
     * @return the payload
     * @throws KmipException if it could not be sent, or the server refused it
     */
    public Item sendRaw(Request<?> request) {
        return sendRaw(request, null);
    }

    /**
     * Sends a request and gives the payload of the response as the server sent
     * it, without reading it: a <em>Response Payload</em> item with its fields.
     * For a response the library would refuse to read
     * ({@link ErrorKind#INVALID_RESPONSE}), to see what a server that does not
     * follow KMIP answered. The request is checked and sent as always, and a
     * refusal of the server is an error as always. Nothing is taken out of the
     * payload or rewritten: {@link UnreadableAttributes#KEEP} does not set
     * attributes apart here, whether the call, the connection or its profile
     * says it; the settings of JSON and XML still say how the message is
     * written and read.
     *
     * @param request the request
     * @param call what it is sent with, or null
     * @return the payload
     * @throws KmipException if it could not be sent, or the server refused it
     */
    public Item sendRaw(Request<?> request, Call call) {
        return with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment out = marshal.pointer();
                MemorySegment error = marshal.pointer();
                int status = Native.kmip_send_raw(pointer(), request.operation(), request.write(marshal),
                    Call.write(marshal, call), out, error);
                KmipException.check(status, error);
                return Item.owned(out.get(ADDRESS, 0), "the payload");
            }
        });
    }

    /**
     * {@link #sendOperation(int, List, Call)} without a call.
     *
     * @param operation its number, of a vendor or of KMIP
     * @param payload the fields of its <em>Request Payload</em>, in order
     * @return the payload
     * @throws KmipException if it could not be sent, or the server refused it
     */
    public Item sendOperation(int operation, List<Item> payload) {
        return sendOperation(operation, payload, null);
    }

    /**
     * Asks for an operation by its number, with a payload the program writes
     * itself, and gives the payload of the response as the server sent it: a
     * <em>Response Payload</em> item with its fields. The operation is one of a
     * vendor, which KMIP does not define, or, from 1.5.0 on, one of KMIP: for a
     * field that its own request does not have.
     *
     * <p>It is a call as any other: the version, the credentials and the
     * header of the connection, with what {@code call} says, its errors, its
     * trace. The fields are sent as given: the library checks none of them. An
     * operation of KMIP is sent again ({@link ClientOptions#retry}), and its
     * answer compared with the object it named ({@link IdentifierCheck}), as
     * its own request is. The library cannot know what one of a vendor does,
     * so that is only sent again if nothing of it had been sent. A number of
     * neither, or an operation the version of the connection does not have,
     * fails with {@link ErrorKind#INVALID_REQUEST}, and nothing is sent. From
     * 1.4.0 on.
     *
     * @param operation its number: of a vendor, 0x80000000 to 0x8FFFFFFF, or of
     *     KMIP ({@link io.github.kmipkit.spec.Operation})
     * @param payload the fields of its <em>Request Payload</em>, in order
     * @param call what it is sent with, or null
     * @return the payload
     * @throws KmipException if it could not be sent, or the server refused it
     */
    public Item sendOperation(int operation, List<Item> payload, Call call) {
        return with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment out = marshal.pointer();
                MemorySegment error = marshal.pointer();
                int status = Native.kmip_send_operation(pointer(), operation,
                    VendorRequest.payload(marshal, payload), Call.write(marshal, call), out, error);
                KmipException.check(status, error);
                return Item.owned(out.get(ADDRESS, 0), "the payload");
            }
        });
    }

    /**
     * {@link #exchange(byte[], Call)} without a call.
     *
     * @param message the request message, in TTLV
     * @return the answer, in TTLV
     * @throws KmipException if it could not be sent, or nothing came back
     */
    public byte[] exchange(byte[] message) {
        return exchange(message, null);
    }

    /**
     * Sends a whole request message that the program encoded itself, through the
     * connection of the client, and gives the answer, whatever it says: to send
     * again a message that was kept, or to see what a server does with one that
     * is not valid. From 1.5.0 on.
     *
     * <p><strong>The credentials of the client are not added</strong>, nor
     * anything of its header: the message is sent as it is, and the library does
     * not check it. A refusal of the server is an answer as any other. A
     * connection in JSON or XML translates both. The limits of time and size of
     * the connection hold, a lost one is opened again, and the trace is told. The
     * message is never sent again once it may have reached the server. The request
     * hook is shown it, and lets it go or refuses it: with one that would add
     * fields it is not sent ({@link ErrorKind#REFUSED}).
     *
     * @param message the request message, in TTLV
     * @param call its time limit ({@link Call#exchangeTimeout}) and the settings
     *     of JSON and XML, or null; anything else it says is refused
     *     ({@link ErrorKind#INVALID_REQUEST}), and nothing is sent
     * @return the answer, in TTLV
     * @throws KmipException if it could not be sent, or nothing came back
     */
    public byte[] exchange(byte[] message, Call call) {
        Objects.requireNonNull(message, "message");
        return with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment answer = marshal.sized(Structs.KMIP_BUFFER);
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_client_exchange(pointer(), marshal.cBytes(message),
                    message.length, Call.write(marshal, call), answer, error), error);
                try {
                    return Read.buffer(answer);
                } finally {
                    Native.kmip_buffer_free(answer);
                }
            }
        });
    }

    /**
     * {@link #validateRequest(Request, Call)} without a call.
     *
     * @param request the request
     * @throws KmipException if it would be refused
     */
    public void validateRequest(Request<?> request) {
        validateRequest(request, null);
    }

    /**
     * Checks, without sending anything, everything about a request that needs
     * no server: that it can be written in the version of the connection,
     * that it uses nothing of a vendor the declared product does not have, and
     * that it fits in a message. Sending makes the same checks: calling this
     * first is never necessary.
     *
     * @param request the request
     * @param call what it would be sent with, or null
     * @throws KmipException if it would be refused
     */
    public void validateRequest(Request<?> request, Call call) {
        with(() -> {
            Sending.validate((marshal, error) -> Native.kmip_request_validate(
                pointer(), request.operation(), request.write(marshal), Call.write(marshal, call), error));
            return null;
        });
    }

    /**
     * {@link #previewRequest(Request, Call)} without a call.
     *
     * @param request the request
     * @return the message as text
     * @throws KmipException if it would be refused
     */
    public String previewRequest(Request<?> request) {
        return previewRequest(request, null);
    }

    /**
     * The whole message {@link #send(Request, Call)} would send, as readable
     * text without the values that may be secret, after the checks of
     * {@link #validateRequest}. Nothing is sent.
     *
     * @param request the request
     * @param call what it would be sent with, or null
     * @return the message as text
     * @throws KmipException if it would be refused
     */
    public String previewRequest(Request<?> request, Call call) {
        return with(() -> Sending.preview((marshal, text, error) -> Native.kmip_request_preview(
            pointer(), request.operation(), request.write(marshal), Call.write(marshal, call), text, error)));
    }

    /**
     * The version of KMIP the client speaks, also after it is closed.
     *
     * @return the version
     */
    public KmipVersion version() {
        return version;
    }

    /**
     * What TLS agreed on for the connection this client has open: the
     * version, the cipher suite and the key exchange group. Over HTTPS,
     * those of the last connection opened; with a connection for each
     * request, those of the last one closed after its request.
     *
     * @return the details; empty when no connection is open (after a
     *     failure, until the next request opens another)
     */
    public java.util.Optional<TlsDetails> tlsDetails() {
        return with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment version = marshal.pointer();
                MemorySegment suite = marshal.pointer();
                MemorySegment group = marshal.pointer();
                Native.kmip_client_copy_tls_details(pointer(), version, suite, group);
                return TlsDetails.of(version.get(ADDRESS, 0), suite.get(ADDRESS, 0), group.get(ADDRESS, 0));
            }
        });
    }

    /**
     * Asks the server what it is (<em>Query</em> with <em>Query Server
     * Information</em>) and which profile there is for it, built in or
     * loaded. Only a suggestion: the connection goes on exactly as it was,
     * with no setting changed, and the program decides whether to connect
     * again with the profile ({@link ClientOptions#profile}). No connection
     * ever asks this by itself.
     *
     * <pre>{@code
     * Profile.Detected detected = client.detectProfile();
     * System.out.println(detected); // the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0
     * }</pre>
     *
     * @return what the server says it is, and the profiles for it
     * @throws KmipException if the server refuses <em>Query</em>, or its
     *     answer cannot be read: the error of that call
     */
    public Profile.Detected detectProfile() {
        return with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment detected = marshal.pointer();
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_profile_detect(pointer(), detected, error), error);
                return Profile.Detected.take(detected);
            }
        });
    }

    /**
     * Whether the server is ready for post-quantum cryptography: what it says in
     * <em>Query</em>, and what TLS agreed on for this connection. What the server does
     * not say is not known, and the answer says so. Rust:
     * {@code client.post_quantum_readiness()}. From 2.0.0 on.
     *
     * @return what is known
     * @throws KmipException if the server refuses <em>Query</em>
     */
    public PostQuantumReadiness postQuantumReadiness() {
        return with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment readiness = marshal.pointer();
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_post_quantum_readiness(pointer(), readiness, error), error);
                return PostQuantumReadiness.take(readiness);
            }
        });
    }

    /**
     * Adds a credential sent with every request from now on: a
     * <em>Credential</em> structure. For one the program has from the start,
     * {@link ClientOptions#credential(Item)}; this is for one it gets later,
     * such as the ticket of a <em>Login</em>.
     *
     * @param credential the <em>Credential</em> item
     * @throws KmipException if it is not one
     */
    public void addCredential(Item credential) {
        with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_client_add_credential(
                    pointer(), marshal.cItem(credential), error), error);
            }
            return null;
        });
    }

    /**
     * {@link #addCredential(Item)}, with a structure by its fields too. From 2.0.0 on.
     *
     * @param credential the item, or the structure
     */
    public void addCredential(ItemSource credential) {
        addCredential(Starts.item(credential));
    }

    /**
     * Stops sending a credential added with {@link #addCredential} or given
     * in the options: every one equal to {@code credential} is removed. For
     * the ticket of a <em>Login</em> after <em>Logout</em>, or a credential
     * that changed.
     *
     * @param credential the <em>Credential</em> item
     * @return whether there was one
     * @throws KmipException if it is not one
     */
    public boolean removeCredential(Item credential) {
        return with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment removed = marshal.allocate(java.lang.foreign.ValueLayout.JAVA_BOOLEAN);
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_client_remove_credential(
                    pointer(), marshal.cItem(credential), removed, error), error);
                return removed.get(java.lang.foreign.ValueLayout.JAVA_BOOLEAN, 0);
            }
        });
    }

    /**
     * {@link #removeCredential(Item)}, with a structure by its fields too. From 2.0.0 on.
     *
     * @param credential the item, or the structure
     * @return whether there was one
     */
    public boolean removeCredential(ItemSource credential) {
        return removeCredential(Starts.item(credential));
    }

    /**
     * Tells the client one more product the server is, as
     * {@link ClientOptions#vendor} does from the start: a request that uses
     * something the product's version does not have fails without being
     * sent, and from now on every exchange writes and reads the product's
     * names in JSON and XML (its tags, enumerations...) as that product does.
     *
     * @param vendor the product
     * @throws KmipException if the library does not know it
     */
    public void addVendor(Vendor vendor) {
        with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_client_add_vendor(pointer(), vendor.write(marshal), error), error);
            }
            return null;
        });
    }

    /**
     * Changes the settings of the connection from now on: what
     * {@code settings} says over what the client had (its options, their
     * profile, and what it was told since); what it does not say stays as it
     * was. A {@link Call} or a {@link Batch} still comes before them.
     *
     * <p>It takes the client's turn like any call: if another thread is in a
     * call on this client, it waits for it to end, and the settings apply to
     * the calls that start after. On a client lent by a {@link Pool} they
     * last until {@link #close} gives it back: the pool lends the connection
     * again with its own options. A {@link Pool} has no settings to change
     * once made, since its threads share them: a request that needs others
     * says so with a {@link Call}. An {@link AsyncPool} has
     * {@link AsyncPool#setSettings}.
     *
     * @param settings what changes
     * @throws KmipException if a value is not one the library knows
     */
    public void setSettings(Settings settings) {
        Objects.requireNonNull(settings, "settings");
        with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_client_set_settings(pointer(), settings.write(marshal), error), error);
            }
            return null;
        });
    }

    /**
     * The settings of the connection: what it was told (its options and
     * {@link #setSettings}) and, where it was told nothing, what its profile
     * says. A setting null in the result is the standard's.
     *
     * @return the settings
     */
    public Settings settings() {
        return with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment settings = Settings.empty(marshal);
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_client_settings(pointer(), settings, error), error);
                return Settings.read(settings);
            }
        });
    }

    /**
     * Sets the function told what the client does from now on.
     *
     * @param trace the function, or null for none
     */
    public void setTrace(Consumer<Event> trace) {
        with(() -> {
            Upcalls.Given given = new Upcalls.Given(trace);
            try (Marshal marshal = new Marshal()) {
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_client_set_trace(pointer(),
                    trace == null ? MemorySegment.NULL : Upcalls.Trace.FUNCTION, given.user(), error), error);
            } catch (Throwable failure) {
                given.release();
                throw failure;
            }
            this.trace.release();
            this.trace = given;
            holder.traceUser = given.user();
            return null;
        });
    }

    /**
     * Sets the function asked about every request message from now on
     * ({@link ClientOptions#requestHook}). A client lent by a pool gets the
     * pool's back when it is closed.
     *
     * @param hook the function, or null to stop asking: every request is then
     *     sent as the program wrote it
     */
    public void setRequestHook(RequestHook hook) {
        with(() -> {
            Upcalls.Given given = new Upcalls.Given(hook);
            try (Marshal marshal = new Marshal()) {
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_client_set_request_hook(pointer(),
                    hook == null ? MemorySegment.NULL : Upcalls.RequestHooks.FUNCTION, given.user(), error), error);
            } catch (Throwable failure) {
                given.release();
                throw failure;
            }
            this.hook.release();
            this.hook = given;
            holder.hookUser = given.user();
            return null;
        });
    }

    /**
     * Revokes the object {@code id} if it is Active, then destroys it: what a
     * program does to take an object out of use whatever state it is in. A
     * convenience of this library over three standard operations, not an
     * operation of KMIP: {@link RetireCall} says which requests it sends.
     * Rust: {@code client.retire(id, reason)}.
     *
     * <pre>{@code
     * client.retire(key, Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION)).send();
     * }</pre>
     *
     * @param id the object, as the server named it
     * @param reason a <em>Revocation Reason</em> ({@link Structures#revocationReason(int)})
     * @return the call, sent by {@link RetireCall#send()}
     */
    public RetireCall<DestroyResponse> retire(String id, Item reason) {
        return retire(Id.of(id), reason);
    }

    /**
     * {@link #retire(String, Item)}, with a structure by its fields too. From 2.0.0 on.
     *
     * @param id the identifier of the object
     * @param reason the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    public RetireCall<DestroyResponse> retire(String id, ItemSource reason) {
        return retire(id, Starts.item(reason));
    }

    /**
     * {@link #retire(String, Item)} with an {@link Id}: in KMIP 3.0, also a
     * <em>Reference</em> or a <em>Name</em>. Rust: {@code client.retire(id, reason)}.
     *
     * @param id the object; a place in a batch ({@link Id#placeholder(int)},
     *     {@link Id#index(int)}) names nothing here, and the call fails with
     *     {@link ErrorKind#INVALID_REQUEST}
     * @param reason a <em>Revocation Reason</em>
     * @return the call
     */
    public RetireCall<DestroyResponse> retire(Id id, Item reason) {
        return new RetireCall<>(this::sendRetire, id, reason);
    }

    /**
     * {@link #retire(Id, Item)}, with a structure by its fields too. From 2.0.0 on.
     *
     * @param id the identifier of the object
     * @param reason the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    public RetireCall<DestroyResponse> retire(Id id, ItemSource reason) {
        return retire(id, Starts.item(reason));
    }

    /** What {@link RetireCall#send()} does on this client. */
    private DestroyResponse sendRetire(Id id, Item reason, int state) {
        DestroyRequest destroy = new DestroyRequest();
        return with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment response = marshal.sized(destroy.responseLayout());
                MemorySegment error = marshal.pointer();
                int status = Native.kmip_retire(pointer(), marshal.cId(id, "id"),
                    marshal.cItem(reason), state, response, error);
                try {
                    KmipException.check(status, error);
                    return destroy.read(response);
                } finally {
                    // Accepts a structure the call did not fill.
                    Native.kmip_response_free(response);
                }
            }
        });
    }

    /**
     * Says what {@link #purge(PurgePlan)} would do to the object, and changes
     * nothing: it reads who the server is, what it does and what the object is.
     * Rust: {@code client.plan_purge(id, None)}.
     *
     * <pre>{@code
     * PurgePlan plan = client.planPurge(key);
     * System.out.println(plan.text());
     * if (yes) {
     *     Purged purged = client.purge(plan);
     * }
     * }</pre>
     *
     * @param id the object, as the server named it
     * @return the plan
     * @throws KmipException as {@link #planPurge(Id, Item, Call)} says
     */
    public PurgePlan planPurge(String id) {
        return planPurge(Id.of(id), null, null);
    }

    /**
     * {@link #planPurge(String)}, with why and with what each request is sent.
     *
     * <p>The steps depend on the <em>State</em>: <em>Deactivate</em> if it is
     * <em>Active</em>, or <em>Revoke</em> if {@code reason} is a compromise;
     * <em>Destroy</em>, unless it is destroyed already; and <em>Obliterate</em>. The
     * reason is sent only with the first.
     *
     * <p>KMIP 3.0 only: before it there is no <em>Obliterate</em>, and it is
     * {@link ErrorKind#INVALID_REQUEST} with nothing sent; so is a server that does not
     * list one of the steps in its <em>Query</em>. A type, a state, a date or a name
     * that the server does not say, or that cannot be read, is
     * {@link ErrorKind#INVALID_RESPONSE}. From 2.0.0 on.
     *
     * @param id the object
     * @param reason a <em>Revocation Reason</em> ({@link Structures#revocationReason(int)}),
     *     or null
     * @param call settings, a time limit and fields of the header for each request,
     *     or null
     * @return the plan
     * @throws KmipException if it could not be made
     */
    public PurgePlan planPurge(Id id, Item reason, Call call) {
        Objects.requireNonNull(id, "id");
        return filled(Structs.KMIP_PURGE_PLAN, PurgePlan::read, (marshal, plan, error) ->
            Native.kmip_plan_purge(pointer(), marshal.cId(id, "id"), marshal.cItem(reason),
                Call.write(marshal, call), plan, error));
    }

    /**
     * Destroys the object of {@code plan} and has the server erase all trace of it,
     * <strong>for ever</strong>. Rust: {@code client.purge(&plan)}.
     *
     * @param plan what {@link #planPurge(String)} gave
     * @return what was done
     * @throws KmipException as {@link #purge(PurgePlan, Call)} says
     */
    public Purged purge(PurgePlan plan) {
        return purge(plan, null);
    }

    /**
     * Destroys the object of {@code plan} and has the server erase all trace of it,
     * <strong>for ever</strong>: the steps of the plan, all of them and no other.
     *
     * <p>Before the first it reads again who the server is and what the object is. If
     * anything is not as in the plan (another server or version, another state, a name
     * that it did not have, no such object), it is {@link ErrorKind#PLAN_CHANGED}, and
     * nothing was touched. Every step is sent once. If one is refused or has no answer
     * no other is sent, and the error has {@link ErrorValues#interrupted()}, with what
     * was done and whether it is sure. After either, make another plan.
     *
     * <p><strong>KMIP has no request that compares and destroys.</strong> Between the
     * last reading and <em>Destroy</em> there is a moment in which another program can
     * begin to use the object, or give it a name, and it is destroyed all the same; or
     * put another in its place with the same identifier, and then that one is. While a
     * purge runs, nobody else should change the object.
     *
     * <p><strong>What only the object opens is lost</strong>: data, and every key that was
     * wrapped with it, which KMIP does not list. The audit log and the backups of the
     * server stay, and so do the links of other objects to it, the keys derived from it and the copies given out or wrapped.
     * From 2.0.0 on.
     *
     * @param plan what {@link #planPurge(String)} gave
     * @param call settings, a time limit and fields of the header for each request,
     *     or null
     * @return what was done
     * @throws KmipException if nothing was touched, or if it stopped
     */
    public Purged purge(PurgePlan plan, Call call) {
        Objects.requireNonNull(plan, "plan");
        return filled(Structs.KMIP_PURGED, Purged::read, (marshal, purged, error) ->
            Native.kmip_purge(pointer(), plan.write(marshal), Call.write(marshal, call), purged, error));
    }

    @FunctionalInterface
    private interface Filling {
        int send(Marshal marshal, MemorySegment answer, MemorySegment error);
    }

    /**
     * Replaces a key with a new one of the same kind, which takes its name.
     * {@link Client#rotateKey(Id, Call)} says how. Rust: {@code client.rotate_key(key)}.
     * From 2.0.0 on.
     *
     * @param key the key; of a pair, the private one
     * @return both keys
     * @throws KmipException as {@link Client#rotateKey(Id, Call)} says
     */
    public RotatedKey rotateKey(String key) {
        return rotateKey(Id.of(key), null);
    }

    /**
     * Replaces a key with a new one of the same kind, which takes its name.
     * {@link Client#rotateKey(Id, Call)} says how. Rust: {@code client.rotate_key(key)}.
     * From 2.0.0 on.
     *
     * @param key the key; of a pair, the private one, or its {@link Id#name name}
     * @return both keys
     * @throws KmipException as {@link Client#rotateKey(Id, Call)} says
     */
    public RotatedKey rotateKey(Id key) {
        return rotateKey(key, null);
    }

    /**
     * Replaces a key with a new one of the same kind, which takes its name: a symmetric key
     * with <em>Re-key</em>, and a pair, by its private key, with <em>Re-key Key Pair</em>.
     * Rust: {@code client.rotate_key(key)}. From 2.0.0 on.
     *
     * <pre>{@code
     * RotatedKey rotated = client.rotateKey(Id.name("payments"));
     * rotated.problems().forEach(problem -> System.err.println(problem.message()));
     * }</pre>
     *
     * <p>With an {@link Id#name} the library looks for the one <em>Active</em> key with that
     * name, in every version of KMIP, and it is an error if there is none or more than one.
     *
     * <p>Before anything changes it reads the key. It is {@link ErrorKind#REFUSED}, and nothing
     * was done, if it is not <em>Active</em>; if it was replaced already, and then the error
     * says by which key; if it is neither a symmetric key nor the private key of a pair; or if
     * the new key could not protect data, since <em>Re-key</em> gives it the <em>Protect Stop
     * Date</em> and the <em>Deactivation Date</em> of the old one. What the server does not say
     * and has to be known is {@link ErrorKind#INVALID_RESPONSE}.
     *
     * <p><strong>Once the new key is made it does not fail</strong>: what goes wrong then is
     * in {@link RotatedKey#problems()}. Look at them: with {@link KeyProblemKind#NAME_NOT_MOVED},
     * say, the new key is not the one that the name leads to. The new key is activated if the
     * server did not, but not if its algorithm, its length or its usage are others.
     *
     * <p><strong>The old key stays</strong> as the server leaves it, neither revoked nor
     * destroyed: what was encrypted with it needs it. Keep with the data the identifier of the
     * key that encrypted it, which <em>Encrypt</em> answers with: the name leads to another key
     * now.
     *
     * <p>The <em>Re-key</em> is sent once, on the connection on which the key was read. If it
     * has no clear answer, the error has {@link ErrorValues#interrupted()}, and its text says
     * how to know whether there is a new key. Rotate a key from one place: two programs that do
     * it at once may replace it twice. This looks at no policy.
     *
     * @param key the key, or its name; of a pair, the private one
     * @param call settings, a time limit and fields of the header for each request,
     *     or null
     * @return both keys
     * @throws KmipException if there is no new key, or if it is not known whether there is
     */
    public RotatedKey rotateKey(Id key, Call call) {
        Objects.requireNonNull(key, "key");
        return filled(Structs.KMIP_ROTATED_KEY, RotatedKey::read, (marshal, rotated, error) ->
            Native.kmip_rotate_key(pointer(), marshal.cId(key, "key"), Call.write(marshal, call), rotated, error));
    }

    /** What {@code filling} fills, a structure that {@code read} reads. */
    private <T> T filled(StructLayout layout, Function<MemorySegment, T> read, Filling filling) {
        return with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment answer = marshal.sized(layout);
                MemorySegment error = marshal.pointer();
                int status = filling.send(marshal, answer, error);
                try {
                    KmipException.check(status, error);
                    return read.apply(answer);
                } finally {
                    // Accepts a structure the call did not fill.
                    Native.kmip_response_free(answer);
                }
            }
        });
    }

    /**
     * An AES key that the holder of the private key of {@code publicKey} can make too:
     * {@link SharedKeyCall} says what it does, and that it does not say who the other side
     * is. KMIP 3.0. From 2.0.0 on. Rust:
     * {@code client.encapsulate_aes_key(id, bits, information)}.
     *
     * @param publicKey the ML-KEM public key of the other side, in this server
     * @param bits how long the key is: 128, 192 or 256
     * @param information what the key is for: not empty, and the same on both sides
     * @return the call, sent by {@link SharedKeyCall#send()}
     */
    public SharedKeyCall<SharedKey> encapsulateAesKey(String publicKey, int bits, byte[] information) {
        return encapsulateAesKey(Id.of(publicKey), bits, information);
    }

    /**
     * An AES key that the holder of the private key of {@code publicKey} can make too:
     * {@link SharedKeyCall} says what it does, and that it does not say who the other side
     * is. KMIP 3.0. From 2.0.0 on. Rust:
     * {@code client.encapsulate_aes_key(id, bits, information)}.
     *
     * @param publicKey the ML-KEM public key of the other side, in this server
     * @param bits how long the key is: 128, 192 or 256
     * @param information what the key is for: not empty, and the same on both sides
     * @return the call, sent by {@link SharedKeyCall#send()}
     */
    public SharedKeyCall<SharedKey> encapsulateAesKey(Id publicKey, int bits, byte[] information) {
        return new SharedKeyCall<>(this::sendShared, publicKey, null, bits, information);
    }

    /**
     * The AES key of who sent {@code encapsulated}, with an ML-KEM private key of the
     * server: {@link SharedKeyCall} says what it does. KMIP 3.0. From 2.0.0 on. Rust:
     * {@code client.decapsulate_aes_key(id, encapsulated, bits, information)}.
     *
     * @param privateKey the ML-KEM private key
     * @param encapsulated what the other side sent
     * @param bits how long the key is, as the other side said it
     * @param information what the key is for, as the other side said it
     * @return the call, sent by {@link SharedKeyCall#send()}
     */
    public SharedKeyCall<SharedKey> decapsulateAesKey(String privateKey, byte[] encapsulated, int bits,
                                                byte[] information) {
        return decapsulateAesKey(Id.of(privateKey), encapsulated, bits, information);
    }

    /**
     * The AES key of who sent {@code encapsulated}, with an ML-KEM private key of the
     * server: {@link SharedKeyCall} says what it does. KMIP 3.0. From 2.0.0 on. Rust:
     * {@code client.decapsulate_aes_key(id, encapsulated, bits, information)}.
     *
     * @param privateKey the ML-KEM private key
     * @param encapsulated what the other side sent
     * @param bits how long the key is, as the other side said it
     * @param information what the key is for, as the other side said it
     * @return the call, sent by {@link SharedKeyCall#send()}
     */
    public SharedKeyCall<SharedKey> decapsulateAesKey(Id privateKey, byte[] encapsulated, int bits,
                                                byte[] information) {
        return new SharedKeyCall<>(this::sendShared, privateKey,
            Objects.requireNonNull(encapsulated, "encapsulated").clone(), bits, information);
    }

    private SharedKey sendShared(SharedKeyCall<SharedKey> call) {
        return filled(Structs.KMIP_SHARED_KEY, SharedKey::read,
            (marshal, shared, error) -> call.blocking(pointer(), marshal, shared, error));
    }

    /**
     * Waits for the answer of a request that the server performs asynchronously:
     * {@code value} is {@link KmipException#correlationValue()} of an error of the
     * kind {@link ErrorKind#PENDING}. {@link WaitCall} says how it waits and what
     * its errors are. Rust: {@code client.wait_for(value, up_to)}.
     *
     * <pre>{@code
     * PollResponse polled = client.waitFor(pending.correlationValue(), Duration.ofMinutes(1)).send();
     * }</pre>
     *
     * @param value the <em>Asynchronous Correlation Value</em>
     * @param upTo how long all of it may take: opening a connection, each
     *     <em>Poll</em> and the pauses; zero is one <em>Poll</em>, null no limit, and
     *     a negative a time that has ended: {@link ErrorKind#PENDING}, and nothing is sent
     * @return the call, sent by {@link WaitCall#send()}
     */
    public WaitCall<PollResponse> waitFor(byte[] value, Duration upTo) {
        return new WaitCall<>(wait -> with(() -> wait.blocking(
            (bytes, length, how, call, polled, error) ->
                Native.kmip_wait_for(pointer(), bytes, length, how, call, polled, error),
            () -> false)), value, upTo);
    }

    // --- Data in parts --------------------------------------------------------

    /**
     * {@link #encryptParts(EncryptRequest, Call)} without a call.
     *
     * @param request the request
     * @return the parts, to close when done
     */
    public EncryptParts encryptParts(EncryptRequest request) {
        return encryptParts(request, null);
    }

    /**
     * <em>Encrypt</em> of data that is given in parts, for what is not whole in
     * memory. The data of {@code request}, if it has any, is the first. The
     * parameters have to say the <em>Block Cipher Mode</em>, and the <em>Tag
     * Length</em> of GCM; and the request the IV, unless they ask the server for a
     * random one.
     * Rust: {@code client.encrypt(id, data).in_parts()}. From 2.0.0 on.
     *
     * @param request the request
     * @param call what each part is sent with, or null for nothing more
     * @return the parts, to close when done
     * @throws KmipException if the data cannot go in parts: nothing is sent
     */
    public EncryptParts encryptParts(EncryptRequest request, Call call) {
        return new EncryptParts(this, request, call);
    }

    /**
     * {@link #decryptParts(DecryptRequest, Call)} without a call.
     *
     * @param request the request
     * @return the parts, to close when done
     */
    public DecryptParts decryptParts(DecryptRequest request) {
        return decryptParts(request, null);
    }

    /**
     * <em>Decrypt</em> of data that is given in parts, for what is not whole in
     * memory. The data of {@code request}, if it has any, is the first. Nothing
     * says that the plaintext is right until {@code finish}: see {@link Unverified}.
     * Rust: {@code client.decrypt(id, data).in_parts()}. From 2.0.0 on.
     *
     * @param request the request
     * @param call what each part is sent with, or null for nothing more
     * @return the parts, to close when done
     * @throws KmipException if the data cannot go in parts: nothing is sent
     */
    public DecryptParts decryptParts(DecryptRequest request, Call call) {
        return new DecryptParts(this, request, call);
    }

    /**
     * {@link #signParts(SignRequest, Call)} without a call.
     *
     * @param request the request
     * @return the parts, to close when done
     */
    public Parts<SignResponse> signParts(SignRequest request) {
        return signParts(request, null);
    }

    /**
     * <em>Sign</em> of data that is given in parts, for what is not whole in
     * memory. The data of {@code request}, if it has any, is the first.
     * Rust: {@code client.sign(id, data).in_parts()}. From 2.0.0 on.
     *
     * @param request the request
     * @param call what each part is sent with, or null for nothing more
     * @return the parts, to close when done
     * @throws KmipException if the data cannot go in parts: nothing is sent
     */
    public Parts<SignResponse> signParts(SignRequest request, Call call) {
        return new Parts<>(this, request, call);
    }

    /**
     * {@link #signatureVerifyParts(SignatureVerifyRequest, Call)} without a call.
     *
     * @param request the request
     * @return the parts, to close when done
     */
    public Parts<SignatureVerifyResponse> signatureVerifyParts(SignatureVerifyRequest request) {
        return signatureVerifyParts(request, null);
    }

    /**
     * <em>Signature Verify</em> of data that is given in parts, for what is not whole in
     * memory. The data of {@code request}, if it has any, is the first.
     * Rust: {@code client.signature_verify(id, data, signature).in_parts()}. From 2.0.0 on.
     *
     * @param request the request
     * @param call what each part is sent with, or null for nothing more
     * @return the parts, to close when done
     * @throws KmipException if the data cannot go in parts: nothing is sent
     */
    public Parts<SignatureVerifyResponse> signatureVerifyParts(SignatureVerifyRequest request, Call call) {
        return new Parts<>(this, request, call);
    }

    /**
     * {@link #macParts(MacRequest, Call)} without a call.
     *
     * @param request the request
     * @return the parts, to close when done
     */
    public Parts<MacResponse> macParts(MacRequest request) {
        return macParts(request, null);
    }

    /**
     * <em>MAC</em> of data that is given in parts, for what is not whole in
     * memory. The data of {@code request}, if it has any, is the first.
     * Rust: {@code client.mac(id, data).in_parts()}. From 2.0.0 on.
     *
     * @param request the request
     * @param call what each part is sent with, or null for nothing more
     * @return the parts, to close when done
     * @throws KmipException if the data cannot go in parts: nothing is sent
     */
    public Parts<MacResponse> macParts(MacRequest request, Call call) {
        return new Parts<>(this, request, call);
    }

    /**
     * {@link #macVerifyParts(MacVerifyRequest, Call)} without a call.
     *
     * @param request the request
     * @return the parts, to close when done
     */
    public Parts<MacVerifyResponse> macVerifyParts(MacVerifyRequest request) {
        return macVerifyParts(request, null);
    }

    /**
     * <em>MAC Verify</em> of data that is given in parts, for what is not whole in
     * memory. The data of {@code request}, if it has any, is the first.
     * Rust: {@code client.mac_verify(id, data, mac).in_parts()}. From 2.0.0 on.
     *
     * @param request the request
     * @param call what each part is sent with, or null for nothing more
     * @return the parts, to close when done
     * @throws KmipException if the data cannot go in parts: nothing is sent
     */
    public Parts<MacVerifyResponse> macVerifyParts(MacVerifyRequest request, Call call) {
        return new Parts<>(this, request, call);
    }

    /**
     * {@link #hashParts(HashRequest, Call)} without a call.
     *
     * @param request the request
     * @return the parts, to close when done
     */
    public Parts<HashResponse> hashParts(HashRequest request) {
        return hashParts(request, null);
    }

    /**
     * <em>Hash</em> of data that is given in parts, for what is not whole in
     * memory. The data of {@code request}, if it has any, is the first.
     * Rust: {@code client.hash(parameters, data).in_parts()}. From 2.0.0 on.
     *
     * @param request the request
     * @param call what each part is sent with, or null for nothing more
     * @return the parts, to close when done
     * @throws KmipException if the data cannot go in parts: nothing is sent
     */
    public Parts<HashResponse> hashParts(HashRequest request, Call call) {
        return new Parts<>(this, request, call);
    }

    /**
     * An empty batch for this client: several operations in one message.
     *
     * @return the batch, to close when done
     */
    public Batch batch() {
        return with(() -> new Batch(Native.kmip_batch_new(pointer()), this, null));
    }

    /**
     * Exchanges roles with the server (<em>Set Endpoint Role</em>) and answers
     * what it sends over this same connection with {@code handler}, until it
     * closes the connection or gives the roles back.
     *
     * @param handler what to answer
     * @return how it ended
     * @throws KmipException if it could not serve
     */
    public ServeEnd serve(Handler handler) {
        return with(() -> handler.serve((structure, how, error) ->
            Native.kmip_client_serve(pointer(), structure, how, error)));
    }

    /**
     * The key (or secret) of an object of a response as bytes: what is inside
     * the <em>Key Material</em> of a Symmetric Key, a Secret Data, a key in
     * PKCS #8... as long as it is not wrapped.
     *
     * @param object the object ({@link GetResponse#object()})
     * @return a copy of the bytes
     * @throws KmipException if the object has no such bytes
     */
    public byte[] keyBytes(Item object) {
        return Kmip.objectKeyBytes(object, version());
    }

    /**
     * The identifier of an object inside a structure built by hand, in the
     * type the version of this client gives it
     * ({@link Item#uniqueIdentifier(int, String, KmipVersion)}).
     *
     * @param tag its tag
     * @param text the identifier
     * @return the item
     */
    public Item uniqueIdentifier(int tag, String text) {
        return Item.uniqueIdentifier(tag, text, version());
    }

    /**
     * Whether it is closed.
     *
     * @return whether it is closed
     */
    public boolean isClosed() {
        return handle.isClosed();
    }

    /**
     * Closes the connection, or gives it back to its pool. Waits for a call
     * another thread is making with it. Closing twice does nothing.
     *
     * @throws IllegalStateException if called from a function the library
     *     calls during a call of this client (its trace, its transport, a
     *     handler it serves with)
     */
    @Override
    public void close() {
        refuseReentry();
        lock.lock();
        try {
            handle.close();
        } finally {
            lock.unlock();
            // Until here its trace is called.
            Reference.reachabilityFence(this);
        }
        if (pool != null) {
            pool.returned(this);
        }
    }

    @Override
    public String toString() {
        if (handle.isClosed()) {
            return "Client[closed]";
        }
        return inCall() ? "Client[in a call]" : "Client[" + version + "]";
    }
}
