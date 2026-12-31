package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.types.MessageExtension;
import java.lang.foreign.MemorySegment;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.UnaryOperator;

/**
 * What a client answers when the server sends it requests
 * ({@code kmip_handler} in C): after {@link Client#serve}, on a
 * {@link Connection} a server opened, or message by message with
 * {@link Kmip#respond}.
 *
 * <pre>{@code
 * Handler handler = new Handler()
 *     .onPut(put -> store(put.uniqueIdentifier(), put.object()))
 *     .onNotify(notify -> System.out.println(notify.uniqueIdentifier()));
 * }</pre>
 *
 * <p>A function that returns accepts the request; one that throws a
 * {@link KmipRefusal} refuses it with its reason and message, and one that
 * throws anything else refuses it as a General Failure with a fixed message
 * (what was thrown may say more than the server should know: it is logged
 * instead, at {@code ERROR} on the {@link System.Logger} {@code io.github.kmipkit}). What is not set is answered as the
 * library does without a handler: a Put or a Notify is refused as not
 * supported, a Query receives the library's answer. Set the functions before
 * serving; then the handler can serve several connections at once, with the
 * functions called from each.
 */
@SuppressWarnings("restricted")
public final class Handler {
    private static final long USER = Layouts.offset(Structs.KMIP_HANDLER, "user");
    private static final long ON_PUT = Layouts.offset(Structs.KMIP_HANDLER, "on_put");
    private static final long ON_NOTIFY = Layouts.offset(Structs.KMIP_HANDLER, "on_notify");
    private static final long ON_QUERY = Layouts.offset(Structs.KMIP_HANDLER, "on_query");
    private static final long ON_DISCOVER_VERSIONS =
        Layouts.offset(Structs.KMIP_HANDLER, "on_discover_versions");
    private static final long ON_SET_ENDPOINT_ROLE =
        Layouts.offset(Structs.KMIP_HANDLER, "on_set_endpoint_role");
    private static final long ON_MESSAGE = Layouts.offset(Structs.KMIP_HANDLER, "on_message");
    private static final long ON_MESSAGE_EXTENSIONS =
        Layouts.offset(Structs.KMIP_HANDLER, "on_message_extensions");

    /** What answers a Query. */
    @FunctionalInterface
    public interface OnQuery {
        /**
         * The answer to a Query.
         *
         * @param request what the server asks
         * @param version the version of KMIP of the message
         * @param answer what the library would answer
         * @return the answer: {@code answer}, or another
         */
        QueryResponse query(QueryRequest request, KmipVersion version, QueryResponse answer);
    }

    /** What answers a Discover Versions. From 2.0.0 on. */
    @FunctionalInterface
    public interface OnDiscoverVersions {
        /**
         * The answer to a Discover Versions.
         *
         * @param request the versions the server lists, if any
         * @param version the version of KMIP of the message
         * @param answer what the library would answer: its versions that the server lists, or all
         * @return the answer: {@code answer}, or another with fewer
         */
        DiscoverVersionsResponse discoverVersions(
            DiscoverVersionsRequest request, KmipVersion version, DiscoverVersionsResponse answer);
    }

    /** What answers a Set Endpoint Role. From 2.0.0 on. */
    @FunctionalInterface
    public interface OnSetEndpointRole {
        /**
         * The answer to a Set Endpoint Role.
         *
         * <p>The roles of the request and of the answer are of this end, not of the server: the end that
         * is {@code EndpointRole.CLIENT} sends the next request. A server that is done asks for
         * {@code CLIENT}. Answer it, as the library does, and the next request is yours
         * ({@link ServeEnd#ROLES_RESTORED}); throw a {@link KmipRefusal}, or answer {@code SERVER}, and it
         * is still the server's.
         *
         * @param request the role the server asks this program to take
         * @param version the version of KMIP of the message
         * @param answer what the library would answer: that role
         * @return the answer: {@code answer}, or another, whose role is that of this program from then on
         */
        SetEndpointRoleResponse setEndpointRole(
            SetEndpointRoleRequest request, KmipVersion version, SetEndpointRoleResponse answer);
    }

    /** What reads the Message Extensions of a request. */
    @FunctionalInterface
    public interface OnMessageExtensions {
        /**
         * Reads the Message Extensions of one request, or throws
         * {@link KmipRefusal}: with {@link ResultReason#UNKNOWN_MESSAGE_EXTENSION}
         * it does not understand one that is critical, or any of them.
         *
         * @param operation the operation of the request that carries them ({@link io.github.kmipkit.spec.Operation})
         * @param extensions what the vendors add, and whose it is, in their order
         * @param version the KMIP version of the message
         * @return the Message Extensions to put in the response; null is none
         */
        List<MessageExtension> extensions(int operation, List<MessageExtension> extensions, KmipVersion version);
    }

    private volatile Consumer<PutRequest> onPut;
    private volatile Consumer<NotifyRequest> onNotify;
    private volatile OnQuery onQuery;
    private volatile OnDiscoverVersions onDiscoverVersions;
    private volatile OnSetEndpointRole onSetEndpointRole;
    private volatile Consumer<KmipVersion> onMessage;
    private volatile OnMessageExtensions onMessageExtensions;

    /** A handler that sets nothing: the library's answers. */
    public Handler() {}

    /**
     * What to do with a <em>Put</em>: the server gives an object.
     *
     * @param onPut the function
     * @return this handler
     */
    public Handler onPut(Consumer<PutRequest> onPut) {
        this.onPut = onPut;
        return this;
    }

    /**
     * What to do with a <em>Notify</em>: the server tells of a change.
     *
     * @param onNotify the function
     * @return this handler
     */
    public Handler onNotify(Consumer<NotifyRequest> onNotify) {
        this.onNotify = onNotify;
        return this;
    }

    /**
     * What to answer to a <em>Query</em>: the server asks what the client
     * supports.
     *
     * @param onQuery the function
     * @return this handler
     */
    public Handler onQuery(OnQuery onQuery) {
        this.onQuery = onQuery;
        return this;
    }

    /**
     * What to answer to a <em>Discover Versions</em>: the server asks which
     * versions of KMIP the client speaks. From 2.0.0 on.
     *
     * @param onDiscoverVersions the function
     * @return this handler
     */
    public Handler onDiscoverVersions(OnDiscoverVersions onDiscoverVersions) {
        this.onDiscoverVersions = onDiscoverVersions;
        return this;
    }

    /**
     * What to answer to a <em>Set Endpoint Role</em>: the server asks
     * this program to take a role on the connection. From 2.0.0 on.
     *
     * @param onSetEndpointRole the function
     * @return this handler
     */
    public Handler onSetEndpointRole(OnSetEndpointRole onSetEndpointRole) {
        this.onSetEndpointRole = onSetEndpointRole;
        return this;
    }

    /**
     * What to do when a message arrives: told its version of KMIP before the
     * functions above are called for its requests, which receive what is
     * written in that version. What it throws is logged, at {@code ERROR},
     * and does not stop the serving.
     *
     * @param onMessage the function
     * @return this handler
     */
    public Handler onMessage(Consumer<KmipVersion> onMessage) {
        this.onMessage = onMessage;
        return this;
    }

    /**
     * What vendors add to a request, its Message Extensions: called for each
     * request that has any, with all of them, before any request of the
     * message is performed. A function that does not understand one that is
     * critical, or any of them, throws {@link KmipRefusal} with
     * {@link ResultReason#UNKNOWN_MESSAGE_EXTENSION}: they are ignored if none
     * is critical, and the whole message is refused if one is, as KMIP asks.
     * Any other refusal refuses the whole message, of which nothing is
     * performed. Without a function none is understood. From 1.5.0 on.
     *
     * @param onMessageExtensions the function, or null
     * @return this handler
     */
    public Handler onMessageExtensions(OnMessageExtensions onMessageExtensions) {
        this.onMessageExtensions = onMessageExtensions;
        return this;
    }

    /** A call of the library that serves with a {@code kmip_handler}: its status. */
    interface Serving {
        int call(MemorySegment handler, MemorySegment how, MemorySegment error);
    }

    /** Serves with this handler through {@code serving}: how it ended. */
    ServeEnd serve(Serving serving) {
        return with((marshal, handler) -> {
            MemorySegment how = marshal.allocate(JAVA_INT);
            MemorySegment error = marshal.pointer();
            KmipException.check(serving.call(handler, how, error), error);
            return ServeEnd.of(how.get(JAVA_INT, 0));
        });
    }

    /** Something done with this handler as a C structure. */
    interface Use<T> {
        T run(Marshal marshal, MemorySegment handler);
    }

    /** Refuses a library older than this package, which would leave the last functions without a word. */
    private static void knows(long size) {
        long known;
        try {
            known = Native.kmip_handler_size();
        } catch (UnsupportedOperationException absent) {
            known = 0;
        }
        if (known < size) {
            throw new IllegalStateException("this kmipkit_c does not know onDiscoverVersions nor onSetEndpointRole: "
                + "it is older than this package");
        }
    }

    /**
     * Runs {@code use} with the {@code kmip_handler} of this handler, valid
     * until it returns.
     */
    <T> T with(Use<T> use) {
        // The functions it has now: one changed while it serves is not used.
        Handler set = new Handler().onPut(onPut).onNotify(onNotify).onQuery(onQuery)
            .onDiscoverVersions(onDiscoverVersions).onSetEndpointRole(onSetEndpointRole)
            .onMessage(onMessage)
            .onMessageExtensions(onMessageExtensions);
        if (set.onDiscoverVersions != null || set.onSetEndpointRole != null) {
            knows(Structs.KMIP_HANDLER.byteSize());
        }
        Session session = new Session(set);
        MemorySegment user = Upcalls.register(session);
        try (Marshal marshal = new Marshal()) {
            MemorySegment handler = marshal.sized(Structs.KMIP_HANDLER);
            handler.set(ADDRESS, USER, user);
            handler.set(ADDRESS, ON_PUT, set.onPut == null ? MemorySegment.NULL : Upcalls.Handlers.PUT);
            handler.set(ADDRESS, ON_NOTIFY, set.onNotify == null ? MemorySegment.NULL : Upcalls.Handlers.NOTIFY);
            handler.set(ADDRESS, ON_QUERY, set.onQuery == null ? MemorySegment.NULL : Upcalls.Handlers.QUERY);
            handler.set(ADDRESS, ON_DISCOVER_VERSIONS,
                set.onDiscoverVersions == null ? MemorySegment.NULL : Upcalls.Handlers.DISCOVER_VERSIONS);
            handler.set(ADDRESS, ON_SET_ENDPOINT_ROLE,
                set.onSetEndpointRole == null ? MemorySegment.NULL : Upcalls.Handlers.SET_ENDPOINT_ROLE);
            handler.set(ADDRESS, ON_MESSAGE, set.onMessage == null ? MemorySegment.NULL : Upcalls.Handlers.MESSAGE);
            handler.set(ADDRESS, ON_MESSAGE_EXTENSIONS,
                set.onMessageExtensions == null ? MemorySegment.NULL : Upcalls.Handlers.MESSAGE_EXTENSIONS);
            return use.run(marshal, handler);
        } finally {
            Upcalls.unregister(user);
            session.release();
        }
    }

    /**
     * One use of the handler (a connection served, a message answered): what
     * the library calls, and the memory of the last answer to a Query, which
     * the library reads after the function returns.
     */
    static final class Session {
        private final Handler handler;
        private Marshal answered;

        Session(Handler handler) {
            this.handler = handler;
        }

        int put(MemorySegment request, MemorySegment refusal) {
            Consumer<PutRequest> function = handler.onPut;
            return answer(refusal, () ->
                function.accept(PutRequest.fromNative(request.reinterpret(PutRequest.LAYOUT.byteSize()))));
        }

        int notify(MemorySegment request, MemorySegment refusal) {
            Consumer<NotifyRequest> function = handler.onNotify;
            return answer(refusal, () ->
                function.accept(NotifyRequest.fromNative(request.reinterpret(NotifyRequest.LAYOUT.byteSize()))));
        }

        int query(MemorySegment request, int version, MemorySegment response, MemorySegment refusal) {
            OnQuery function = handler.onQuery;
            return asked(response.reinterpret(QueryResponse.LAYOUT.byteSize()), refusal, QueryResponse::read,
                library -> function.query(
                    QueryRequest.fromNative(request.reinterpret(QueryRequest.LAYOUT.byteSize())),
                    KmipVersion.of(version), library),
                QueryResponse::write);
        }

        int discoverVersions(MemorySegment request, int version, MemorySegment response, MemorySegment refusal) {
            OnDiscoverVersions function = handler.onDiscoverVersions;
            return asked(response.reinterpret(DiscoverVersionsResponse.LAYOUT.byteSize()), refusal,
                DiscoverVersionsResponse::read,
                library -> function.discoverVersions(
                    DiscoverVersionsRequest.fromNative(request.reinterpret(DiscoverVersionsRequest.LAYOUT.byteSize())),
                    KmipVersion.of(version), library),
                DiscoverVersionsResponse::write);
        }

        int setEndpointRole(MemorySegment request, int version, MemorySegment response, MemorySegment refusal) {
            OnSetEndpointRole function = handler.onSetEndpointRole;
            return asked(response.reinterpret(SetEndpointRoleResponse.LAYOUT.byteSize()), refusal,
                SetEndpointRoleResponse::read,
                library -> function.setEndpointRole(
                    SetEndpointRoleRequest.fromNative(request.reinterpret(SetEndpointRoleRequest.LAYOUT.byteSize())),
                    KmipVersion.of(version), library),
                SetEndpointRoleResponse::write);
        }

        /** What a function answers, which starts from the answer of the library in {@code structure}. */
        private <R> int asked(MemorySegment structure, MemorySegment refusal, Function<MemorySegment, R> read,
                              UnaryOperator<R> function, Write<R> write) {
            // The library has read the previous answer before asking again.
            release();
            return answer(refusal, () -> {
                R library = read.apply(structure);
                R given = function.apply(library);
                if (given != null && !given.equals(library)) {
                    answered = new Marshal();
                    write.write(given, answered, structure);
                }
            });
        }

        @FunctionalInterface
        private interface Write<R> {
            void write(R answer, Marshal memory, MemorySegment structure);
        }

        int extensions(int operation, MemorySegment extensions, int version, MemorySegment answers,
                       MemorySegment refusal) {
            OnMessageExtensions function = handler.onMessageExtensions;
            return answer(refusal, () -> {
                List<MessageExtension> given = function.extensions(operation,
                    Item.read(extensions).children().stream().map(MessageExtension::of).toList(),
                    KmipVersion.of(version));
                if (given != null) {
                    for (MessageExtension each : given) {
                        Native.kmip_item_add(answers, each.item().toNative());
                    }
                }
            });
        }

        void message(int version) {
            Consumer<KmipVersion> function = handler.onMessage;
            try {
                function.accept(KmipVersion.of(version));
            } catch (Throwable failure) {
                LOGGER.log(System.Logger.Level.ERROR, "onMessage failed", failure);
            }
        }

        void release() {
            if (answered != null) {
                answered.close();
                answered = null;
            }
        }
    }

    private static final System.Logger LOGGER = System.getLogger("io.github.kmipkit");

    /** What the server is told when a function fails with anything but a {@link KmipRefusal}. */
    static final String UNEXPECTED = "the client failed to handle the request";

    /** A request handled: 0, or the reason it was refused for. */
    private static int answer(MemorySegment refusal, Runnable body) {
        try {
            body.run();
            return 0;
        } catch (KmipRefusal refused) {
            setMessage(refusal, refused.getMessage());
            return refused.resultReason();
        } catch (Throwable failure) {
            // Nothing may escape into C: the server learns that it failed,
            // not why (the text may hold what only this side should see).
            LOGGER.log(System.Logger.Level.ERROR, "a handler failed; the request is refused", failure);
            setMessage(refusal, UNEXPECTED);
            return ResultReason.GENERAL_FAILURE;
        }
    }

    private static void setMessage(MemorySegment refusal, String message) {
        if (message == null) {
            return;
        }
        try (Marshal marshal = new Marshal()) {
            Native.kmip_refusal_set_message(refusal, marshal.cText(message));
        } catch (Throwable ignored) {
            // The refusal goes without its message.
        }
    }
}
