package io.github.kmipkit;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.ref.WeakReference;
import java.net.SocketTimeoutException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

/**
 * The functions of Java the library calls: one C function of each kind for
 * the whole program, made once, and the Java object each call is for, found
 * by the number the library passes back as its {@code user} argument.
 *
 * <p>Nothing thrown may cross back into C (it would end the program), so
 * every one of them catches everything.
 */
@SuppressWarnings("restricted")
final class Upcalls {
    private static final AtomicLong NEXT = new AtomicLong(1);
    private static final Map<Long, Object> TARGETS = new ConcurrentHashMap<>();

    private Upcalls() {}

    /** Gives {@code target} a number to pass to the library as {@code user}. */
    static MemorySegment register(Object target) {
        long id = NEXT.getAndIncrement();
        TARGETS.put(id, target);
        return MemorySegment.ofAddress(id);
    }

    /**
     * A trace or a request hook the library may call until it is released.
     * Only whoever has this keeps it alive, not the table: one that refers to
     * the client or the pool it was given to would keep it, and itself, for
     * ever. A cleaner must have {@link #user} alone.
     *
     * @param function the function, or null for none
     * @param user what the library is given
     */
    record Given(Object function, MemorySegment user) {
        Given(Object function) {
            this(function, function == null ? MemorySegment.NULL : register(new WeakReference<>(function)));
        }

        void release() {
            unregister(user);
        }
    }

    static void unregister(MemorySegment user) {
        TARGETS.remove(user.address());
    }

    static Object target(MemorySegment user) {
        Object target = TARGETS.get(user.address());
        return target instanceof WeakReference<?> weak ? weak.get() : target;
    }

    /** How many objects are registered now: for the tests. */
    static int registered() {
        return TARGETS.size();
    }

    /**
     * Whether freeing an asynchronous pool here could wait for this thread: it is
     * one the library started (the first function of Java on it is one the library
     * called, not the program's), or it is in the transport of a pool, whose close
     * and details the library also asks on the program's threads.
     */
    static boolean onLibraryThread() {
        List<String> classes = StackWalker.getInstance()
            .walk(frames -> frames.map(StackWalker.StackFrame::getClassName).toList());
        String first = classes.getLast();
        return first.startsWith(Upcalls.class.getName() + "$") || first.equals(Logs.class.getName())
            || classes.contains(Carrier.class.getName());
    }

    /** Runs a function the library called, with nothing escaping it. */
    static void guarded(Runnable body) {
        try {
            body.run();
        } catch (Throwable ignored) {
            // Nowhere to report it: C cannot receive a Java exception. The
            // functions that need to say something (a handler) catch theirs
            // before this.
        }
    }

    /**
     * The same for a function that returns a reason: a handler's, which
     * catches what its caller's code throws; what is left is a failure.
     */
    static int reason(java.util.function.IntSupplier body) {
        try {
            return body.getAsInt();
        } catch (Throwable failure) {
            return io.github.kmipkit.spec.ResultReason.GENERAL_FAILURE;
        }
    }

    private static MemorySegment stub(String name, FunctionDescriptor descriptor, Class<?> owner) {
        try {
            MethodHandle target = MethodHandles.lookup()
                .findStatic(owner, name, descriptor.toMethodType());
            return Library.upcall(target, descriptor);
        } catch (ReflectiveOperationException missing) {
            throw new IllegalStateException(missing);
        }
    }

    /** The trace function: {@link Event}s to a {@code Consumer<Event>}. */
    static final class Trace {
        static final MemorySegment FUNCTION = stub("call", Native.KMIP_TRACE_FUNCTION, Trace.class);

        private Trace() {}

        @SuppressWarnings("unchecked")
        static void call(MemorySegment user, MemorySegment event) {
            guarded(() -> {
                Object target = target(user);
                if (target instanceof java.util.function.Consumer<?> trace) {
                    try {
                        // The request of an asynchronous pool it is of: its trace runs as where it was made.
                        Made made = TARGETS.get(Event.request(event)) instanceof Pending request
                            ? request.made : Made.NOTHING;
                        made.run(() -> ((java.util.function.Consumer<Event>) trace).accept(Event.read(event)));
                    } catch (Throwable failure) {
                        System.getLogger(Logs.LOGGER)
                            .log(System.Logger.Level.ERROR, "a trace failed; the call goes on", failure);
                    }
                }
            });
        }
    }

    /**
     * The request hook: a {@link RequestHook} asked about each request
     * message. What it throws, or a null it returns, refuses the request.
     */
    static final class RequestHooks {
        static final MemorySegment FUNCTION = stub("call", Native.KMIP_REQUEST_HOOK, RequestHooks.class);

        private RequestHooks() {}

        static void call(MemorySegment user, MemorySegment message, long length, MemorySegment verdict) {
            guarded(() -> {
                String refused = null;
                Throwable failed = null;
                try {
                    RequestHook hook = (RequestHook) target(user);
                    byte[] bytes = message.reinterpret(length).toArray(java.lang.foreign.ValueLayout.JAVA_BYTE);
                    Verdict said;
                    try {
                        said = hook.check(Item.decode(Encoding.TTLV, bytes));
                    } finally {
                        java.util.Arrays.fill(bytes, (byte) 0);
                    }
                    switch (said) {
                        case Verdict.Send send -> {
                            return;
                        }
                        case Verdict.Refuse refuse -> refused = refuse.reason();
                        case Verdict.Fill fill -> {
                            byte[] filled = fill.message().encode(Encoding.TTLV);
                            try (Marshal marshal = new Marshal()) {
                                MemorySegment error = marshal.pointer();
                                KmipException.check(Native.kmip_verdict_fill(verdict, marshal.cBytes(filled),
                                    filled.length, error), error);
                            } finally {
                                java.util.Arrays.fill(filled, (byte) 0);
                            }
                            return;
                        }
                        case null -> refused = "the request hook returned null, not a Verdict";
                    }
                } catch (Throwable failure) {
                    failed = failure;
                }
                try (Marshal marshal = new Marshal()) {
                    if (failed != null) {
                        refused = "the request hook failed: "
                            + (failed.getMessage() != null ? failed.getMessage() : failed.toString());
                    }
                    Native.kmip_verdict_refuse(verdict, marshal.cText(refused.replace('\0', ' ')), MemorySegment.NULL);
                } catch (Throwable failure) {
                    // Saying why failed too (a message that throws, no memory):
                    // it is refused all the same, with no reason, which needs
                    // nothing allocated. A request is never sent by a failure.
                    Native.kmip_verdict_refuse(verdict, MemorySegment.NULL, MemorySegment.NULL);
                }
            });
        }
    }

    /** The progress function of the probe, to a {@link ProbeOptions.Progress}. */
    static final class Progress {
        static final MemorySegment FUNCTION = stub("call", Native.KMIP_PROBE_PROGRESS, Progress.class);

        private Progress() {}

        static void call(MemorySegment user, long number, MemorySegment what) {
            guarded(() -> {
                if (target(user) instanceof ProbeOptions.Progress progress) {
                    progress.request(number, Read.cText(what));
                }
            });
        }
    }

    /** What a wait asks, on its own thread: whether to stop. */
    static final class Stops {
        static final MemorySegment FUNCTION = stub("call", Native.KMIP_WAIT_STOP, Stops.class);

        private Stops() {}

        static boolean call(MemorySegment user) {
            return Thread.currentThread().isInterrupted()
                || ((java.util.function.BooleanSupplier) target(user)).getAsBoolean();
        }
    }

    /** What the asynchronous pool calls when an answer arrives. */
    interface Completion {
        void complete(int status, MemorySegment response, MemorySegment error);
    }

    /**
     * What was current where a request was made.
     *
     * @param how the trace the pool had, if it is a {@link TraceContext}; or null
     * @param what what it gave
     */
    record Made(TraceContext how, Object what) {
        static final Made NOTHING = new Made(null, null);

        /** On the thread that makes a request, of a pool whose trace is {@code trace}. */
        static Made now(Object trace) {
            if (trace instanceof TraceContext how) {
                try {
                    return new Made(how, how.current());
                } catch (RuntimeException | Error ignored) {
                    // The program's: the request goes on, and its trace runs with nothing current.
                }
            }
            return NOTHING;
        }

        /** Runs {@code body} with it current. */
        void run(Runnable body) {
            TraceContext.Scope scope = null;
            if (how != null) {
                try {
                    scope = how.enter(what);
                } catch (RuntimeException | Error ignored) {
                    // As in now.
                }
            }
            try {
                body.run();
            } finally {
                if (scope != null) {
                    try {
                        scope.close();
                    } catch (RuntimeException | Error ignored) {
                        // As in now: what the body did is done.
                    }
                }
            }
        }
    }

    /** A request of an asynchronous pool, until it is answered. */
    record Pending(Made made, Completion completion) {}

    static final class Completions {
        static final MemorySegment FUNCTION = stub("call", Native.KMIP_COMPLETION, Completions.class);
        static final MemorySegment BATCH = stub("call", Native.KMIP_BATCH_COMPLETION, Completions.class);

        private Completions() {}

        static void call(MemorySegment user, int status, MemorySegment response, MemorySegment error) {
            guarded(() -> {
                if (TARGETS.remove(user.address()) instanceof Pending request) {
                    request.completion.complete(status, response, error);
                }
            });
        }
    }

    /** Whether what a transport threw says that nothing was sent. */
    private static boolean sentNothing(Throwable failure) {
        return failure instanceof KmipException error && error.kind() == ErrorKind.CONFIGURATION;
    }

    /** The kind of failure that what a transport threw says. */
    private static ErrorKind kindOf(Throwable failure) {
        if (failure instanceof KmipException error) {
            return error.kind();
        }
        // Those of java.net.http by their names: a runtime may not have that module.
        return failure instanceof SocketTimeoutException || failure instanceof TimeoutException
            || failure != null && failure.getClass().getName().matches("java\\.net\\.http\\.Http(Connect)?TimeoutException")
            ? ErrorKind.TIMEOUT : ErrorKind.CONNECTION;
    }

    /** A transport of the caller ({@link Transport}). */
    static final class Transports {
        static final MemorySegment EXCHANGE =
            stub("exchange", Native.KMIP_TRANSPORT_EXCHANGE, Transports.class);
        static final MemorySegment CLOSE = stub("close", Native.KMIP_TRANSPORT_CLOSE, Transports.class);
        static final MemorySegment LIMIT =
            stub("limit", Native.KMIP_TRANSPORT_LIMIT_NEXT_EXCHANGE, Transports.class);
        static final MemorySegment RECEIVE =
            stub("receive", Native.KMIP_TRANSPORT_RECEIVE, Transports.class);
        static final MemorySegment REPLY = stub("reply", Native.KMIP_TRANSPORT_REPLY, Transports.class);
        static final MemorySegment TLS_DETAILS =
            stub("details", Native.KMIP_TRANSPORT_TLS_DETAILS, Transports.class);

        private Transports() {}

        static void exchange(MemorySegment user, MemorySegment request, long length, MemorySegment reply) {
            guarded(() -> {
                Transport transport = (Transport) target(user);
                byte[] answer;
                // The whole request message, key material included: erased
                // when the exchange ends, however it ends. What the transport
                // copied from it is the transport's.
                byte[] message = request.reinterpret(length).toArray(java.lang.foreign.ValueLayout.JAVA_BYTE);
                try {
                    answer = transport.exchange(message);
                    if (answer == null) {
                        fail(reply, "Transport.exchange returned null: it returns the response message, "
                            + "or throws to say there is none");
                        return;
                    }
                } catch (Throwable failure) {
                    // An Error too (out of memory, a stack overflow): the
                    // library learns that the exchange failed, and why.
                    fail(reply, failure);
                    return;
                } finally {
                    java.util.Arrays.fill(message, (byte) 0);
                }
                try (Marshal marshal = new Marshal()) {
                    Native.kmip_reply_set(reply, marshal.cBytes(answer), answer.length);
                }
            });
        }

        static boolean limit(MemorySegment user, long milliseconds) {
            boolean[] can = {false};
            guarded(() -> can[0] = ((Transport) target(user))
                .limitNextExchange(java.time.Duration.ofMillis(milliseconds)));
            return can[0];
        }

        static void receive(MemorySegment user, MemorySegment reply) {
            guarded(() -> {
                byte[] request;
                try {
                    request = ((Responder) target(user)).receive();
                } catch (Throwable failure) {
                    fail(reply, failure);
                    return;
                }
                if (request != null) {
                    try (Marshal marshal = new Marshal()) {
                        Native.kmip_reply_set(reply, marshal.cBytes(request), request.length);
                    }
                }
            });
        }

        static void reply(MemorySegment user, MemorySegment response, long length, MemorySegment failed) {
            guarded(() -> {
                byte[] message = response.reinterpret(length).toArray(java.lang.foreign.ValueLayout.JAVA_BYTE);
                try {
                    ((Responder) target(user)).reply(message);
                } catch (Throwable failure) {
                    fail(failed, failure);
                } finally {
                    java.util.Arrays.fill(message, (byte) 0);
                }
            });
        }

        static void details(MemorySegment user, MemorySegment details) {
            guarded(() -> TlsDetails.give(((Transport) target(user)).tlsDetails(), details));
        }

        private static void fail(MemorySegment reply, Throwable failure) {
            try (Marshal marshal = new Marshal()) {
                MemorySegment reason = marshal.cText(
                    failure.getMessage() != null ? failure.getMessage() : failure.toString());
                if (sentNothing(failure)) {
                    Native.kmip_reply_fail_unsent(reply, reason);
                } else {
                    Native.kmip_reply_fail_with(reply, kindOf(failure).number(), reason);
                }
            }
        }

        private static void fail(MemorySegment reply, String reason) {
            try (Marshal marshal = new Marshal()) {
                Native.kmip_reply_fail(reply, marshal.cText(reason));
            }
        }

        static void close(MemorySegment user) {
            guarded(() -> {
                Object target = TARGETS.remove(user.address());
                if (target instanceof Transport transport) {
                    transport.close();
                } else if (target instanceof Client.Relayed relayed) {
                    relayed.close();
                }
            });
        }
    }

    /** An {@link AsyncTransport} of the caller, and the exchange it is in. */
    static final class Carrier {
        static final MemorySegment EXCHANGE =
            stub("exchange", Native.KMIP_ASYNC_TRANSPORT_EXCHANGE, Carrier.class);
        static final MemorySegment CLOSE = stub("close", Native.KMIP_ASYNC_TRANSPORT_CLOSE, Carrier.class);
        static final MemorySegment TLS_DETAILS =
            stub("details", Native.KMIP_ASYNC_TRANSPORT_TLS_DETAILS, Carrier.class);
        static final MemorySegment LIMIT =
            stub("limit", Native.KMIP_ASYNC_TRANSPORT_LIMIT_NEXT_EXCHANGE, Carrier.class);

        private final AsyncTransport transport;
        private volatile Answer answer;

        Carrier(AsyncTransport transport) {
            this.transport = transport;
        }

        static void details(MemorySegment user, MemorySegment details) {
            guarded(() -> TlsDetails.give(((Carrier) target(user)).transport.tlsDetails(), details));
        }

        static void limit(MemorySegment user, long milliseconds) {
            guarded(() -> ((Carrier) target(user)).transport
                .limitNextExchange(java.time.Duration.ofMillis(milliseconds)));
        }

        static void exchange(MemorySegment user, MemorySegment request, long length, MemorySegment reply) {
            guarded(() -> {
                Answer answer = new Answer(reply);
                try {
                    Carrier carrier = (Carrier) target(user);
                    // The bytes live only until this returns.
                    answer.message = request.reinterpret(length).toArray(java.lang.foreign.ValueLayout.JAVA_BYTE);
                    carrier.answer = answer;
                    java.util.concurrent.CompletionStage<byte[]> stage = carrier.transport.exchange(answer.message);
                    if (stage == null) {
                        answer.fail("AsyncTransport.exchange returned null: it returns the stage of the response");
                    } else {
                        stage.whenComplete(answer::give);
                    }
                } catch (Throwable failure) {
                    // An Error too (out of memory, a stack overflow).
                    answer.give(null, failure);
                }
            });
        }

        static void close(MemorySegment user) {
            guarded(() -> {
                if (TARGETS.remove(user.address()) instanceof Carrier carrier) {
                    try {
                        carrier.transport.close();
                    } catch (Throwable failure) {
                        System.getLogger(Logs.LOGGER)
                            .log(System.Logger.Level.ERROR, "the close of a transport failed", failure);
                    } finally {
                        // Nobody waits any more for one that ran out of time,
                        // and its stage may never end.
                        if (carrier.answer != null) {
                            carrier.answer.fail("the transport is closed");
                        }
                    }
                }
            });
        }
    }

    /** Where the answer to one exchange is given to the library, once: what comes after is dropped. */
    private static final class Answer {
        private final AtomicReference<MemorySegment> reply;
        /**
         * The whole request message, key material included: erased when the
         * exchange ends, however it ends. What the transport copied from it is
         * the transport's.
         */
        private byte[] message = {};

        Answer(MemorySegment reply) {
            this.reply = new AtomicReference<>(reply);
        }

        /** What a stage ended with. */
        void give(byte[] response, Throwable failure) {
            if (failure != null) {
                Throwable cause = failure instanceof java.util.concurrent.CompletionException
                    && failure.getCause() != null ? failure.getCause() : failure;
                give(null, cause,
                    () -> cause.getMessage() != null ? cause.getMessage() : cause.toString());
            } else {
                give(response, null, () -> "the stage of AsyncTransport.exchange gave null: it gives the response "
                    + "message, or fails to say there is none");
            }
        }

        void fail(String reason) {
            give(null, null, () -> reason);
        }

        private void give(byte[] response, Throwable failure, Supplier<String> reason) {
            MemorySegment waiting = reply.getAndSet(null);
            if (waiting == null) {
                return;
            }
            boolean given = false;
            try (Marshal marshal = new Marshal()) {
                if (response != null) {
                    MemorySegment bytes = marshal.cBytes(response);
                    given = true;
                    Native.kmip_async_reply_set(waiting, bytes, response.length);
                } else {
                    MemorySegment text = marshal.cText(reason.get());
                    given = true;
                    if (sentNothing(failure)) {
                        Native.kmip_async_reply_fail_unsent(waiting, text);
                    } else {
                        Native.kmip_async_reply_fail_with(waiting, kindOf(failure).number(), text);
                    }
                }
            } finally {
                java.util.Arrays.fill(message, (byte) 0);
                if (!given) {
                    Native.kmip_async_reply_fail(waiting, MemorySegment.NULL);
                }
            }
        }
    }

    /** The functions of a {@link Handler}. */
    static final class Handlers {
        static final MemorySegment PUT = stub("put", Native.KMIP_HANDLER_ON_PUT, Handlers.class);
        static final MemorySegment NOTIFY = stub("notify", Native.KMIP_HANDLER_ON_NOTIFY, Handlers.class);
        static final MemorySegment QUERY = stub("query", Native.KMIP_HANDLER_ON_QUERY, Handlers.class);
        static final MemorySegment DISCOVER_VERSIONS =
            stub("discoverVersions", Native.KMIP_HANDLER_ON_DISCOVER_VERSIONS, Handlers.class);
        static final MemorySegment SET_ENDPOINT_ROLE =
            stub("setEndpointRole", Native.KMIP_HANDLER_ON_SET_ENDPOINT_ROLE, Handlers.class);
        static final MemorySegment MESSAGE = stub("message", Native.KMIP_HANDLER_ON_MESSAGE, Handlers.class);
        static final MemorySegment MESSAGE_EXTENSIONS =
            stub("extensions", Native.KMIP_HANDLER_ON_MESSAGE_EXTENSIONS, Handlers.class);

        private Handlers() {}

        static int put(MemorySegment user, MemorySegment request, MemorySegment refusal) {
            return reason(() -> ((Handler.Session) target(user)).put(request, refusal));
        }

        static int notify(MemorySegment user, MemorySegment request, MemorySegment refusal) {
            return reason(() -> ((Handler.Session) target(user)).notify(request, refusal));
        }

        static int query(MemorySegment user, MemorySegment request, int version, MemorySegment response,
                         MemorySegment refusal) {
            return reason(() -> ((Handler.Session) target(user)).query(request, version, response, refusal));
        }

        static int discoverVersions(MemorySegment user, MemorySegment request, int version, MemorySegment response,
                                    MemorySegment refusal) {
            return reason(() ->
                ((Handler.Session) target(user)).discoverVersions(request, version, response, refusal));
        }

        static int setEndpointRole(MemorySegment user, MemorySegment request, int version, MemorySegment response,
                                   MemorySegment refusal) {
            return reason(() ->
                ((Handler.Session) target(user)).setEndpointRole(request, version, response, refusal));
        }

        static int extensions(MemorySegment user, int operation, MemorySegment extensions, int version,
                              MemorySegment answers, MemorySegment refusal) {
            return reason(() ->
                ((Handler.Session) target(user)).extensions(operation, extensions, version, answers, refusal));
        }

        static void message(MemorySegment user, int version) {
            guarded(() -> ((Handler.Session) target(user)).message(version));
        }
    }
}
