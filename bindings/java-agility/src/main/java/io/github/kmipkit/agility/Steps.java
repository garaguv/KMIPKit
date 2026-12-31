package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import io.github.kmipkit.ActivateRequest;
import io.github.kmipkit.AddAttributeRequest;
import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Attributes;
import io.github.kmipkit.Batch;
import io.github.kmipkit.BatchResults;
import io.github.kmipkit.Call;
import io.github.kmipkit.CertifyRequest;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateKeyPairRequest;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.DecryptRequest;
import io.github.kmipkit.DecryptResponse;
import io.github.kmipkit.DeleteAttributeRequest;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.GetAttributesRequest;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.Id;
import io.github.kmipkit.IdKind;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.Left;
import io.github.kmipkit.LocateRequest;
import io.github.kmipkit.ModifyAttributeRequest;
import io.github.kmipkit.OperationData;
import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.ReCertifyRequest;
import io.github.kmipkit.ReKeyKeyPairRequest;
import io.github.kmipkit.ReKeyRequest;
import io.github.kmipkit.Receipt;
import io.github.kmipkit.Request;
import io.github.kmipkit.SignRequest;
import io.github.kmipkit.SignatureVerifyRequest;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.Tag;
import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * A task of crypto-agility a request at a time (docs/agility.md, "A task a
 * request at a time"): the library says each request and what the answers mean,
 * and the program sends it as it wants, with a client, in a queue of its own, or
 * the next one tomorrow. {@link Guard#rotateSteps} and the other methods with
 * that ending begin one, and send nothing. From 1.6.0 on.
 *
 * <p>Until {@link #next} gives none: send what it gave, and give its answer
 * ({@link #answer(Item)}), or why there is none ({@link #fail}). Then
 * {@link #result} is what the task gives. One thread at a time uses it.
 *
 * <p><b>Give it every failure</b>: once the server made a key it does not end the
 * task, and the new key is told. One that is not run to its end has to be closed.
 *
 * @param <T> what the task gives
 */
public final class Steps<T> implements AutoCloseable {
    static final int KEY = 1;
    static final int ROTATE = 2;
    static final int ROTATE_IF_DUE = 3;
    static final int INVENTORY = 4;
    static final int MIGRATE = 5;
    static final int REENCRYPT = 6;
    static final int SIGN_DUAL = 7;
    static final int VERIFY_DUAL = 8;
    static final int KEY_OR_CREATE = 9;
    static final int PLAN_MIGRATION = 10;

    /** Where the task leaves its requests, and finds the answers. */
    private final Mail mail;
    private final CompletableFuture<T> ended;

    private Steps(Mail mail, CompletableFuture<T> ended) {
        this.mail = mail;
        this.ended = ended;
    }

    /** The task that {@code begin} begins with a sender that asks the program, of KMIP {@code version}. */
    static <T> Steps<T> of(KmipVersion version, Function<Sender, CompletableFuture<T>> begin) {
        Mail mail = new Mail();
        return new Steps<>(mail, begin.apply(new Sender(version.number(), null, null, null, mail::ask)));
    }

    /**
     * A request to send.
     *
     * @param request the request; it may have a plaintext: do not log it
     * @param ephemeral whether its batch item says <em>Ephemeral</em> ({@link Batch#ephemeral}), so that the
     *     server does not return the data
     * @param sendOnce whether not to send it again if its answer is lost: every one that is not a read. From 2.0.0 on
     */
    public record Step(Request<?> request, boolean ephemeral, boolean sendOnce) {}

    private static final class Mail {
        List<Step> asked = List.of();
        final List<Answer> given = new ArrayList<>();
        CompletableFuture<List<Answer>> told;
        /** Whether the program has the requests, and owes their answers. */
        boolean handed;
        boolean closed;

        CompletableFuture<List<Answer>> ask(List<Step> steps) {
            if (closed) {
                return CompletableFuture.failedFuture(new CancellationException("the task was closed"));
            }
            asked = steps;
            told = new CompletableFuture<>();
            return told;
        }

        /** Goes on with the task, on this thread, until it asks again or ends. */
        void tell() {
            List<Answer> answers = List.copyOf(given);
            CompletableFuture<List<Answer>> waits = told;
            given.clear();
            asked = List.of();
            told = null;
            handed = false;
            waits.complete(answers);
        }
    }

    /**
     * What to send now, once the last was answered. One step: send its request alone ({@link Client#sendRaw}),
     * and give its answer. Several: send them in one message, a {@link Batch}, since one names the output of
     * another, and give the answer of each in order, or one failure for all.
     *
     * @return the requests; none if the task ended
     * @throws IllegalStateException if there are not as many answers as requests: those given are dropped, and
     *     nothing else changes
     */
    public List<Step> next() {
        if (mail.handed) {
            List<Answer> given = mail.given;
            if (given.size() != mail.asked.size() && (given.size() != 1 || given.get(0).failure() == null)) {
                given.forEach(answer -> wipe(answer.payload()));
                given.clear();
                throw new IllegalStateException("as many answers have to be given as requests were to be sent");
            }
            mail.tell();
        }
        mail.handed = mail.told != null;
        return mail.asked;
    }

    /**
     * Gives the answer of a request that was sent alone.
     *
     * @param payload its <em>Response Payload</em>, as {@link Client#sendRaw} gives it
     */
    public void answer(Item payload) {
        give(new Answer(payload.encode(Encoding.TTLV), null));
    }

    /**
     * Gives the answer of a <em>Decrypt</em> of a batch.
     *
     * @param response what {@link BatchResults#get} gives
     */
    public void answer(DecryptResponse response) {
        give(new Answer(payload(response), null));
    }

    /**
     * Gives the answer of an <em>Encrypt</em> of a batch.
     *
     * @param response what {@link BatchResults#get} gives
     */
    public void answer(EncryptResponse response) {
        give(new Answer(payload(response), null));
    }

    /**
     * Says why a request has no answer, or, given alone, why none of the message has.
     *
     * @param why what was thrown: the task may end with it
     */
    public void fail(Throwable why) {
        give(new Answer(null, Objects.requireNonNull(why, "why")));
    }

    private void give(Answer answer) {
        if (!mail.handed) {
            throw new IllegalStateException("there is no request to answer: next() gives it");
        }
        mail.given.add(answer);
    }

    /**
     * What the task gave, once {@link #next} gave none: what the method of the same name without
     * {@code Steps} returns.
     *
     * @return the result
     * @throws IllegalStateException if the task has not ended
     * @throws RuntimeException what that method throws, or what the last request failed with
     */
    public T result() {
        if (!ended.isDone()) {
            throw new IllegalStateException("the task has not ended: next() gives its next request");
        }
        return now(ended);
    }

    /**
     * Ends the task, which asks for nothing more; nothing if it ended. If the server had made a key or a
     * certificate, {@link #result} gives it, with what was left to do in its problems; otherwise it throws a
     * {@link CancellationException}.
     */
    @Override
    public void close() {
        mail.closed = true;
        if (mail.told != null) {
            mail.given.forEach(answer -> wipe(answer.payload()));
            mail.given.clear();
            mail.given.add(new Answer(null, new CancellationException("the task was closed")));
            mail.tell();
        }
    }

    /**
     * What a task gave: each field, of the tasks that have it.
     *
     * @param key the identifier of the key, or null
     * @param json the rotation, the migration, its plan or the inventory, or null
     * @param encrypted the data encrypted again, or null
     * @param signatures the two signatures, or null
     * @param checks what each signature is
     * @param jsonText the JSON as the library wrote it, or null
     * @param created whether the task made the key
     * @param left what it may have made besides
     */
    record Done(Id key, Map<?, ?> json, Encrypted encrypted, List<KeySignature> signatures,
            List<SignatureCheck> checks, String jsonText, boolean created, List<Left> left) {}

    /**
     * How the requests of a task are sent: each has its answer at once, from
     * a client, or later, from an asynchronous pool.
     *
     * @param version the version of KMIP it speaks
     * @param send sends one request, as the call says
     * @param batch an empty batch
     * @param together sends a batch
     * @param ask in place of the three before it, gives the requests of a step to the program, who has them
     *     answered; null if it does not send them itself
     */
    record Sender(int version, BiFunction<Request<?>, Call, CompletableFuture<Item>> send, Supplier<Batch> batch,
            Function<Batch, CompletableFuture<BatchResults>> together,
            Function<List<Step>, CompletableFuture<List<Answer>>> ask) {
        private Sender(int version, BiFunction<Request<?>, Call, CompletableFuture<Item>> send, Supplier<Batch> batch,
                Function<Batch, CompletableFuture<BatchResults>> together) {
            this(version, send, batch, together, null);
        }

        static Sender of(Client client) {
            return now(client.version().number(), client::sendRaw, client::batch);
        }

        static Sender of(AsyncPool pool) {
            if (pool.isClosed()) {
                throw new IllegalStateException("the asynchronous pool is closed");
            }
            return new Sender(pool.version().number(), pool::sendRaw, pool::batch, Batch::sendAsync);
        }

        static Sender now(int version, BiFunction<Request<?>, Call, Item> send, Supplier<Batch> batch) {
            return new Sender(version, (request, call) -> CompletableFuture.completedFuture(send.apply(request, call)),
                batch, requests -> CompletableFuture.completedFuture(requests.send()));
        }
    }

    /**
     * What a task over a pool gives. To cancel it asks the task to stop, and
     * does not end it by itself: no other request is sent, and the one on its
     * way is cancelled, or waited for in a task that makes an object, since its
     * answer may name it. It then fails with a {@link CancellationException},
     * unless there is something to give.
     */
    static final class Stoppable<T> extends CompletableFuture<T> {
        private final Runnable stop;

        Stoppable(Runnable stop) {
            this.stop = stop;
        }

        /** The one request {@code sent}, which cannot be taken back. */
        static <T> Stoppable<T> sent(CompletableFuture<T> sent) {
            return sent(sent, () -> { });
        }

        /** The one request {@code sent}, which {@code stop} ends. */
        static <T> Stoppable<T> sent(CompletableFuture<T> sent, Runnable stop) {
            Stoppable<T> given = new Stoppable<>(stop);
            sent.whenComplete((value, why) -> given.end(value, why, same -> same));
            return given;
        }

        @Override
        public boolean cancel(boolean mayInterruptIfRunning) {
            stop.run();
            return isCancelled();
        }

        /** What {@code read} makes of what this gives; to cancel it stops the same task. */
        <U> Stoppable<U> then(Function<T, U> read) {
            Stoppable<U> given = new Stoppable<>(stop);
            whenComplete((value, why) -> given.end(value, why, read));
            return given;
        }

        private <V> void end(V value, Throwable why, Function<V, T> read) {
            if (why != null) {
                completeExceptionally(cause(why));
                return;
            }
            try {
                complete(read.apply(value));
            } catch (Throwable failure) {
                completeExceptionally(failure);
            }
        }
    }

    /** What {@code task}, whose sender answers at once, gives, or throws. */
    static <T> T now(CompletableFuture<T> task) {
        try {
            return task.join();
        } catch (CompletionException why) {
            throw thrown(cause(why));
        }
    }

    /** {@code why}, to throw it as it is; an {@code Error} is thrown here. */
    private static RuntimeException thrown(Throwable why) {
        if (why instanceof Error serious) {
            throw serious;
        }
        return (RuntimeException) why;
    }

    private static Throwable cause(Throwable why) {
        return why instanceof CompletionException && why.getCause() != null ? why.getCause() : why;
    }

    /** {@link #start}, with {@code send} and {@code batch} of a client of KMIP {@code version}. */
    static Done run(Guard guard, int version, Function<Request<?>, Item> send, Supplier<Batch> batch, int kind,
            String recipe, String name, BiConsumer<Arena, MemorySegment> fill) {
        return now(start(guard, Sender.now(version, (request, call) -> send.apply(request), batch), kind, recipe, name, fill));
    }

    /**
     * Does a task, whose other fields {@code fill} writes if it is not null.
     * Whatever a request throws is told to the library, which knows whether a
     * new key was made: only then does it not end the task, and otherwise the
     * task fails with it as it is.
     */
    static Stoppable<Done> start(Guard guard, Sender sender, int kind, String recipe, String name,
            BiConsumer<Arena, MemorySegment> fill) {
        boolean makes = kind == ROTATE || kind == ROTATE_IF_DUE || kind == MIGRATE || kind == KEY_OR_CREATE;
        // Until the end, for its listener to be told every finding.
        guard.hold();
        return start(sender, makes, guard::release, (arena, out) -> {
            MemorySegment task = arena.allocate(Native.TASK);
            task.set(JAVA_LONG, 0, Native.TASK.byteSize());
            task.set(JAVA_INT, Native.offset(Native.TASK, "kind"), kind);
            task.set(ADDRESS, Native.offset(Native.TASK, "recipe"), Native.c(arena, recipe));
            task.set(ADDRESS, Native.offset(Native.TASK, "name"), Native.c(arena, name));
            if (fill != null) {
                fill.accept(arena, task);
            }
            Native.check(arena, error -> (int) Native.GUARD_START.invokeExact(
                guard.pointer(), task, sender.version(), out, error));
        });
    }

    /** The inventory of {@code guard} or, if it is null, one without policies. */
    static CompletableFuture<Inventory> inventory(Guard guard, Sender sender, int pageSize, Duration timeLimit) {
        int size = (int) Native.count(pageSize, "pageSize");
        if (guard != null) {
            guard.hold();
        }
        return start(sender, false, guard == null ? () -> { } : guard::release, (arena, out) -> {
            MemorySegment its = guard == null ? MemorySegment.NULL : guard.pointer();
            MemorySegment options = Native.listing(arena, size, timeLimit);
            Native.check(arena, error -> (int) Native.INVENTORY_START.invokeExact(
                its, options, sender.version(), out, error));
        }).then(done -> Inventory.of(done.jsonText()));
    }

    /**
     * The task {@code start} begins, which needs no guard; {@code makes} says
     * whether it makes an object that must not be lost.
     */
    static Stoppable<Done> start(Sender sender, boolean makes, BiConsumer<Arena, MemorySegment> start) {
        return start(sender, makes, () -> { }, start);
    }

    /** The same; {@code last} runs when it ends, or if it does not begin. */
    private static Stoppable<Done> start(Sender sender, boolean makes, Runnable last,
            BiConsumer<Arena, MemorySegment> start) {
        MemorySegment steps;
        // What is signed and the parameters may be secret.
        try (Arena arena = Native.wiped(Arena.ofConfined())) {
            MemorySegment out = arena.allocate(ADDRESS);
            start.accept(arena, out);
            steps = out.get(ADDRESS, 0);
        } catch (AgilityException refused) {
            last.run();
            return Stoppable.sent(CompletableFuture.failedFuture(refused));
        } catch (RuntimeException | Error why) {
            last.run();
            throw why;
        }
        Task task = new Task(steps, sender, makes, last);
        task.go();
        return task.ended;
    }

    /** The answer of a request, or why there is none. */
    record Answer(byte[] payload, Throwable failure) {}

    /** A task in progress: one request after the other, on the thread that has the answer of the last. */
    private static final class Task {
        final Stoppable<Done> ended = new Stoppable<>(this::cancel);
        private final MemorySegment steps;
        private final Sender sender;
        private final boolean makes;
        private final Runnable last;
        private Throwable failure;
        /** Every failure told to the library, in order. */
        private final List<Throwable> failures = new ArrayList<>();
        /** Whether the server may have a request of the task. */
        private boolean sent;
        /** What it ends with if the library takes the failure for less than it is. */
        private Throwable stopped;
        /** Set by {@code end}: the steps are freed, and nothing more is asked of them. */
        private volatile boolean over;
        /** Set by whoever cancels {@code ended}: looked at before each request. */
        private volatile boolean cancelled;
        /** The last request, as the pool gave it: to cancel it reaches the library. */
        private volatile CompletableFuture<?> request = CompletableFuture.completedFuture(null);

        Task(MemorySegment steps, Sender sender, boolean makes, Runnable last) {
            this.steps = steps;
            this.sender = sender;
            this.makes = makes;
            this.last = last;
        }

        private void cancel() {
            cancelled = true;
            if (!makes) {
                request.cancel(true);
            }
        }

        private void sent(CompletableFuture<?> given) {
            request = given;
            // Cancelled between the look at it and here.
            if (cancelled) {
                cancel();
            }
        }

        /** Goes on until an answer has to be waited for, or the end. */
        void go() {
            try {
                while (true) {
                    CompletableFuture<Void> told;
                    try (Arena arena = Arena.ofConfined()) {
                        MemorySegment step = next(arena);
                        try {
                            if (step.get(JAVA_INT, Native.offset(Native.STEP, "operation")) == 0) {
                                end(done(step), null);
                                return;
                            }
                            told = (cancelled ? stopped() : answers(step, sender, this::sent)).thenAccept(this::tell);
                        } finally {
                            Native.run(Native.STEP_FREE, step);
                        }
                    }
                    if (!told.isDone()) {
                        told.whenComplete((nothing, why) -> {
                            if (why != null) {
                                end(null, cause(why));
                            } else if (!over) {
                                go();
                            }
                        });
                        return;
                    }
                    now(told);
                }
            } catch (RuntimeException | Error why) {
                end(null, why);
            }
        }

        /** Instead of the answers of a request that is not sent. */
        private static CompletableFuture<List<Answer>> stopped() {
            return CompletableFuture.completedFuture(
                List.of(new Answer(null, new NotSent("the task was cancelled"))));
        }

        /**
         * Once, however many times it is reached: the steps are freed once and the guard given back
         * once. Whoever waits is told also if that throws (the JVM out of memory).
         */
        private void end(Done done, Throwable why) {
            if (over) {
                return;
            }
            over = true;
            try {
                try {
                    Native.run(Native.STEPS_FREE, steps);
                } finally {
                    last.run();
                }
            } finally {
                if (why == null) {
                    ended.complete(done);
                } else {
                    ended.completeExceptionally(why);
                }
            }
        }

        /** The next request, or the end; the failure itself is thrown if the task ends with it. */
        private MemorySegment next(Arena arena) {
            MemorySegment step = arena.allocate(Native.STEP);
            step.set(JAVA_LONG, 0, Native.STEP.byteSize());
            try {
                Native.check(arena, error -> (int) Native.STEPS_NEXT.invokeExact(steps, step, error));
            } catch (AgilityException ended) {
                int at = failures.size() - (int) ended.reason();
                Throwable reason = at < failures.size() ? failures.get(at) : null;
                if (ended.status() == AgilityException.SENDING) {
                    throw reason != null ? thrown(reason) : ended;
                }
                // An Error has it as suppressed: one is not in the other twice.
                if (reason != null && !(stopped instanceof Error)) {
                    ended.initCause(reason);
                }
                // What is left in the server is told, but nothing hides an Error.
                boolean isLeft = !ended.left().isEmpty();
                if (isLeft && stopped instanceof Error) {
                    stopped.addSuppressed(ended);
                }
                throw stopped == null || isLeft && !(stopped instanceof Error) ? ended : thrown(stopped);
            }
            return step;
        }

        /** Tells the library the answers of a step, or what was thrown instead. */
        private void tell(List<Answer> answers) {
            // Ended while the answer was on its way: the steps are freed.
            if (over) {
                return;
            }
            failure = null;
            for (Answer answer : answers) {
                Steps.tell(steps, answer.payload(), answer.failure());
                if (answer.failure() != null) {
                    failures.add(answer.failure());
                }
                failure = failure == null ? answer.failure() : failure;
            }
            if (!(failure instanceof KmipException why && why.nothingWasSent())) {
                sent = true;
            } else if (sent) {
                why.setLaterRequest();
            }
            Throwable serious = null;
            if (failure instanceof Error || failure instanceof CancellationException) {
                serious = failure;
            } else if (failure != null && cancelled) {
                // Whatever else its last request failed with.
                serious = new CancellationException("the task was cancelled").initCause(failure);
            }
            if (serious != null) {
                if (!makes) {
                    throw thrown(serious);
                }
                stopped = serious;
            }
        }
    }

    /**
     * Sends the request of {@code step}, or all in one message if there are
     * several: their answers, or one that is what was thrown. {@code sent} is
     * told what the sender gave. The step can be freed once this returns.
     */
    private static CompletableFuture<List<Answer>> answers(
            MemorySegment step, Sender sender, Consumer<CompletableFuture<?>> sent) {
        CompletableFuture<List<Answer>> answers;
        try {
            if (sender.ask() != null) {
                List<Step> asked = new ArrayList<>();
                for (MemorySegment part = step; !part.equals(MemorySegment.NULL);
                        part = Native.at(next(part), Native.STEP.byteSize())) {
                    asked.add(new Step(request(part), ephemeral(part), once(part)));
                }
                answers = sender.ask().apply(List.copyOf(asked));
            } else if (next(step).equals(MemorySegment.NULL) && !ephemeral(step)) {
                CompletableFuture<Item> request = sender.send().apply(request(step), once(step) ? new Call().sendOnce() : new Call());
                answers = request.thenApply(answer -> List.of(new Answer(answer.encode(Encoding.TTLV), null)));
                sent.accept(request);
            } else {
                answers = together(step, sender, sent);
            }
        } catch (RuntimeException | Error why) {
            answers = CompletableFuture.failedFuture(why);
        }
        return answers.exceptionally(why -> List.of(new Answer(null, cause(why))));
    }

    /** Sends {@code step} and those that follow it in one message: of each, its payload or its failure. */
    static CompletableFuture<List<Answer>> together(
            MemorySegment step, Sender sender, Consumer<CompletableFuture<?>> sent) {
        Batch batch = sender.batch().get();
        try {
            List<Receipt<?>> receipts = new ArrayList<>();
            for (MemorySegment part = step; !part.equals(MemorySegment.NULL);
                    part = Native.at(next(part), Native.STEP.byteSize())) {
                Request<?> request = request(part);
                if (!(request instanceof DecryptRequest || request instanceof EncryptRequest)) {
                    throw unknown(part.get(JAVA_INT, Native.offset(Native.STEP, "operation")));
                }
                Receipt<?> receipt = batch.add(request);
                receipts.add(receipt);
                if (ephemeral(part)) {
                    batch.ephemeral(receipt);
                }
                if (once(part)) {
                    batch.sendOnce();
                }
            }
            CompletableFuture<BatchResults> request = sender.together().apply(batch);
            CompletableFuture<List<Answer>> answers = request.thenApply(results -> payloads(results, receipts))
                .whenComplete((given, why) -> batch.close());
            sent.accept(request);
            return answers;
        } catch (RuntimeException | Error why) {
            batch.close();
            throw why;
        }
    }

    private static List<Answer> payloads(BatchResults results, List<Receipt<?>> receipts) {
        List<Answer> answers = new ArrayList<>();
        try {
            for (Receipt<?> receipt : receipts) {
                try {
                    answers.add(new Answer(payload(results.get(receipt)), null));
                } catch (KmipException why) {
                    answers.add(new Answer(null, why));
                }
            }
        } catch (RuntimeException | Error why) {
            answers.forEach(answer -> wipe(answer.payload()));
            throw why;
        }
        return answers;
    }

    /**
     * The answer of a <em>Decrypt</em> or an <em>Encrypt</em> of a batch as a
     * payload: what the library reads of it, which is all but the identifier
     * it asked with.
     */
    private static byte[] payload(Object response) {
        List<Item> fields = new ArrayList<>();
        if (response instanceof DecryptResponse decrypted) {
            add(fields, Tag.DATA, decrypted.data());
        } else {
            EncryptResponse encrypted = (EncryptResponse) response;
            add(fields, Tag.DATA, encrypted.data());
            add(fields, Tag.IV_COUNTER_NONCE, encrypted.ivCounterNonce());
            add(fields, Tag.AUTHENTICATED_ENCRYPTION_TAG, encrypted.authenticatedEncryptionTag());
        }
        byte[] payload = Item.structure(Tag.RESPONSE_PAYLOAD, fields).encode(Encoding.TTLV);
        if (response instanceof DecryptResponse decrypted) {
            wipe(decrypted.data());
        }
        return payload;
    }

    private static void add(List<Item> fields, int tag, byte[] value) {
        if (value != null) {
            fields.add(Item.bytes(tag, value));
        }
    }

    /** Gives the library an answer, whose bytes are wiped, or why there is none. */
    private static void tell(MemorySegment steps, byte[] payload, Throwable failure) {
        try (Arena arena = Arena.ofConfined()) {
            tell(arena, steps, payload, failure);
        }
    }

    private static void tell(Arena arena, MemorySegment steps, byte[] payload, Throwable failure) {
        MemorySegment answer = payload == null ? MemorySegment.NULL : arena.allocateFrom(JAVA_BYTE, payload);
        MemorySegment told = failure == null ? MemorySegment.NULL : told(arena, failure);
        try {
            Native.run(Native.STEPS_ANSWER, steps, answer, answer.byteSize(), told);
        } finally {
            answer.fill((byte) 0);
            wipe(payload);
        }
    }

    /** Why a request has no answer, with what the library cannot know: whether the server may have done it. */
    private static MemorySegment told(Arena arena, Throwable failure) {
        String why = failure.getMessage() != null ? failure.getMessage() : failure.toString();
        MemorySegment told = arena.allocate(Native.WHY);
        told.set(JAVA_LONG, 0, Native.WHY.byteSize());
        // Only to be read: what C or UTF-8 cannot hold is replaced.
        told.set(ADDRESS, Native.offset(Native.WHY, "message"), Native.c(arena, new String(
            why.replace("\0", "").getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8)));
        // Nor is anything else asked once it is cancelled.
        boolean lost = failure instanceof CancellationException;
        boolean unsent = failure instanceof NotSent;
        if (failure instanceof KmipException kmip) {
            lost = kmip.isConnectionFailure();
            unsent = kmip.nothingWasSent();
            told.set(JAVA_INT, Native.offset(Native.WHY, "status"), kmip.status());
            told.set(JAVA_INT, Native.offset(Native.WHY, "result_status"), kmip.resultStatus());
            told.set(JAVA_INT, Native.offset(Native.WHY, "result_reason"), kmip.resultReason());
            byte[] value = kmip.correlationValue();
            if (value.length > 0) {
                MemorySegment bytes = told.asSlice(
                    Native.offset(Native.WHY, "correlation_value"), Native.BYTES.byteSize());
                bytes.set(ADDRESS, 0, arena.allocateFrom(JAVA_BYTE, value));
                bytes.set(JAVA_LONG, ADDRESS.byteSize(), value.length);
            }
        }
        told.set(JAVA_BOOLEAN, Native.offset(Native.WHY, "connection_lost"), lost);
        told.set(JAVA_BOOLEAN, Native.offset(Native.WHY, "nothing_was_sent"), unsent);
        return told;
    }

    /** The task was told to stop before its request was sent. */
    private static final class NotSent extends CancellationException {
        private static final long serialVersionUID = 1L;

        NotSent(String message) {
            super(message);
        }
    }

    private static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    // ---- what a task is given

    /** Writes {@code value} in the {@code kmip_bytes} {@code name} of a structure; null is absent. */
    static void put(Arena arena, MemorySegment structure, StructLayout layout, String name, byte[] value) {
        if (value == null) {
            return;
        }
        // One byte more: that of no bytes is not NULL, which is absent.
        MemorySegment copy = arena.allocate(value.length + 1L);
        MemorySegment.copy(value, 0, copy, JAVA_BYTE, 0, value.length);
        long at = Native.offset(layout, name);
        structure.set(ADDRESS, at, copy);
        structure.set(JAVA_LONG, at + Native.offset(Native.BYTES, "len"), value.length);
    }

    /** The same for an item, in TTLV. */
    static void put(Arena arena, MemorySegment structure, StructLayout layout, String name, Item value) {
        byte[] encoded = value == null ? null : value.encode(Encoding.TTLV);
        try {
            put(arena, structure, layout, name, encoded);
        } finally {
            wipe(encoded);
        }
    }

    /** A structure of {@code layout}, with its size. */
    private static MemorySegment sized(Arena arena, StructLayout layout) {
        MemorySegment made = arena.allocate(layout);
        made.set(JAVA_LONG, 0, layout.byteSize());
        return made;
    }

    static MemorySegment c(Arena arena, Encrypted data) {
        StructLayout layout = Native.ENCRYPTED;
        MemorySegment made = sized(arena, layout);
        Native.id(arena, made, layout, "unique_identifier", data.uniqueIdentifier(), data.reference());
        put(arena, made, layout, "data", data.data());
        put(arena, made, layout, "iv_counter_nonce", data.ivCounterNonce());
        put(arena, made, layout, "authenticated_encryption_tag", data.authenticatedEncryptionTag());
        put(arena, made, layout, "authenticated_encryption_additional_data",
            data.authenticatedEncryptionAdditionalData());
        put(arena, made, layout, "cryptographic_parameters", data.cryptographicParameters());
        return made;
    }

    static MemorySegment c(Arena arena, OldKey key) {
        MemorySegment made = sized(arena, Native.OLD_KEY);
        Id id = key.uniqueIdentifier();
        Native.id(arena, made, Native.OLD_KEY, "unique_identifier", id.text(), id.kind() == IdKind.REFERENCE);
        put(arena, made, Native.OLD_KEY, "cryptographic_parameters", key.cryptographicParameters());
        return made;
    }

    static MemorySegment c(Arena arena, SignWith key) {
        MemorySegment made = sized(arena, Native.SIGN_WITH);
        made.set(ADDRESS, Native.offset(Native.SIGN_WITH, "recipe"), Native.c(arena, key.recipe()));
        made.set(ADDRESS, Native.offset(Native.SIGN_WITH, "name"), Native.c(arena, key.name()));
        put(arena, made, Native.SIGN_WITH, "cryptographic_parameters", key.cryptographicParameters());
        return made;
    }

    static MemorySegment c(Arena arena, KeySignature signature) {
        MemorySegment made = sized(arena, Native.SIGNATURE);
        Native.id(arena, made, Native.SIGNATURE, "public_key", signature.publicKey(), signature.reference());
        put(arena, made, Native.SIGNATURE, "signature", signature.signature());
        put(arena, made, Native.SIGNATURE, "cryptographic_parameters", signature.cryptographicParameters());
        return made;
    }

    // ---- what a step has

    private static String text(MemorySegment step, String field) {
        return Native.text(step.get(ADDRESS, Native.offset(Native.STEP, field)));
    }

    private static MemorySegment next(MemorySegment step) {
        return step.get(ADDRESS, Native.offset(Native.STEP, "next"));
    }

    /** Whether the request is not to be sent again: its answer may name an object that nobody else knows. */
    private static boolean once(MemorySegment step) {
        return step.get(JAVA_BOOLEAN, Native.offset(Native.STEP, "send_once"));
    }

    private static boolean ephemeral(MemorySegment step) {
        return step.get(JAVA_BOOLEAN, Native.offset(Native.STEP, "ephemeral"));
    }

    /** The offset of the field {@code name}, an array, at {@code index}. */
    private static long at(String name, long index) {
        return Native.STEP.byteOffset(MemoryLayout.PathElement.groupElement(name),
            MemoryLayout.PathElement.sequenceElement(index));
    }

    /** What a task gave, copied: the step is freed. */
    private static Done done(MemorySegment step) {
        String json = text(step, "json");
        List<KeySignature> signatures = new ArrayList<>();
        List<SignatureCheck> checks = new ArrayList<>();
        for (int index = 0; index < 2; index++) {
            MemorySegment signature = step.get(ADDRESS, at("signatures", index));
            if (!signature.equals(MemorySegment.NULL)) {
                signatures.add(signature(Native.at(signature, Native.SIGNATURE.byteSize())));
            }
            checks.add(SignatureCheck.of(step.get(JAVA_INT, at("checks", index)),
                Native.text(step.get(ADDRESS, at("check_whys", index)))));
        }
        MemorySegment encrypted = step.get(ADDRESS, Native.offset(Native.STEP, "encrypted"));
        return new Done(Native.id(step, Native.STEP, "unique_identifier"), json == null ? null : (Map<?, ?>) Json.read(json),
            encrypted.equals(MemorySegment.NULL) ? null
                : encrypted(Native.at(encrypted, Native.ENCRYPTED.byteSize())),
            signatures.size() == 2 ? List.copyOf(signatures) : null, List.copyOf(checks), json,
            step.get(JAVA_BOOLEAN, Native.offset(Native.STEP, "created")), left(step));
    }

    private static List<Left> left(MemorySegment step) {
        long count = step.get(JAVA_LONG, Native.offset(Native.STEP, "left_count"));
        MemorySegment first = step.get(ADDRESS, Native.offset(Native.STEP, "left"));
        List<Left> left = new ArrayList<>();
        for (long index = 0; index < count; index++) {
            left.add(Native.left(MemorySegment.ofAddress(first.address() + index * Native.LEFT.byteSize())));
        }
        return List.copyOf(left);
    }

    private static Encrypted encrypted(MemorySegment data) {
        StructLayout layout = Native.ENCRYPTED;
        Id key = Native.id(data, layout, "unique_identifier");
        return new Encrypted(key.text(),
            bytes(data, layout, "data"), bytes(data, layout, "iv_counter_nonce"),
            bytes(data, layout, "authenticated_encryption_tag"),
            bytes(data, layout, "authenticated_encryption_additional_data"), parameters(data, layout),
            key.kind() == IdKind.REFERENCE);
    }

    private static KeySignature signature(MemorySegment signature) {
        Id key = Native.id(signature, Native.SIGNATURE, "public_key");
        return new KeySignature(key.text(),
            bytes(signature, Native.SIGNATURE, "signature"), parameters(signature, Native.SIGNATURE),
            key.kind() == IdKind.REFERENCE);
    }

    private static Item parameters(MemorySegment structure, StructLayout layout) {
        byte[] encoded = bytes(structure, layout, "cryptographic_parameters");
        try {
            return encoded == null ? null : Item.decode(Encoding.TTLV, encoded);
        } finally {
            wipe(encoded);
        }
    }

    /** The {@code kmip_bytes} {@code name} of a structure; null if absent. */
    private static byte[] bytes(MemorySegment structure, StructLayout layout, String name) {
        long at = Native.offset(layout, name);
        MemorySegment data = structure.get(ADDRESS, at);
        return data.equals(MemorySegment.NULL) ? null
            : Native.bytes(data, structure.get(JAVA_LONG, at + Native.offset(Native.BYTES, "len")));
    }

    private static List<Item> items(MemorySegment step, String field) {
        byte[] encoded = Native.bytes(step.get(ADDRESS, Native.offset(Native.STEP, field)),
            step.get(JAVA_LONG, Native.offset(Native.STEP, field + "_len")));
        try {
            return Item.decode(Encoding.TTLV, encoded).children();
        } finally {
            wipe(encoded);
        }
    }

    /**
     * The request of {@code step}, typed. A field this package does not know
     * is an error: without it the request would ask for something else.
     */
    static Request<?> request(MemorySegment step) {
        int operation = step.get(JAVA_INT, Native.offset(Native.STEP, "operation"));
        Id key = Native.id(step, Native.STEP, "unique_identifier");
        Integer offset = step.get(JAVA_BOOLEAN, Native.offset(Native.STEP, "has_offset"))
            ? step.get(JAVA_INT, Native.offset(Native.STEP, "offset")) : null;
        List<Item> items = items(step, "items");
        Map<Integer, Item> fields = new HashMap<>();
        items(step, "fields").forEach(field -> fields.put(field.tag(), field));
        Request<?> request = switch (operation) {
            case Operation.LOCATE -> {
                int most = step.get(JAVA_INT, Native.offset(Native.STEP, "maximum_items"));
                int past = step.get(JAVA_INT, Native.offset(Native.STEP, "offset_items"));
                Item mask = fields.remove(Tag.STORAGE_STATUS_MASK);
                yield new LocateRequest()
                    .storageStatusMask(mask == null ? null : mask.integerValue())
                    .maximumItems(most == 0 ? null : most)
                    .offsetItems(past == 0 ? null : past)
                    .attributes(Guard.attributes(items));
            }
            case Operation.GET_ATTRIBUTES ->
                new GetAttributesRequest().uniqueIdentifier(key).attributeReferences(items);
            case Operation.QUERY -> {
                Item function = fields.remove(Tag.QUERY_FUNCTION);
                yield function == null ? null
                    : new QueryRequest().queryFunctions(List.of(function.enumerationValue()));
            }
            case Operation.ACTIVATE -> new ActivateRequest().uniqueIdentifier(key);
            case Operation.RE_KEY -> new ReKeyRequest().uniqueIdentifier(key).offset(offset);
            case Operation.RE_KEY_KEY_PAIR ->
                new ReKeyKeyPairRequest().privateKeyUniqueIdentifier(key).offset(offset);
            case Operation.ADD_ATTRIBUTE ->
                new AddAttributeRequest().uniqueIdentifier(key).newAttribute(items.get(0));
            case Operation.MODIFY_ATTRIBUTE -> new ModifyAttributeRequest()
                .uniqueIdentifier(key).newAttribute(items.get(0)).currentAttribute(items.get(1));
            case Operation.DELETE_ATTRIBUTE ->
                new DeleteAttributeRequest().uniqueIdentifier(key).currentAttribute(items.get(0));
            case Operation.CREATE -> {
                Item kind = fields.remove(Tag.OBJECT_TYPE);
                yield kind == null ? null
                    : new CreateRequest().objectType(kind.enumerationValue()).attributes(Guard.attributes(items));
            }
            case Operation.CREATE_KEY_PAIR -> new CreateKeyPairRequest()
                .commonAttributes(attributes(fields.remove(Tag.COMMON_ATTRIBUTES)))
                .privateKeyAttributes(attributes(fields.remove(Tag.PRIVATE_KEY_ATTRIBUTES)))
                .publicKeyAttributes(attributes(fields.remove(Tag.PUBLIC_KEY_ATTRIBUTES)));
            case Operation.ENCRYPT -> new EncryptRequest().uniqueIdentifier(key)
                .cryptographicParameters(fields.remove(Tag.CRYPTOGRAPHIC_PARAMETERS))
                .data(data(fields))
                .ivCounterNonce(bytes(fields, Tag.IV_COUNTER_NONCE))
                .authenticatedEncryptionAdditionalData(
                    bytes(fields, Tag.AUTHENTICATED_ENCRYPTION_ADDITIONAL_DATA));
            case Operation.DECRYPT -> new DecryptRequest().uniqueIdentifier(key)
                .cryptographicParameters(fields.remove(Tag.CRYPTOGRAPHIC_PARAMETERS))
                .data(data(fields))
                .ivCounterNonce(bytes(fields, Tag.IV_COUNTER_NONCE))
                .authenticatedEncryptionAdditionalData(
                    bytes(fields, Tag.AUTHENTICATED_ENCRYPTION_ADDITIONAL_DATA))
                .authenticatedEncryptionTag(bytes(fields, Tag.AUTHENTICATED_ENCRYPTION_TAG));
            case Operation.SIGN -> new SignRequest().uniqueIdentifier(key)
                .cryptographicParameters(fields.remove(Tag.CRYPTOGRAPHIC_PARAMETERS))
                .data(data(fields));
            case Operation.SIGNATURE_VERIFY -> new SignatureVerifyRequest().uniqueIdentifier(key)
                .cryptographicParameters(fields.remove(Tag.CRYPTOGRAPHIC_PARAMETERS))
                .data(data(fields))
                .signatureData(bytes(fields, Tag.SIGNATURE_DATA));
            case Operation.GET -> new GetRequest().uniqueIdentifier(key);
            case Operation.CERTIFY -> new CertifyRequest().uniqueIdentifier(key)
                .certificateRequestType(enumeration(fields, Tag.CERTIFICATE_REQUEST_TYPE))
                .certificateRequestValue(bytes(fields, Tag.CERTIFICATE_REQUEST_VALUE))
                .attributes(attributes(fields.remove(Tag.ATTRIBUTES)));
            case Operation.RE_CERTIFY -> new ReCertifyRequest().uniqueIdentifier(key).offset(offset)
                .certificateRequestType(enumeration(fields, Tag.CERTIFICATE_REQUEST_TYPE))
                .certificateRequestValue(bytes(fields, Tag.CERTIFICATE_REQUEST_VALUE))
                .attributes(attributes(fields.remove(Tag.ATTRIBUTES)));
            default -> null;
        };
        if (request == null || !fields.isEmpty()) {
            throw unknown(operation);
        }
        return request;
    }

    private static AgilityException unknown(int operation) {
        return new AgilityException(AgilityException.INTERNAL,
            "kmipkit-agility: a request this package does not know (" + operation + ")", 0, 0, "");
    }

    private static Attributes attributes(Item list) {
        return list == null ? null : Guard.attributes(list.children());
    }

    /** The bytes of a field, taken; one of another type is left, and so is not known. */
    private static byte[] bytes(Map<Integer, Item> fields, int tag) {
        Item field = fields.get(tag);
        byte[] value = field == null ? null : field.bytesValue();
        if (value != null) {
            fields.remove(tag);
        }
        return value;
    }

    /** The number of a field, taken as {@link #bytes(Map, int)} does; 0 if absent. */
    private static int enumeration(Map<Integer, Item> fields, int tag) {
        Item field = fields.get(tag);
        Integer value = field == null ? null : field.enumerationValue();
        if (value == null) {
            return 0;
        }
        fields.remove(tag);
        return value;
    }

    /** The data of a request: bytes, or what an earlier one of the message gives. */
    private static OperationData data(Map<Integer, Item> fields) {
        Item field = fields.get(Tag.DATA);
        Integer of = field == null ? null : field.enumerationValue();
        if (of != null) {
            fields.remove(Tag.DATA);
            return OperationData.outputOf(of);
        }
        byte[] value = bytes(fields, Tag.DATA);
        return value == null ? null : OperationData.of(value);
    }
}
