package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import io.github.kmipkit.types.MessageExtension;
import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;

/**
 * Several operations in one message ({@code kmip_batch} in C). Each request
 * added gives a {@link Receipt} to ask its result with once the batch is sent.
 *
 * <pre>{@code
 * try (Batch batch = client.batch()) {
 *     Receipt<ActivateResponse> first = batch.add(new ActivateRequest().uniqueIdentifier(id));
 *     // The object of the previous operation of the batch.
 *     Receipt<GetAttributesResponse> second = batch.add(new GetAttributesRequest()
 *         .uniqueIdentifier(Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER)));
 *     BatchResults results = batch.send();
 *     GetAttributesResponse attributes = results.get(second);
 * }
 * }</pre>
 *
 * <p>The settings of a batch ({@link #maskNames}, {@link #enumerationNames}...)
 * are those of a {@link Call}, for the one message the batch is: before the
 * connection's, which come before the server's profile.
 *
 * <p>Each result fails as the operation alone would have; one that the server
 * did not do because an earlier one failed is {@link ErrorKind#NOT_PERFORMED}.
 * A batch is for one thread at a time. It is sent once: after that, adding to
 * it, changing it and sending it again throw. If the exception says that nothing
 * was sent ({@link KmipException#nothingWasSent()}), it stays as it was, and can
 * be sent again.
 */
public final class Batch implements AutoCloseable {
    private final Handle handle;
    /** The client it was made for, or null. */
    private final Client client;
    /** The asynchronous pool it was made for, or null. */
    private final AsyncPool pool;
    private final List<Receipt<?>> waiting = new ArrayList<>();
    private boolean keepPayloads;
    /** The thread sending it, while {@link #send()} or {@link #sendAsync()} runs; else null. */
    private Thread sender;

    Batch(MemorySegment pointer, Client client, AsyncPool pool) {
        if (pointer.equals(MemorySegment.NULL)) {
            throw new IllegalStateException("the library made no batch");
        }
        this.client = client;
        this.pool = pool;
        // The client or the pool outlives the batch.
        this.handle = new Handle(this, pointer, Native::kmip_batch_free, client != null ? client : pool);
    }

    /** The pointer, for a call made in this batch's monitor, which keeps the cleaner from freeing it meanwhile. */
    private synchronized MemorySegment pointer() {
        return handle.get("batch");
    }

    /**
     * Refuses what a function the library calls while the batch is sent (a
     * trace, a transport) would do to it: it would change or free it under
     * the call.
     */
    private void refuseReentry() {
        if (sender == Thread.currentThread()) {
            throw new IllegalStateException("the batch is being sent on this thread: a function the library "
                + "calls cannot use or close it");
        }
    }

    /**
     * What the server does with the rest of the batch when an operation fails.
     *
     * @param option a value of {@link io.github.kmipkit.spec.BatchErrorContinuationOption}
     * @return this batch
     */
    public synchronized Batch onError(int option) {
        refuseReentry();
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_batch_set_error_continuation(pointer(), option, error), error);
        }
        return this;
    }

    /**
     * Whether the server may answer later.
     *
     * @param indicator a value of {@link io.github.kmipkit.spec.AsynchronousIndicator}
     * @return this batch
     */
    public synchronized Batch asynchronous(int indicator) {
        refuseReentry();
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_batch_set_asynchronous(pointer(), indicator, error), error);
        }
        return this;
    }

    /**
     * Sends the batch with the settings of {@code call}, which says only
     * settings: they come before those of the connection for the message of
     * the batch, and add to those given before.
     */
    private Batch with(Call call) {
        refuseReentry();
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_batch_set_call(pointer(), call.write(marshal), error), error);
        }
        return this;
    }

    /**
     * As {@link Call#sendOnce()}, of the whole message. For kmipkit-agility: it
     * is not an API for programs and may change in any release.
     *
     * @return this batch
     */
    public synchronized Batch sendOnce() {
        return with(new Call().sendOnce());
    }

    /**
     * How the tags of KMIP are written in JSON and XML in the message of the
     * batch, before what the connection says ({@link Call#tagNames}).
     *
     * @param names how
     * @return this batch
     */
    public synchronized Batch tagNames(TagNames names) {
        return with(new Call().tagNames(Objects.requireNonNull(names, "names")));
    }

    /**
     * How the values of enumerations are written in JSON and XML in the
     * message of the batch ({@link Call#enumerationNames}).
     *
     * @param names how
     * @return this batch
     */
    public synchronized Batch enumerationNames(EnumerationNames names) {
        return with(new Call().enumerationNames(Objects.requireNonNull(names, "names")));
    }

    /**
     * How masks are written in JSON and XML in the message of the batch
     * ({@link Call#maskNames}).
     *
     * @param names how
     * @return this batch
     */
    public synchronized Batch maskNames(MaskNames names) {
        return with(new Call().maskNames(Objects.requireNonNull(names, "names")));
    }

    /**
     * How the items of a vendor are written in JSON and XML in the message
     * of the batch ({@link Call#extensionNames}).
     *
     * @param names how
     * @return this batch
     */
    public synchronized Batch extensionNames(ExtensionNames names) {
        return with(new Call().extensionNames(Objects.requireNonNull(names, "names")));
    }

    /**
     * How numbers are written in JSON in the message of the batch
     * ({@link Call#jsonNumbers}).
     *
     * @param numbers how
     * @return this batch
     */
    public synchronized Batch jsonNumbers(JsonNumbers numbers) {
        return with(new Call().jsonNumbers(Objects.requireNonNull(numbers, "numbers")));
    }

    /**
     * How Date-Time values are written in JSON in the message of the batch
     * ({@link Call#jsonDateTimes}).
     *
     * @param dateTimes how
     * @return this batch
     */
    public synchronized Batch jsonDateTimes(JsonDateTimes dateTimes) {
        return with(new Call().jsonDateTimes(Objects.requireNonNull(dateTimes, "dateTimes")));
    }

    /**
     * Whether structures are written with their type in the message of the
     * batch ({@link Call#structureTypes}).
     *
     * @param types whether
     * @return this batch
     */
    public synchronized Batch structureTypes(StructureTypes types) {
        return with(new Call().structureTypes(Objects.requireNonNull(types, "types")));
    }

    /**
     * Whether the XML message of the batch is in KMIP's namespace
     * ({@link Call#xmlNamespace}).
     *
     * @param namespace whether
     * @return this batch
     */
    public synchronized Batch xmlNamespace(XmlNamespace namespace) {
        return with(new Call().xmlNamespace(Objects.requireNonNull(namespace, "namespace")));
    }

    /**
     * How strictly the response to the batch is read in JSON or XML
     * ({@link Call#textReading}).
     *
     * @param reading how
     * @return this batch
     */
    public synchronized Batch textReading(TextReading reading) {
        return with(new Call().textReading(Objects.requireNonNull(reading, "reading")));
    }

    /**
     * What to do with an attribute of the responses of the batch that cannot
     * be read ({@link Call#unreadableAttributes}).
     *
     * @param what what to do
     * @return this batch
     */
    public synchronized Batch unreadableAttributes(UnreadableAttributes what) {
        return with(new Call().unreadableAttributes(Objects.requireNonNull(what, "what")));
    }

    /**
     * How many bytes of an answer to the batch that arrived whole and cannot
     * be read are kept in the exception, for
     * {@link KmipException#unreadAnswer()} ({@link Call#keepUnreadAnswer}):
     * 0 keeps nothing. The answer can hold secrets: for diagnosing a server
     * only.
     *
     * @param bytes the most bytes, 0 for none
     * @return this batch
     * @throws IllegalArgumentException if it is negative
     */
    public synchronized Batch keepUnreadAnswer(int bytes) {
        return with(new Call().keepUnreadAnswer(bytes));
    }

    /**
     * Whether each response of the batch must be about the object its
     * request named ({@link Call#identifierCheck}): with
     * {@link IdentifierCheck#MATCH}, a request by an ID placeholder or by the
     * index of an earlier item must also be answered with an identifier an
     * earlier item of the batch returned.
     *
     * @param check whether
     * @return this batch
     */
    public synchronized Batch identifierCheck(IdentifierCheck check) {
        return with(new Call().identifierCheck(Objects.requireNonNull(check, "check")));
    }

    /**
     * The longest the exchange of the batch may take, instead of what the
     * connection says ({@link Call#exchangeTimeout}).
     *
     * @param timeout the time; negative, no limit
     * @return this batch
     * @throws IllegalArgumentException if it is zero
     */
    public synchronized Batch exchangeTimeout(java.time.Duration timeout) {
        return with(new Call().exchangeTimeout(Objects.requireNonNull(timeout, "timeout")));
    }

    /**
     * The <em>Client Correlation Value</em> of the header of the batch, a
     * text a server may write in its logs
     * ({@link Call#clientCorrelationValue}).
     *
     * @param value the text
     * @return this batch
     */
    public synchronized Batch clientCorrelationValue(String value) {
        return with(new Call().clientCorrelationValue(Objects.requireNonNull(value, "value")));
    }

    /**
     * Other fields of the header of the batch ({@link Call#headerFields}).
     *
     * @param fields the fields
     * @return this batch
     */
    public synchronized Batch headerFields(HeaderFields fields) {
        return with(new Call().headerFields(Objects.requireNonNull(fields, "fields")));
    }

    /**
     * Lets the server perform the requests in any order, and not in the one
     * they were added in (the <em>Batch Order Option</em>, false): for
     * requests that do not depend on one another. None of them may name the
     * object of another by an ID placeholder. KMIP 2.0 and 2.1 only: in 3.0,
     * where the field does not exist, sending the batch fails with
     * {@link ErrorKind#INVALID_REQUEST} and nothing is sent. From 1.4.0 on.
     *
     * @return this batch
     */
    public synchronized Batch anyOrder() {
        refuseReentry();
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_batch_set_any_order(pointer(), true, error), error);
        }
        return this;
    }

    /**
     * Takes back what was said of how the batch is sent, as if nothing had
     * been. Its requests stay, and so do {@link #valuesAsGiven}, which is of
     * them, and {@link #keepPayloads}, which is of the answer. For a batch that is sent again, and in
     * another way, after an attempt that sent nothing. From 1.6.0 on.
     *
     * @return this batch
     */
    public synchronized Batch clearSettings() {
        refuseReentry();
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_batch_clear_settings(pointer(), error), error);
        }
        return this;
    }

    /**
     * Sends the values of enumerations as the numbers given, without
     * checking that the version of KMIP in use defines them, in the requests
     * added after ({@link Call#valuesAsGiven}). From 1.5.0 on.
     *
     * @return this batch
     */
    public synchronized Batch valuesAsGiven() {
        return with(new Call().valuesAsGiven(true));
    }

    /**
     * Whether {@link BatchResults#payload} gives the payload of every answer of
     * the batch, those {@link BatchResults#get} reads too. Off by default, as
     * each is then kept twice: without it, only that of an operation given by
     * its number and of an answer that could not be read. From 1.5.0 on.
     *
     * @param keep whether
     * @return this batch
     */
    public synchronized Batch keepPayloads(boolean keep) {
        // Nothing to set, but refused as any other setting of one that is closed or was sent.
        with(new Call());
        keepPayloads = keep;
        return this;
    }

    /**
     * Sets what {@code settings} says for the message of the batch, over what
     * was set before; what it does not say stays as it was
     * ({@link Call#settings}).
     *
     * @param settings the settings
     * @return this batch
     */
    public synchronized Batch settings(Settings settings) {
        return with(new Call().settings(Objects.requireNonNull(settings, "settings")));
    }

    /**
     * Adds a request. One that the version of KMIP of the connection does not
     * have, or that cannot be written, is refused, and the batch keeps the
     * others.
     *
     * @param <R> the response of its operation
     * @param request the request; it is copied, and can be changed afterwards
     * @return what to ask its result with
     * @throws KmipException if the library cannot read or write it, or the
     *     batch was sent already
     */
    public synchronized <R extends Response> Receipt<R> add(Request<R> request) {
        refuseReentry();
        try (Marshal marshal = new Marshal()) {
            MemorySegment receipt = marshal.allocate(JAVA_LONG);
            MemorySegment error = marshal.pointer();
            // Before the pointer: a list of the program's, read here, could close the batch.
            MemorySegment written = request.write(marshal);
            KmipException.check(Native.kmip_batch_add(
                pointer(), request.operation(), written, receipt, error), error);
            Receipt<R> added = new Receipt<>(this, waiting.size(), receipt.get(JAVA_LONG, 0), request);
            waiting.add(added);
            return added;
        }
    }

    /**
     * Adds a request of an operation by its number, with a payload the program
     * writes, as {@link Client#sendOperation(int, List, Call)} takes it. Its
     * answer is read with {@link BatchResults#payload}. An operation the version
     * of the connection does not have is refused, as {@link #add} does. From 1.4.0 on; the number of an operation of KMIP, from 1.5.0
     * on.
     *
     * @param operation its number: of a vendor, 0x80000000 to 0x8FFFFFFF, or of KMIP
     * @param payload the fields of its <em>Request Payload</em>, in order
     * @return what to ask its answer with
     */
    public synchronized Receipt<?> addOperation(int operation, List<Item> payload) {
        refuseReentry();
        try (Marshal marshal = new Marshal()) {
            MemorySegment receipt = marshal.allocate(JAVA_LONG);
            MemorySegment error = marshal.pointer();
            MemorySegment written = VendorRequest.payload(marshal, payload);
            KmipException.check(
                Native.kmip_batch_add_operation(pointer(), operation, written, receipt, error), error);
            Receipt<?> added = new Receipt<>(
                this, waiting.size(), receipt.get(JAVA_LONG, 0), new VendorRequest(operation));
            waiting.add(added);
            return added;
        }
    }

    /**
     * Asks the server not to return the <i>Data</i> output of the request
     * {@code receipt} was given for (<i>Ephemeral</i>): what it makes stays on
     * the server, for a later request of the batch to name
     * ({@link OperationData#outputOf(int)}). So a key can be changed under
     * encrypted data without the plaintext reaching the program:
     * <i>Decrypt</i> with the old key, ephemeral, then <i>Encrypt</i> with the
     * new one of the output of that <i>Decrypt</i>. The response of that
     * request then has no data.
     *
     * <p>KMIP 2.0 and 2.1 write it as the Boolean true, KMIP 3.0 as the
     * <i>Ephemeral</i> enumeration <i>Data</i>.
     *
     * @param receipt what {@link #add(Request)} gave for that request
     * @return this batch
     * @throws IllegalArgumentException if the receipt is not of a request
     *     of this batch
     */
    public synchronized Batch ephemeral(Receipt<?> receipt) {
        refuseReentry();
        requireOwn(receipt);
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(
                Native.kmip_batch_set_ephemeral(pointer(), receipt.given(), error), error);
        }
        return this;
    }

    /**
     * Adds fields of a vendor to the request {@code receipt} was given for,
     * after the fields it has: what {@link Call#extension(Item)} is for a
     * request sent alone. No other request of the batch has them. Called
     * again for the same request, it adds after those of before. From 1.4.0 on.
     *
     * @param receipt what {@link #add(Request)} or
     *     {@link #addOperation(int, List)} gave for that request
     * @param fields the fields; they are copied
     * @return this batch
     * @throws IllegalArgumentException if the receipt is not of a request
     *     of this batch
     */
    public synchronized Batch extensions(Receipt<?> receipt, List<Item> fields) {
        refuseReentry();
        // Before the receipt: a list of the program's, read here, could send the batch.
        List<Item> given = List.copyOf(fields);
        requireOwn(receipt);
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_batch_set_extensions(pointer(), receipt.given(),
                marshal.items(given, given.size()), given.size(), error), error);
        }
        return this;
    }

    /**
     * Adds <em>Message Extensions</em> to the request {@code receipt} was
     * given for: what {@link Call#messageExtension} is for a request sent
     * alone, with the rules of {@link #extensions}. From 1.5.0 on.
     *
     * @param receipt what {@link #add(Request)} or
     *     {@link #addOperation(int, List)} gave for that request
     * @param extensions the extensions; they are copied
     * @return this batch
     * @throws IllegalArgumentException if the receipt is not of a request
     *     of this batch
     */
    public synchronized Batch messageExtensions(Receipt<?> receipt, List<MessageExtension> extensions) {
        refuseReentry();
        // Before the receipt: a list of the program's, read here, could send the batch.
        List<Item> given = Sending.items(extensions);
        requireOwn(receipt);
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_batch_set_message_extensions(pointer(), receipt.given(),
                marshal.items(given, given.size()), given.size(), error), error);
        }
        return this;
    }

    private void requireOwn(Receipt<?> receipt) {
        if (receipt.batch() != this) {
            throw new IllegalArgumentException("the receipt is not of a request of this batch");
        }
    }

    /**
     * Sends the batch and waits for the answer.
     *
     * @return the results
     * @throws KmipException if the message could not be exchanged, or the batch
     *     was sent already
     * @throws IllegalStateException if the batch is of an asynchronous pool
     */
    public BatchResults send() {
        if (client == null) {
            throw new IllegalStateException("a batch of an asynchronous pool is sent with sendAsync");
        }
        return client.with(() -> {
            synchronized (this) {
                refuseReentry();
                sender = Thread.currentThread();
                try (Marshal marshal = new Marshal()) {
                    MemorySegment out = marshal.pointer();
                    MemorySegment error = marshal.pointer();
                    int status = Native.kmip_batch_send(pointer(), out, error);
                    KmipException.check(status, error);
                    MemorySegment results = out.get(ADDRESS, 0);
                    try {
                        return BatchResults.read(results, waiting, keepPayloads);
                    } finally {
                        Native.kmip_batch_results_free(results);
                    }
                } finally {
                    sender = null;
                }
            }
        });
    }

    /**
     * Sends a batch of an asynchronous pool without waiting. The batch can be
     * closed at once; until the future is complete, it cannot be changed.
     *
     * @return the results, when they arrive
     * @throws IllegalStateException if the batch is of a client
     */
    public synchronized CompletableFuture<BatchResults> sendAsync() {
        refuseReentry();
        if (pool == null) {
            throw new IllegalStateException("a batch of a client is sent with send");
        }
        List<Receipt<?>> sent = new ArrayList<>(waiting);
        // The pool asks the trace of the program what is current
        // (TraceContext), and that must not free what is being sent.
        sender = Thread.currentThread();
        try {
            return pool.sendBatch(pointer(), sent, keepPayloads);
        } finally {
            sender = null;
        }
    }

    /**
     * Frees the batch. Closing twice does nothing.
     *
     * @throws IllegalStateException if called from a function the library
     *     calls while this batch is sent
     */
    @Override
    public synchronized void close() {
        refuseReentry();
        handle.close();
    }

    @Override
    public synchronized String toString() {
        return "Batch[" + waiting.size() + " requests]";
    }
}
