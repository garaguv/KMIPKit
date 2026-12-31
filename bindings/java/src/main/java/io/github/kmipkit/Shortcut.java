package io.github.kmipkit;

import java.util.Objects;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.Consumer;

/**
 * A request that a shortcut has started and that is not sent yet: refine it
 * with the methods of its class, then {@link #send()} it. The Rust client's
 * {@code kmipkit::client::Call}; the shortcuts that start one are the
 * methods of {@link Shortcuts} (on a {@link Client}) and of
 * {@link AsyncShortcuts} (on an {@link AsyncPool}).
 *
 * <pre>{@code
 * CreateResponse created = client
 *     .createAesKey(256, KeyPurpose.ENCRYPT)                  // Create, Symmetric Key, AES, 256 bits
 *     .name("backups")                    // + Name
 *     .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
 *     .send();
 * }</pre>
 *
 * <p>A shortcut builds the request of its operation ({@link #request()}), the
 * same object the request form builds by hand
 * ({@code new CreateRequest()...}): what it sends is the same. The type
 * {@code T} is what {@link #send()} returns: the response from a
 * {@link Client} ({@code CreateCall<CreateResponse>}), a
 * {@link java.util.concurrent.CompletableFuture} of it from an
 * {@link AsyncPool} ({@code CreateCall<CompletableFuture<CreateResponse>>}).
 *
 * <p>Besides the request, a shortcut holds the {@link Call} it is sent with
 * ({@link #call(Call)}, {@link #asynchronous(int)},
 * {@link #extensionField(Item)}). It does nothing until it is sent, and can
 * be sent again. It is not safe to change from several threads at once.
 * docs/java/shortcuts.md has every shortcut with its Rust name.
 *
 * @param <Q> the request of the operation
 * @param <T> what {@link #send()} returns
 * @param <S> the class of the shortcut itself, which the refining methods
 *     return
 */
public abstract class Shortcut<Q extends Request<?>, T, S extends Shortcut<Q, T, S>> {
    /**
     * What a shortcut is sent, checked and previewed with: the methods of
     * the {@link Client} or the {@link AsyncPool} that started it.
     */
    record Via<Q, T>(BiFunction<Q, Call, T> send, BiConsumer<Q, Call> validate, BiFunction<Q, Call, String> preview) {}

    private final Q request;
    private final Via<Q, T> via;
    private Call call;

    /** Only the shortcuts of the package extend it. */
    Shortcut(Q request, Via<Q, T> via) {
        this.request = Objects.requireNonNull(request, "request");
        this.via = Objects.requireNonNull(via, "via");
    }

    /** This shortcut, as its own class. */
    abstract S self();

    /**
     * Sends the request with its {@link Call}: the response from a
     * {@link Client}, which waits for it; a {@code CompletableFuture} of it
     * from an {@link AsyncPool}, which does not. Rust: {@code .send()}.
     *
     * @return the response, or its future
     * @throws KmipException from a {@link Client}: if the request could not be
     *     sent, or the server refused it (from an {@link AsyncPool}, the
     *     future fails with it instead)
     */
    public T send() {
        return via.send().apply(request, call);
    }

    /**
     * The request as it would be sent: to put it in a {@link Batch}, send it
     * later with {@link Client#send(Request, Call)}, or keep it. It is the
     * object this shortcut fills, not a copy: changing it changes what this
     * shortcut sends. The fields of {@link #call(Call)} are not in it.
     * Rust: {@code .request()} and {@code .into_request()}.
     *
     * @return the request
     */
    public Q request() {
        return request;
    }

    /**
     * Changes any field of the request, for what no method of this
     * shortcut covers:
     * {@code client.locate().with(request -> request.storageStatusMask(StorageStatusMask.ARCHIVAL_STORAGE))}.
     * Rust: {@code .with(change)}.
     *
     * @param change what to do to the request
     * @return this shortcut
     */
    public S with(Consumer<? super Q> change) {
        change.accept(request);
        return self();
    }

    /**
     * Sends the request with {@code call}: whether the server may perform
     * it asynchronously, fields of a vendor, and the settings of this call
     * where servers differ ({@code new Call().maskNames(MaskNames.NUMBER)}).
     * It replaces the call given before, if any; {@link #asynchronous(int)}
     * and {@link #extensionField(Item)} change it afterwards. Rust: the
     * settings of a call, {@code .mask_names(...)}...
     *
     * @param call what the request is sent with, or null for nothing more
     * @return this shortcut
     */
    public S call(Call call) {
        this.call = call;
        return self();
    }

    /** The call, made if there is none yet. */
    private Call callMade() {
        if (call == null) {
            call = new Call();
        }
        return call;
    }

    /**
     * Whether the server may perform the request asynchronously:
     * {@link Call#asynchronous(int)} of the call of this shortcut (made if
     * there is none). A server that takes the request without performing it
     * yet answers {@link ErrorKind#PENDING}. Rust: {@code .asynchronous(indicator)}.
     *
     * @param indicator a value of {@link io.github.kmipkit.spec.AsynchronousIndicator}
     * @return this shortcut
     */
    public S asynchronous(int indicator) {
        callMade().asynchronous(indicator);
        return self();
    }

    /**
     * Adds a field of a vendor after the fields of KMIP:
     * {@link Call#extension(Item)} of the call of this shortcut (made if
     * there is none). Not in {@link #request()}. For a vendor's
     * <em>attribute</em>, the {@code attribute(Item)} of the shortcuts that
     * take attributes. Rust: {@code .extension_field(item)}.
     *
     * @param field the field
     * @return this shortcut
     */
    public S extensionField(Item field) {
        callMade().extension(field);
        return self();
    }

    /**
     * Checks, without sending anything, everything about the request that
     * needs no server ({@link Client#validateRequest(Request, Call)}).
     * Sending makes the same checks. Rust: {@code .validate()}.
     *
     * @throws KmipException if it would be refused
     */
    public void validate() {
        via.validate().accept(request, call);
    }

    /**
     * The whole message {@link #send()} would send, as readable text without
     * the values that may be secret ({@link Client#previewRequest(Request, Call)}),
     * after the checks of {@link #validate()}. Nothing is sent. Rust:
     * {@code .preview()}.
     *
     * @return the message as text
     * @throws KmipException if it would be refused
     */
    public String preview() {
        return via.preview().apply(request, call);
    }

    /** The class, the request and the call, if any; without the bytes they hold. */
    @Override
    public String toString() {
        return getClass().getSimpleName() + "[" + request + (call == null ? "" : ", " + call) + "]";
    }
}
