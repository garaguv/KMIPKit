package io.github.kmipkit;

import java.util.Objects;

/**
 * An object being retired: what {@link Client#retire(String, Item)} returns
 * (a client of a {@link Pool} too), and {@link AsyncPool#retire(String, Item)}.
 * Rust: {@code kmipkit::client::Retire}.
 *
 * <p>Retiring is a convenience of this library over standard operations, not
 * an operation of KMIP. KMIP destroys an object only in the Pre-Active or
 * Deactivated state (KMIP 2.1 &sect;6.1.15), and a Compromised one becomes
 * Destroyed Compromised (the state model, &sect;4.57), so an Active object
 * must be revoked first; and a server may refuse to revoke an object that is
 * not Active (Cosmian KMS 5.30.0 refuses it for a Pre-Active one, unless
 * the reason is a compromise). So {@link #send()} sends, in this order, each
 * in a message of its own:
 *
 * <ol>
 * <li><em>Get Attributes</em> of the object's <em>State</em>, unless
 *     {@link #state(int)} gave it. Only the state is read: an attribute of
 *     the answer that cannot be read is set aside
 *     ({@link UnreadableAttributes#KEEP}) whatever the options say;</li>
 * <li>only if the state is <em>Active</em>, <em>Revoke</em> with the reason;
 *     in KMIP 3.0, where <em>Revoke</em> always makes the object Compromised
 *     (&sect;6.1.51), <em>Deactivate</em> unless the reason is a compromise,
 *     with the message of the reason or the name of its code;</li>
 * <li><em>Destroy</em>, whose response {@link #send()} returns.</li>
 * </ol>
 *
 * <p>An object whose state the server does not give is destroyed without
 * revoking it. The first request that fails ends the call with its error, and
 * what was done stays done: an object revoked and not destroyed is
 * Deactivated (or Compromised, as the reason says). Since it is several
 * messages, it has no request of its own and cannot be added to a batch.
 *
 * <pre>{@code
 * Item reason = Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION);
 * client.retire(key, reason).send();
 * // A program that knows the state saves the Get Attributes.
 * client.retire(other, reason).state(State.ACTIVE).send();
 * // Without waiting: the requests are sent one after the other on a
 * // connection of the pool, and the future completes with the last answer.
 * CompletableFuture<DestroyResponse> retired = pool.retire(key, reason).send();
 * }</pre>
 *
 * <p>It does nothing until it is sent. Over C: {@code kmip_retire},
 * {@code kmip_async_retire}.
 *
 * @param <T> what {@link #send()} returns: the response from a
 *     {@link Client} ({@code RetireCall<DestroyResponse>}), a
 *     {@link java.util.concurrent.CompletableFuture} of it from an
 *     {@link AsyncPool} ({@code RetireCall<CompletableFuture<DestroyResponse>>})
 */
public final class RetireCall<T> {
    /** What sends it: the {@link Client} or the {@link AsyncPool} that started it. */
    @FunctionalInterface
    interface Sender<T> {
        T send(String id, Item reason, int state);
    }

    private final Sender<T> sender;
    private final String id;
    private final Item reason;
    private int state;

    RetireCall(Sender<T> sender, String id, Item reason) {
        this.sender = Objects.requireNonNull(sender, "sender");
        this.id = Objects.requireNonNull(id, "id");
        this.reason = Objects.requireNonNull(reason, "reason");
    }

    /**
     * The object's state, as the program knows it: no <em>Get Attributes</em>
     * is sent, and the object is revoked only if it is
     * {@link io.github.kmipkit.spec.State#ACTIVE}. Rust: {@code .state(state)}.
     *
     * @param state a value of {@link io.github.kmipkit.spec.State}; 0 reads it
     *     from the server, as when this is not called
     * @return this call
     */
    public RetireCall<T> state(int state) {
        this.state = state;
        return this;
    }

    /**
     * Sends the requests (above) and returns the response to <em>Destroy</em>:
     * from a {@link Client}, once it arrives; from an {@link AsyncPool}, at
     * once, as a future that completes with it. Rust: {@code .send()}.
     *
     * @return the response to <em>Destroy</em>, or its future
     * @throws KmipException if one of the requests could not be sent, or the
     *     server refused it; or ({@link ErrorKind#INVALID_ARGUMENT}, nothing
     *     sent) if the reason is not a <em>Revocation Reason</em>. From an
     *     {@link AsyncPool}, the future fails with it instead.
     */
    public T send() {
        return sender.send(id, reason, state);
    }

    @Override
    public String toString() {
        return Show.structure("RetireCall", "id", id, "state", state == 0 ? null : state);
    }
}
