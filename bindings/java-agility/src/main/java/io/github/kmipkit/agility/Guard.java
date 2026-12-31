package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateKeyPairRequest;
import io.github.kmipkit.CreateKeyPairResponse;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.CreateResponse;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.RequestHook;
import io.github.kmipkit.Verdict;
import io.github.kmipkit.agility.Steps.Sender;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Policies applied to every request of the clients it is the request hook
 * of ({@link #hook()}), and keys made by recipe ({@link #createKey}). Its
 * methods may be called from any thread. Closed, it refuses every request a
 * client still sends through it; a call under way in another thread ends
 * first, and then it is freed. A guard of a store keeps the store
 * alive, so that it keeps following it.
 *
 * <pre>{@code
 * try (Policy policy = Policy.fromFile(Path.of("payments.yaml"));
 *      Guard guard = Guard.of(policy, Mode.ENFORCE);
 *      Client client = Client.connect(options.requestHook(guard.hook()))) {
 *     Created key = guard.createKey(client, "payments-dek", "orders-2026");
 * }
 * }</pre>
 */
@SuppressWarnings("restricted")
public final class Guard extends Owned {
    /** The namespace of the mark in an <em>Application Specific Information</em>. */
    public static final String TAG_NAMESPACE = "kmipkit-agility";
    /** The vendor of the mark as a vendor attribute. */
    public static final String TAG_VENDOR = "kmipkit";
    /** The name of the mark as a vendor attribute. */
    public static final String TAG_ATTRIBUTE = "agility-policy";
    /** What the name of the public key of a pair ends with. */
    public static final String PUBLIC_SUFFIX = "-public";
    /** What is added to a name while {@link #migrate} makes the new key. */
    public static final String MIGRATING_SUFFIX = "-migrating";

    private static final MemorySegment UPCALL;

    static {
        try {
            UPCALL = Native.upcall(
                MethodHandles.lookup().findStatic(Guard.class, "found",
                    MethodType.methodType(void.class, MemorySegment.class, MemorySegment.class)),
                FunctionDescriptor.ofVoid(ADDRESS, ADDRESS));
        } catch (ReflectiveOperationException impossible) {
            throw new AssertionError(impossible);
        }
    }

    private final Listening<Finding> listening;
    /** The store it follows, kept alive while it is. */
    @SuppressWarnings("unused")
    private final Store store;

    Guard(MemorySegment pointer) {
        this(pointer, new Listening<>(), null);
    }

    Guard(MemorySegment pointer, Store store) {
        this(pointer, new Listening<>(), store);
    }

    // Collected without close(), it forgets its listener too.
    private Guard(MemorySegment pointer, Listening<Finding> listening, Store store) {
        super(pointer, Native.GUARD_FREE, listening.forget());
        this.listening = listening;
        this.store = store;
    }

    /**
     * A guard with {@code policy} (copied: close yours when you like) in
     * {@code mode}.
     *
     * @param policy the policy
     * @param mode the mode
     * @return the guard
     */
    public static Guard of(Policy policy, Mode mode) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.GUARD_NEW.invokeExact(
                policy.pointer(), mode.number(), out, error), policy);
            return new Guard(out.get(ADDRESS, 0));
        }
    }

    /**
     * Puts {@code policy} (copied) in force, alone, for the requests from now on.
     *
     * @param policy the policy
     */
    public void setPolicy(Policy policy) {
        try (Arena arena = Arena.ofConfined()) {
            Native.check(arena, error -> (int) Native.GUARD_SET_POLICY.invokeExact(
                pointer(), policy.pointer(), error), this, policy);
        }
    }

    /**
     * Changes the mode for the requests from now on.
     *
     * @param mode the mode
     */
    public void setMode(Mode mode) {
        try (Arena arena = Arena.ofConfined()) {
            Native.check(arena, error -> (int) Native.GUARD_SET_MODE.invokeExact(
                pointer(), mode.number(), error), this);
        }
    }

    /**
     * The mode.
     *
     * @return the mode
     */
    public Mode mode() {
        return holding(() -> Mode.of((int) Native.get(Native.GUARD_MODE, pointer())));
    }

    /**
     * Changes where the guard writes which policies each object was made
     * under; {@link PolicyTag#APPLICATION_SPECIFIC_INFORMATION} by default.
     *
     * @param tag where
     */
    public void setTag(PolicyTag tag) {
        try (Arena arena = Arena.ofConfined()) {
            Native.check(arena, error -> (int) Native.GUARD_SET_TAG.invokeExact(
                pointer(), tag.number(), error), this);
        }
    }

    /**
     * Where the guard writes the mark.
     *
     * @return where
     */
    public PolicyTag tag() {
        return holding(() -> PolicyTag.of((int) Native.get(Native.GUARD_TAG, pointer())));
    }

    /**
     * The policies in force, by name.
     *
     * @return copies of them, for the caller to close
     */
    public List<Policy> policies() {
        // Taken at once: a store may change them between two calls.
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.GUARD_POLICIES.invokeExact(pointer(), out, error), this);
            MemorySegment stored = out.get(ADDRESS, 0);
            try {
                long count = (long) Native.get(Native.STORED_COUNT, stored);
                List<Policy> policies = new ArrayList<>();
                for (long index = 0; index < count; index++) {
                    policies.add(Policy.copy((MemorySegment) Native.get(Native.STORED_POLICY, stored, index)));
                }
                return List.copyOf(policies);
            } finally {
                Native.run(Native.STORED_FREE, stored);
            }
        }
    }

    /**
     * Calls {@code listener} with every finding from now on, on the thread
     * that sends the request, before it is sent; null stops it, and once
     * that returns, or once the guard is freed, the old listener is called
     * no more. It must be quick and must not block; what it throws is
     * ignored. It may use its guard (a request of its own is decided, and
     * its findings told, on the same thread), but not change any
     * listener, its own or another's ({@link AgilityException#INVALID_ARGUMENT}) nor close it.
     *
     * @param listener the listener, or null
     */
    public void onFinding(Consumer<Finding> listener) {
        listening.set(this, Native.GUARD_ON_FINDING, UPCALL, listener);
    }

    /** The upcall: a finding for the listener {@code user}. */
    private static void found(MemorySegment user, MemorySegment pointer) {
        try {
            Consumer<Finding> listener = Listening.of(user);
            if (listener == null) {
                return;
            }
            MemorySegment finding = pointer.reinterpret(Native.FINDING.byteSize());
            listener.accept(new Finding(
                text(finding, "policy"),
                text(finding, "rule"),
                Finding.Kind.of(finding.get(JAVA_INT, Native.offset(Native.FINDING, "kind"))),
                finding.get(JAVA_INT, Native.offset(Native.FINDING, "operation")),
                text(finding, "message"),
                finding.get(JAVA_BOOLEAN, Native.offset(Native.FINDING, "enforced"))));
        } catch (Throwable failure) {
            Listening.failed("a listener of findings failed; the request goes on", failure);
        }
    }

    /** The text field {@code field} of a finding. */
    private static String text(MemorySegment finding, String field) {
        return Native.text(finding.get(ADDRESS, Native.offset(Native.FINDING, field)));
    }

    /**
     * What the policies say of {@code message}: the request hook's answer.
     *
     * @param message the request message
     * @return to send it, refuse it, or send another in its place
     */
    public Verdict decide(Item message) {
        byte[] bytes = message.encode(Encoding.TTLV);
        // The request may carry key material: wiped however this ends.
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment decision = arena.allocate(Native.DECISION);
            decision.set(JAVA_LONG, 0, Native.DECISION.byteSize());
            MemorySegment data = arena.allocateFrom(JAVA_BYTE, bytes);
            try {
                Native.check(arena, error -> (int) Native.GUARD_DECIDE.invokeExact(
                    pointer(), data, (long) bytes.length, decision, error), this);
            } finally {
                data.fill((byte) 0);
            }
            try {
                return verdict(
                    decision.get(JAVA_INT, Native.offset(Native.DECISION, "verdict")),
                    Native.text(decision.get(ADDRESS, Native.offset(Native.DECISION, "reason"))),
                    () -> Native.bytes(
                        decision.get(ADDRESS, Native.offset(Native.DECISION, "message")),
                        decision.get(JAVA_LONG, Native.offset(Native.DECISION, "message_len"))));
            } finally {
                Native.run(Native.DECISION_FREE, decision);
            }
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /** Whether a key request of {@code kind} is of a key (1), not of a pair (2); any other is refused. */
    static boolean isKey(int kind) {
        if (kind != 1 && kind != 2) {
            throw new AgilityException(AgilityException.INTERNAL,
                "kmipkit-agility: a kind of key request this package does not know (" + kind + ")", 0, 0, "");
        }
        return kind == 1;
    }

    /**
     * The verdict of the guard's: sent as written only when it says so (0),
     * filled (2) with {@code message}; any other is refused, one this
     * package does not know too.
     */
    static Verdict verdict(int verdict, String reason, Supplier<byte[]> message) {
        if (verdict == 0) {
            return Verdict.send();
        }
        if (verdict == 2) {
            byte[] filled = message.get();
            try {
                return Verdict.fill(Item.decode(Encoding.TTLV, filled));
            } finally {
                // The message to send may carry a key.
                Arrays.fill(filled, (byte) 0);
            }
        }
        return Verdict.refuse(reason != null
            ? reason : "kmipkit-agility: a verdict this package does not know (" + verdict + ")");
    }

    /**
     * The request hook of this guard, for {@code ClientOptions.requestHook}
     * or {@code Client.setRequestHook}. A message the guard cannot read is
     * refused, not sent: the policies are always followed. Close the client
     * first: once the guard is closed, every request is refused.
     *
     * @return the hook
     */
    public RequestHook hook() {
        return this::decide;
    }

    /**
     * The request {@link #createKey} sends: the key the recipe {@code recipe}
     * says, named {@code name}, in the KMIP version {@code version}, with
     * the mark of the policies.
     *
     * @param recipe the recipe's name
     * @param name the key's name (of a pair, the private key's)
     * @param version the KMIP version of the client it is sent with
     * @return the request
     * @throws AgilityException {@link AgilityException#REFUSED} if no policy
     *     in force has the recipe, or its policy is deprecated
     */
    public KeyRequest keyRequest(String recipe, String name, KmipVersion version) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment made = arena.allocate(Native.KEY_REQUEST);
            made.set(JAVA_LONG, 0, Native.KEY_REQUEST.byteSize());
            Native.check(arena, error -> (int) Native.GUARD_KEY_REQUEST.invokeExact(
                pointer(), Native.c(arena, recipe), Native.c(arena, name), version.number(), made, error), this);
            try {
                return request(made);
            } finally {
                Native.run(Native.KEY_REQUEST_FREE, made);
            }
        }
    }

    /** The request the library wrote in {@code made}. */
    static KeyRequest request(MemorySegment made) {
        Attributes attributes = attributes(made, "attributes");
        if (isKey(made.get(JAVA_INT, Native.offset(Native.KEY_REQUEST, "kind")))) {
            return new KeyRequest.Key(new CreateRequest()
                .objectType(made.get(JAVA_INT, Native.offset(Native.KEY_REQUEST, "object_type")))
                .attributes(attributes));
        }
        return new KeyRequest.Pair(new CreateKeyPairRequest()
            .commonAttributes(attributes)
            .privateKeyAttributes(attributes(made, "private_key_attributes"))
            .publicKeyAttributes(attributes(made, "public_key_attributes")));
    }

    /** The list of attributes in the field {@code field} of a key request; null if empty. */
    private static Attributes attributes(MemorySegment made, String field) {
        byte[] bytes = Native.bytes(
            made.get(ADDRESS, Native.offset(Native.KEY_REQUEST, field)),
            made.get(JAVA_LONG, Native.offset(Native.KEY_REQUEST, field + "_len")));
        if (bytes.length == 0) {
            return null;
        }
        return attributes(Item.decode(Encoding.TTLV, bytes).children());
    }

    static Attributes attributes(List<Item> items) {
        Attributes attributes = new Attributes();
        items.forEach(attributes::addItem);
        return attributes;
    }

    /**
     * Makes the key the recipe {@code recipe} of a policy in force says,
     * named {@code name} (a pair: the private key {@code name}, the public
     * key {@code name} + {@value #PUBLIC_SUFFIX}).
     *
     * @param client the client to send it with; this guard should be its hook
     * @param recipe the recipe's name
     * @param name the key's name
     * @return what was made
     * @throws AgilityException {@link AgilityException#REFUSED} if no policy
     *     in force has the recipe, before anything is sent;
     *     {@link AgilityException#INTERNAL} if the server named it with no
     *     text: it may have made the key
     */
    public Created createKey(Client client, String recipe, String name) {
        KeyRequest request = keyRequest(recipe, name, client.version());
        if (request instanceof KeyRequest.Key key) {
            CreateResponse response = client.send(key.create());
            return new Created(made(response.uniqueIdentifier()), null);
        }
        CreateKeyPairResponse response = client.send(((KeyRequest.Pair) request).createKeyPair());
        return new Created(
            made(response.privateKeyUniqueIdentifier()), made(response.publicKeyUniqueIdentifier()));
    }

    /**
     * {@link #createKey} over the connections of {@code pool}: no thread
     * waits.
     *
     * @param pool the asynchronous pool, whose hook this guard should be
     * @param recipe the name of the recipe
     * @param name the name of the new key
     * @return the new key
     */
    public CompletableFuture<Created> createKeyAsync(AsyncPool pool, String recipe, String name) {
        KeyRequest request;
        try {
            request = keyRequest(recipe, name, pool.version());
        } catch (AgilityException refused) {
            // As the other asynchronous functions: who waits is told, and nothing is thrown here.
            return CompletableFuture.failedFuture(refused);
        }
        if (request instanceof KeyRequest.Key key) {
            return Steps.Stoppable.sent(pool.send(key.create()))
                .then(response -> new Created(made(response.uniqueIdentifier()), null));
        }
        return Steps.Stoppable.sent(pool.send(((KeyRequest.Pair) request).createKeyPair()))
            .then(response -> new Created(
                made(response.privateKeyUniqueIdentifier()), made(response.publicKeyUniqueIdentifier())));
    }

    /** {@code id}, the key of an answer, which has to have a text. */
    static Id named(Id id) {
        if (id == null || id.text() == null || id.text().isEmpty()) {
            throw new IllegalArgumentException("the answer does not name the key");
        }
        return id;
    }

    /** The identifier of a key made, as the server wrote it; one that is no text, or empty, is refused. */
    private static Id made(Id id) {
        if (id == null || id.text() == null || id.text().isEmpty()) {
            throw new AgilityException(AgilityException.INTERNAL,
                "kmipkit-agility: the server named the key it made with " + id + ", which is no identifier", 0, 0, "");
        }
        return id;
    }

    /**
     * The <em>Unique Identifier</em> of the <em>Active</em> key named
     * {@code name}; of a pair, the private key's, and {@code name} +
     * {@value #PUBLIC_SUFFIX} leads to the public one. It asks the server
     * each time, so it follows a rotation.
     *
     * @param client the client that sends each request, which its hook sees,
     *     as in the methods that follow
     * @param name the key's name
     * @return its identifier, as the server wrote it: {@link Id#reference} if as a <em>Reference</em> of KMIP 3.0
     * @throws AgilityException {@link AgilityException#NOT_FOUND} or
     *     {@link AgilityException#SEVERAL} if it is not one key;
     *     {@link AgilityException#NOT_KNOWN} if the server did not look at the name
     */
    public Id key(Client client, String name) {
        return Steps.now(key(Sender.of(client), name));
    }

    /**
     * {@link #key} over the connections of {@code pool}: no thread waits.
     *
     * @param pool the asynchronous pool
     * @param name the key's name
     * @return its <em>Unique Identifier</em>, or the failures of {@link #key}
     */
    public CompletableFuture<Id> keyAsync(AsyncPool pool, String name) {
        return key(Sender.of(pool), name);
    }

    /**
     * {@link #key} a request at a time, that the program sends. From 1.6.0 on.
     *
     * @param version the version of KMIP of the client that sends them
     * @param name the key's name
     * @return the task, with nothing sent yet
     */
    public Steps<Id> keySteps(KmipVersion version, String name) {
        return Steps.of(version, sender -> key(sender, name));
    }

    /**
     * The key in use named {@code name}, or a new one that the recipe {@code recipe} says if nobody has the
     * name: for a program that starts and wants its key. The key was read, and it is <em>Active</em> and
     * compared with the recipe. Unlike {@link #createKey}, which leaves a key <em>Pre-Active</em>, this one
     * gives it <em>Active</em>. Symmetric keys only. From 2.0.0 on.
     *
     * <p>What is compared with the recipe: the type, the algorithm, the length and the usage mask;
     * <em>Sensitive</em> and <em>Extractable</em>, if it says them; a <em>Protection Storage Mask</em> or a
     * <em>NIST Key Type</em> that the server gives; and the recipe that the mark of the key names. Nothing else
     * that the recipe sets is, as an <em>Object Group</em>: the server or somebody may have changed it since.
     *
     * <p>It never destroys, renames nor activates what another made, and what it made stays. Nothing is made
     * if an archived object has the name, or if a key waits for it ({@link AgilityException#UNFINISHED}):
     * {@link #migrate}, called again, ends that. More than 16 objects with the name are a
     * {@link AgilityException#NOT_KNOWN}.
     *
     * <p>KMIP has no request that makes a key only if there is none. Where names are unique, as KMIP says, two
     * programs at once end with one key. On a server that repeats names (Eviden KMS does) they may make two,
     * and one of them at least gets {@link AgilityException#SEVERAL}: make the keys of such a server from one
     * place, or before the programs start.
     *
     * @param client the client
     * @param recipe the recipe, as it is now
     * @param name the key's name
     * @return the key, and whether this call made it
     * @throws AgilityException as {@link #rotate(Client, String, String)}, and
     *     {@link AgilityException#INTERRUPTED} after a <em>Create</em> whose answer did not come, or if something
     *     failed after it
     */
    public KeyInUse keyOrCreate(Client client, String recipe, String name) {
        return Steps.now(keyOrCreate(Sender.of(client), recipe, name));
    }

    /**
     * {@link #keyOrCreate} over the connections of {@code pool}: no thread waits. To cancel what it returns
     * sends no more: if the server had made the key by then it fails with
     * {@link AgilityException#INTERRUPTED}. From 2.0.0 on.
     *
     * @param pool the asynchronous pool
     * @param recipe the recipe, as it is now
     * @param name the key's name
     * @return the key, or the failures of {@link #keyOrCreate}
     */
    public CompletableFuture<KeyInUse> keyOrCreateAsync(AsyncPool pool, String recipe, String name) {
        return keyOrCreate(Sender.of(pool), recipe, name);
    }

    /**
     * {@link #keyOrCreate} a request at a time, that the program sends. From 2.0.0 on.
     *
     * @param version the version of KMIP of the client that sends them
     * @param recipe the recipe, as it is now
     * @param name the key's name
     * @return the task, with nothing sent yet
     */
    public Steps<KeyInUse> keyOrCreateSteps(KmipVersion version, String recipe, String name) {
        return Steps.of(version, sender -> keyOrCreate(sender, recipe, name));
    }

    private CompletableFuture<KeyInUse> keyOrCreate(Sender sender, String recipe, String name) {
        return Steps.start(this, sender, Steps.KEY_OR_CREATE, recipe, name, null)
            .then(done -> new KeyInUse(done.key(), done.created(), done.left()));
    }

    private CompletableFuture<Id> key(Sender sender, String name) {
        return Steps.start(this, sender, Steps.KEY, null, name, null).then(Steps.Done::key);
    }

    /**
     * {@link #rotate(Client, String, String, Duration)} without an
     * <em>Offset</em>: the new key is <em>Active</em> at once.
     *
     * @param client the client
     * @param recipe the recipe the key was made by
     * @param name the key's name
     * @return what was done
     */
    public Rotated rotate(Client client, String recipe, String name) {
        return rotate(client, recipe, name, null);
    }

    /**
     * Gives the key named {@code name}, made as the recipe {@code recipe}
     * says, new material with <em>Re-key</em> (<em>Re-key Key Pair</em> for
     * a pair): a new key that has its name. The old one is left as the
     * server leaves it.
     *
     * <p>Look at {@link Rotated#problems()}: once the server made the new
     * key this does not fail, whatever the requests that follow throw (the
     * connection lost, the client closed, a hook that refuses). Before it,
     * it throws {@link AgilityException}, or what the request threw. If that
     * was the <em>Re-key</em>, and not a refusal, the server may have made
     * the key: ask {@link #key} before trying again.
     *
     * @param client the client
     * @param recipe the recipe the key was made by
     * @param name the key's name
     * @param offset after how long the new key is <em>Active</em>, in whole
     *     seconds; null for at once
     * @return what was done
     * @throws AgilityException {@link AgilityException#NOT_FOUND},
     *     {@link AgilityException#SEVERAL}, {@link AgilityException#NOT_AS_RECIPE},
     *     {@link AgilityException#NOT_KNOWN} or {@link AgilityException#EXPIRED};
     *     {@link AgilityException#REFUSED} if no policy in force has the recipe
     */
    public Rotated rotate(Client client, String recipe, String name, Duration offset) {
        return Steps.now(rotated(Sender.of(client), Steps.ROTATE, recipe, name, offset));
    }

    /**
     * {@link #rotate(Client, String, String, Duration)} over the connections
     * of {@code pool}: no thread waits. To cancel what it returns stops the
     * rotation before its next request; if there is a new key already, it
     * gives what was done, with what was not in its problems.
     *
     * @param pool the asynchronous pool
     * @param recipe the recipe the key was made by
     * @param name the key's name
     * @param offset as in {@code rotate}; null for at once
     * @return what was done, or the failures of {@code rotate}
     */
    public CompletableFuture<Rotated> rotateAsync(AsyncPool pool, String recipe, String name, Duration offset) {
        return rotated(Sender.of(pool), Steps.ROTATE, recipe, name, offset);
    }

    /**
     * {@link #rotate(Client, String, String, Duration)} a request at a time, that the program sends. From 1.6.0 on.
     *
     * @param version the version of KMIP of the client that sends them
     * @param recipe the recipe the key was made by
     * @param name the key's name
     * @param offset how long until the new key is <em>Active</em>; null for at once
     * @return the task, with nothing sent yet
     */
    public Steps<Rotated> rotateSteps(KmipVersion version, String recipe, String name, Duration offset) {
        return Steps.of(version, sender -> rotated(sender, Steps.ROTATE, recipe, name, offset));
    }

    /** A task that replaces a key: what it did, or null if the key is as it should be. */
    private CompletableFuture<Rotated> rotated(Sender sender, int kind, String recipe, String name, Duration offset) {
        return Steps.start(this, sender, kind, recipe, name, offset(offset))
            .then(done -> done.json() == null ? null : Rotated.of(done.json()));
    }

    /**
     * {@link #rotateIfDue(Client, String, String, Duration)} without an
     * <em>Offset</em>.
     *
     * @param client the client
     * @param recipe the recipe the key was made by
     * @param name the key's name
     * @return what was done, or null if the key is not due
     */
    public Rotated rotateIfDue(Client client, String recipe, String name) {
        return rotateIfDue(client, recipe, name, null);
    }

    /**
     * {@link #rotate(Client, String, String, Duration)} if the key is older
     * than the {@code rotate_every} of its recipe. Nothing calls it by
     * itself: call it from one program, or one scheduled task.
     *
     * @param client the client
     * @param recipe the recipe the key was made by
     * @param name the key's name
     * @param offset as in {@link #rotate(Client, String, String, Duration)}
     * @return what was done; null if the key is not due, or its recipe has
     *     no {@code rotate_every}
     */
    public Rotated rotateIfDue(Client client, String recipe, String name, Duration offset) {
        return Steps.now(rotated(Sender.of(client), Steps.ROTATE_IF_DUE, recipe, name, offset));
    }

    /**
     * {@link #rotateIfDue(Client, String, String, Duration)} over the
     * connections of {@code pool}: no thread waits.
     *
     * @param pool the asynchronous pool
     * @param recipe the recipe the key was made by
     * @param name the key's name
     * @param offset as in {@code rotate}; null for at once
     * @return what was done; null if the key is not due, or its recipe has
     *     no {@code rotate_every}
     */
    public CompletableFuture<Rotated> rotateIfDueAsync(AsyncPool pool, String recipe, String name, Duration offset) {
        return rotated(Sender.of(pool), Steps.ROTATE_IF_DUE, recipe, name, offset);
    }

    /**
     * {@link #rotateIfDue(Client, String, String, Duration)} a request at a time, that the program sends. From 1.6.0 on.
     *
     * @param version the version of KMIP of the client that sends them
     * @param recipe the recipe the key was made by
     * @param name the key's name
     * @param offset how long until the new key is <em>Active</em>; null for at once
     * @return the task, with nothing sent yet
     */
    public Steps<Rotated> rotateIfDueSteps(KmipVersion version, String recipe, String name, Duration offset) {
        return Steps.of(version, sender -> rotated(sender, Steps.ROTATE_IF_DUE, recipe, name, offset));
    }

    /** What gives a task its <em>Offset</em>, in seconds as an unsigned number; null for null. */
    private static BiConsumer<Arena, MemorySegment> offset(Duration offset) {
        if (offset == null) {
            return null;
        }
        int seconds = seconds(offset);
        return (arena, task) ->
            task.set(ADDRESS, Native.offset(Native.TASK, "offset"), arena.allocateFrom(JAVA_INT, seconds));
    }

    /** An <em>Offset</em> in seconds, as an unsigned number. */
    static int seconds(Duration offset) {
        if (offset.isNegative() || offset.toSeconds() >>> 32 != 0) {
            throw new IllegalArgumentException("offset is negative or too long: " + offset);
        }
        return (int) offset.toSeconds();
    }

    /**
     * {@link #inventory(Client, int)} with pages of 500 keys.
     *
     * @param client the client
     * @return the keys
     */
    public Inventory inventory(Client client) {
        return inventory(client, 0);
    }

    /**
     * The keys {@code client} sees, and of each, which policies it was made
     * under, whether the rules would allow it today and whether it is due to
     * rotate. It only reads: a <em>Locate</em> for each page, then a request
     * for each key. It fails only if the keys cannot be listed.
     *
     * @param client the client
     * @param pageSize how many keys each <em>Locate</em> asks for; 0 for 500
     * @return the keys
     */
    public Inventory inventory(Client client, int pageSize) {
        return inventory(client, pageSize, null);
    }

    /**
     * {@link #inventory(Client, int)} with a time limit of its own. From 1.6.0 on.
     *
     * @param client the client
     * @param pageSize how many keys each <em>Locate</em> asks for; 0 for 500
     * @param timeLimit how long it may take in all; null or zero for an hour, and negative for as long as it
     *     takes. If the server has not ended its list by then, it fails; if it has, those left have their
     *     {@link InventoryKey#error()}
     * @return the keys
     */
    public Inventory inventory(Client client, int pageSize, Duration timeLimit) {
        return Steps.now(Steps.inventory(this, Sender.of(client), pageSize, timeLimit));
    }

    /**
     * {@link #inventory(Client, int)} over the connections of {@code pool}:
     * no thread waits.
     *
     * @param pool the asynchronous pool
     * @param pageSize how many keys each <em>Locate</em> asks for; 0 for 500
     * @return the keys
     */
    public CompletableFuture<Inventory> inventoryAsync(AsyncPool pool, int pageSize) {
        return inventoryAsync(pool, pageSize, null);
    }

    /**
     * {@link #inventory(Client, int, Duration)} over the connections of {@code pool}: no thread waits. From
     * 1.6.0 on.
     *
     * @param pool the asynchronous pool
     * @param pageSize how many keys each <em>Locate</em> asks for; 0 for 500
     * @param timeLimit how long it may take in all; null or zero for an hour, and negative for as long as it takes
     * @return the keys
     */
    public CompletableFuture<Inventory> inventoryAsync(AsyncPool pool, int pageSize, Duration timeLimit) {
        return Steps.inventory(this, Sender.of(pool), pageSize, timeLimit);
    }

    /**
     * {@link #inventory(Client, int, Duration)} a request at a time, that the program sends. From 1.6.0 on.
     *
     * @param version the version of KMIP of the client that sends them
     * @param pageSize how many each <em>Locate</em> asks for; 0 for 500
     * @param timeLimit how long it may take in all; null or zero for an hour, and negative for as long as it takes
     * @return the task, with nothing sent yet
     */
    public Steps<Inventory> inventorySteps(KmipVersion version, int pageSize, Duration timeLimit) {
        return Steps.of(version, sender -> Steps.inventory(this, sender, pageSize, timeLimit));
    }

    /**
     * Replaces the <em>Active</em> key named {@code name} with a new one,
     * made as the recipe says now, if it is not what the recipe says (its
     * algorithm, length or usage mask, of either key of a pair). The old key
     * is left <em>Active</em> and without the name, for the data under it
     * ({@link #reencrypt}); nothing here revokes or destroys a key.
     *
     * <p>Look at {@link Rotated#problems()}: once the server made the new key
     * this does not fail. With {@link RotationProblem.Kind#NAME_NOT_MOVED} it
     * stopped before its end: call it again, and it goes on with the same
     * key. While the name moves, for a moment no key has it.
     *
     * <p>A new pair of Ed25519, Ed448, ML-DSA or SLH-DSA is tried before it gets the name (from 2.0.0 on):
     * it signs a text of the library's own, and the server has to say that the signature is valid, and that
     * it is not of another text. So this program needs to be allowed to <em>Sign</em> and
     * <em>Signature Verify</em>, or to turn the trial off
     * ({@link #migrate(Client, String, String, MigrateOptions)}). {@link #planMigration} says what this
     * would do.
     *
     * <p>If the request that makes the key fails without an answer, the
     * server may have made it: the next call finds it and says so.
     *
     * @param client the client
     * @param recipe the recipe, as it is now
     * @param name the key's name
     * @return what was done; null if the key is already what the recipe says
     * @throws AgilityException as {@link #rotate(Client, String, String)},
     *     and {@link AgilityException#UNFINISHED} if there are keys of an
     *     earlier migration it cannot go on with
     *     ({@link AgilityException#unfinished()})
     */
    public Rotated migrate(Client client, String recipe, String name) {
        return migrate(client, recipe, name, new MigrateOptions());
    }

    /**
     * {@link #migrate(Client, String, String)} with its options. From 2.0.0 on.
     *
     * @param client the client
     * @param recipe the recipe, as it is now
     * @param name the key's name
     * @param options the options
     * @return what was done; null if the key is what the recipe says
     */
    public Rotated migrate(Client client, String recipe, String name, MigrateOptions options) {
        return Steps.now(migrated(Sender.of(client), recipe, name, options));
    }

    /**
     * {@link #migrate} over the connections of {@code pool}: no thread waits.
     * To cancel what it returns stops the migration as in {@link #rotateAsync}.
     *
     * @param pool the asynchronous pool
     * @param recipe the recipe, as it is now
     * @param name the key's name
     * @return what was done; null if the key is what the recipe says
     */
    public CompletableFuture<Rotated> migrateAsync(AsyncPool pool, String recipe, String name) {
        return migrateAsync(pool, recipe, name, new MigrateOptions());
    }

    /**
     * {@link #migrateAsync(AsyncPool, String, String)} with its options. From 2.0.0 on.
     *
     * @param pool the asynchronous pool
     * @param recipe the recipe, as it is now
     * @param name the key's name
     * @param options the options
     * @return what was done; null if the key is what the recipe says
     */
    public CompletableFuture<Rotated> migrateAsync(AsyncPool pool, String recipe, String name,
            MigrateOptions options) {
        return migrated(Sender.of(pool), recipe, name, options);
    }

    /**
     * {@link #migrate} a request at a time, that the program sends. From 1.6.0 on.
     *
     * @param version the version of KMIP of the client that sends them
     * @param recipe the recipe of the new key
     * @param name the key's name
     * @return the task, with nothing sent yet
     */
    public Steps<Rotated> migrateSteps(KmipVersion version, String recipe, String name) {
        return migrateSteps(version, recipe, name, new MigrateOptions());
    }

    /**
     * {@link #migrateSteps(KmipVersion, String, String)} with its options. From 2.0.0 on.
     *
     * @param version the version of KMIP of the client that sends them
     * @param recipe the recipe of the new key
     * @param name the key's name
     * @param options the options
     * @return the task, with nothing sent yet
     */
    public Steps<Rotated> migrateSteps(KmipVersion version, String recipe, String name, MigrateOptions options) {
        return Steps.of(version, sender -> migrated(sender, recipe, name, options));
    }

    private CompletableFuture<Rotated> migrated(Sender sender, String recipe, String name, MigrateOptions options) {
        int without = options.trial() ? 0 : 16;
        return Steps.start(this, sender, Steps.MIGRATE, recipe, name,
                (arena, task) -> task.set(JAVA_INT, Native.offset(Native.TASK, "options"), without))
            .then(done -> done.json() == null ? null : Rotated.of(done.json()));
    }

    /**
     * What {@link #migrate} would do to the key named {@code name}, or null if there is nothing to do. It
     * changes nothing: it only looks for the keys and reads their attributes, and it fails where
     * {@code migrate} would before it makes a key. It is advice: {@code migrate} looks at everything again.
     * From 2.0.0 on.
     *
     * @param client the client
     * @param recipe the recipe, as it is now
     * @param name the key's name
     * @return the plan, or null
     * @throws AgilityException as {@link #migrate}
     */
    public MigrationPlan planMigration(Client client, String recipe, String name) {
        return Steps.now(planned(Sender.of(client), recipe, name));
    }

    /**
     * {@link #planMigration} over the connections of {@code pool}: no thread waits. From 2.0.0 on.
     *
     * @param pool the asynchronous pool
     * @param recipe the recipe, as it is now
     * @param name the key's name
     * @return the plan, or null
     */
    public CompletableFuture<MigrationPlan> planMigrationAsync(AsyncPool pool, String recipe, String name) {
        return planned(Sender.of(pool), recipe, name);
    }

    /**
     * {@link #planMigration} a request at a time, that the program sends. From 2.0.0 on.
     *
     * @param version the version of KMIP of the client that sends them
     * @param recipe the recipe, as it is now
     * @param name the key's name
     * @return the task, with nothing sent yet
     */
    public Steps<MigrationPlan> planMigrationSteps(KmipVersion version, String recipe, String name) {
        return Steps.of(version, sender -> planned(sender, recipe, name));
    }

    private CompletableFuture<MigrationPlan> planned(Sender sender, String recipe, String name) {
        return Steps.start(this, sender, Steps.PLAN_MIGRATION, recipe, name, null)
            .then(done -> done.json() == null ? null : MigrationPlan.of(done.json()));
    }

    /**
     * {@link #reencrypt(Client, String, String, Encrypted, ReencryptOptions)}
     * inside the server, with the key's own <em>Cryptographic
     * Parameters</em>.
     *
     * @param client the client
     * @param recipe the recipe, as it is now
     * @param name the name of the key in use
     * @param data what an old key encrypted
     * @return what to store instead, or null if that key encrypted it already
     */
    public Encrypted reencrypt(Client client, String recipe, String name, Encrypted data) {
        return reencrypt(client, recipe, name, data, new ReencryptOptions());
    }

    /**
     * Encrypts {@code data}, which an old key did, under the key in use named
     * {@code name}, which has to be what the recipe says now. Store what it
     * gives whole before letting go of {@code data}: nothing is given that
     * was not checked, and if it fails {@code data} is as good as before.
     *
     * <p>The plaintext does not leave the server, and the exception is
     * {@link AgilityException#PLAINTEXT_NEEDED} if it cannot do it, as Cosmian
     * KMS 5.30.0. With {@link ReencryptOptions#throughTheClient()} it comes to
     * this program and goes back. It is never given nor logged; the memory of
     * the C libraries is wiped, but not every array of Java it was in, which
     * stay until the garbage collector uses that memory again.
     *
     * @param client the client
     * @param recipe the recipe, as it is now
     * @param name the name of the key in use
     * @param data what an old key encrypted
     * @param options the options
     * @return what to store instead, or null if that key encrypted it already
     * @throws AgilityException {@link AgilityException#PLAINTEXT_NEEDED};
     *     {@link AgilityException#WRONG_DATA} if what the server encrypted is
     *     not the same data; {@link AgilityException#REFUSED}, without
     *     decrypting it, if its key or its parameters are not among those that
     *     {@link ReencryptOptions#oldKeys()} says; or as {@link #rotate(Client, String, String)}
     */
    public Encrypted reencrypt(Client client, String recipe, String name, Encrypted data, ReencryptOptions options) {
        return Steps.now(reencrypt(Sender.of(client), recipe, name, data, options));
    }

    /**
     * {@link #reencrypt(Client, String, String, Encrypted, ReencryptOptions)}
     * over the connections of {@code pool}: no thread waits.
     *
     * @param pool the asynchronous pool
     * @param recipe the recipe, as it is now
     * @param name the name of the key in use
     * @param data what an old key encrypted
     * @param options the options
     * @return what to store instead, or null if that key encrypted it already
     */
    public CompletableFuture<Encrypted> reencryptAsync(AsyncPool pool, String recipe, String name, Encrypted data,
            ReencryptOptions options) {
        return reencrypt(Sender.of(pool), recipe, name, data, options);
    }

    /**
     * {@link #reencrypt(Client, String, String, Encrypted, ReencryptOptions)} a request at a time, that the program sends. From 1.6.0 on.
     *
     * @param version the version of KMIP of the client that sends them
     * @param recipe the recipe of the key in use
     * @param name the key's name
     * @param data the data, which an old key encrypted
     * @param options how it is done
     * @return the task, with nothing sent yet
     */
    public Steps<Encrypted> reencryptSteps(KmipVersion version, String recipe, String name, Encrypted data,
            ReencryptOptions options) {
        return Steps.of(version, sender -> reencrypt(sender, recipe, name, data, options));
    }

    private CompletableFuture<Encrypted> reencrypt(Sender sender, String recipe, String name, Encrypted data,
            ReencryptOptions options) {
        return Steps.start(this, sender, Steps.REENCRYPT, recipe, name, (arena, task) -> {
            task.set(ADDRESS, Native.offset(Native.TASK, "encrypted"), Steps.c(arena, data));
            Steps.put(arena, task, Native.TASK, "cryptographic_parameters", options.cryptographicParameters());
            task.set(JAVA_INT, Native.offset(Native.TASK, "options"), options.throughTheClient() ? 1 : 0);
            List<OldKey> keys = options.oldKeys();
            if (!keys.isEmpty()) {
                MemorySegment all = arena.allocate(ADDRESS, keys.size());
                for (int index = 0; index < keys.size(); index++) {
                    all.setAtIndex(ADDRESS, index, Steps.c(arena, keys.get(index)));
                }
                task.set(ADDRESS, Native.offset(Native.TASK, "old_keys"), all);
                task.set(JAVA_LONG, Native.offset(Native.TASK, "old_keys_count"), keys.size());
            }
        }).then(Steps.Done::encrypted);
    }

    /**
     * Signs {@code data} with the keys in use of two recipes, of different
     * kinds (algorithm or length), for the program to keep both signatures.
     * If either fails it fails, and gives none.
     *
     * @param client the client
     * @param keys the two keys
     * @param data what to sign: it may be empty, and not null
     * @return the two signatures, in the order of {@code keys}
     * @throws AgilityException {@link AgilityException#REFUSED} if the two are
     *     of one kind; or as {@link #rotate(Client, String, String)}
     */
    public List<KeySignature> signDual(Client client, List<SignWith> keys, byte[] data) {
        return Steps.now(signDual(Sender.of(client), keys, data));
    }

    /**
     * {@link #signDual} over the connections of {@code pool}: no thread
     * waits.
     *
     * @param pool the asynchronous pool
     * @param keys the two keys
     * @param data what to sign: it may be empty, and not null
     * @return the two signatures, in the order of {@code keys}
     */
    public CompletableFuture<List<KeySignature>> signDualAsync(AsyncPool pool, List<SignWith> keys, byte[] data) {
        return signDual(Sender.of(pool), keys, data);
    }

    /**
     * {@link #signDual} a request at a time, that the program sends. From 1.6.0 on.
     *
     * @param version the version of KMIP of the client that sends them
     * @param keys the two keys
     * @param data what is signed
     * @return the task, with nothing sent yet
     */
    public Steps<List<KeySignature>> signDualSteps(KmipVersion version, List<SignWith> keys, byte[] data) {
        return Steps.of(version, sender -> signDual(sender, keys, data));
    }

    private CompletableFuture<List<KeySignature>> signDual(Sender sender, List<SignWith> keys, byte[] data) {
        return Steps.start(this, sender, Steps.SIGN_DUAL, null, null, (arena, task) -> {
            Steps.put(arena, task, Native.TASK, "data", data);
            two(task, "keys", keys.stream().map(key -> Steps.c(arena, key)).toList());
        }).then(Steps.Done::signatures);
    }

    /**
     * {@link #verifyDual(Client, byte[], List, VerifyOptions)} that asks for
     * both signatures to be valid.
     *
     * @param client the client
     * @param data what was signed
     * @param signatures the two signatures
     * @return what each is
     */
    public List<SignatureCheck> verifyDual(Client client, byte[] data, List<KeySignature> signatures) {
        return verifyDual(client, data, signatures, new VerifyOptions());
    }

    /**
     * Verifies the two signatures of {@code data}. It returns only if they
     * are what was asked for, by default both valid.
     *
     * <p>Whose the keys are is the program's to know: identifiers that came
     * with the data from somebody else prove nothing.
     *
     * @param client the client
     * @param data what was signed: it may be empty, and not null
     * @param signatures the two signatures
     * @param options the options
     * @return what each is: with {@link VerifyOptions#oneIsEnough()}, which is valid
     * @throws AgilityException {@link AgilityException#NOT_VERIFIED}, with
     *     what each is in {@link AgilityException#checks()}
     */
    public List<SignatureCheck> verifyDual(Client client, byte[] data, List<KeySignature> signatures,
            VerifyOptions options) {
        return Steps.now(verifyDual(Sender.of(client), data, signatures, options));
    }

    /**
     * {@link #verifyDual(Client, byte[], List, VerifyOptions)} over the
     * connections of {@code pool}: no thread waits.
     *
     * @param pool the asynchronous pool
     * @param data what was signed: it may be empty, and not null
     * @param signatures the two signatures
     * @param options the options
     * @return what each is
     */
    public CompletableFuture<List<SignatureCheck>> verifyDualAsync(AsyncPool pool, byte[] data,
            List<KeySignature> signatures, VerifyOptions options) {
        return verifyDual(Sender.of(pool), data, signatures, options);
    }

    /**
     * {@link #verifyDual(Client, byte[], List, VerifyOptions)} a request at a time, that the program sends. From 1.6.0 on.
     *
     * @param version the version of KMIP of the client that sends them
     * @param data what was signed
     * @param signatures the two signatures
     * @param options what is asked for
     * @return the task, with nothing sent yet
     */
    public Steps<List<SignatureCheck>> verifyDualSteps(KmipVersion version, byte[] data,
            List<KeySignature> signatures, VerifyOptions options) {
        return Steps.of(version, sender -> verifyDual(sender, data, signatures, options));
    }

    private CompletableFuture<List<SignatureCheck>> verifyDual(Sender sender, byte[] data,
            List<KeySignature> signatures, VerifyOptions options) {
        int bits = (options.oneIsEnough() ? 2 : 0) | (options.acceptDenied() ? 4 : 0)
            | (options.withoutPrivateKey() ? 8 : 0);
        return Steps.start(this, sender, Steps.VERIFY_DUAL, null, null, (arena, task) -> {
            Steps.put(arena, task, Native.TASK, "data", data);
            two(task, "signatures", signatures.stream().map(signature -> Steps.c(arena, signature)).toList());
            task.set(JAVA_INT, Native.offset(Native.TASK, "options"), bits);
        }).then(Steps.Done::checks);
    }

    /** Writes in a task the two pointers of its field {@code name}. */
    private static void two(MemorySegment task, String name, List<MemorySegment> pointers) {
        if (pointers.size() != 2) {
            throw new IllegalArgumentException(name + " are two, not " + pointers.size());
        }
        long at = Native.offset(Native.TASK, name);
        task.set(ADDRESS, at, pointers.get(0));
        task.set(ADDRESS, at + ADDRESS.byteSize(), pointers.get(1));
    }

    /**
     * Frees it, and with it its listener, once the calls with it that run in
     * other threads end. Closing it again does nothing.
     *
     * @throws IllegalStateException if its own listener calls it
     */
    @Override
    public void close() {
        listening.refuseClose();
        super.close();
    }
}
