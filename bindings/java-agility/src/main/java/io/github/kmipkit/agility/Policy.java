package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Client;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.spec.QueryFunction;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

/**
 * A policy, read and checked (docs/agility/policy-format.md): what may be
 * sent, and how each key of a recipe is made. A policy does not change once
 * read; its name, version, serial and recipes are read once.
 */
public final class Policy extends Owned {
    /**
     * What {@link #checkAnswer} reads of a <em>Query</em>: values of
     * {@link QueryFunction}. From 1.3.0 on.
     */
    public static final List<Integer> CHECK_ASKS = List.of(
        QueryFunction.QUERY_OPERATIONS, QueryFunction.QUERY_OBJECTS, QueryFunction.QUERY_SERVER_INFORMATION);

    private final String name;
    private final String version;
    private final long serial;
    private final boolean deprecated;
    private final List<String> recipes;

    Policy(MemorySegment pointer) {
        super(pointer, Native.POLICY_FREE);
        this.name = Native.text((MemorySegment) Native.get(Native.POLICY_NAME, pointer));
        this.version = Native.text((MemorySegment) Native.get(Native.POLICY_VERSION, pointer));
        this.serial = (long) Native.get(Native.POLICY_SERIAL, pointer);
        this.deprecated = (boolean) Native.get(Native.POLICY_DEPRECATED, pointer);
        long count = (long) Native.get(Native.POLICY_RECIPE_COUNT, pointer);
        List<String> names = new ArrayList<>();
        for (long index = 0; index < count; index++) {
            names.add(Native.text((MemorySegment) Native.get(Native.POLICY_RECIPE_NAME, pointer, index)));
        }
        this.recipes = List.copyOf(names);
        // Until here the cleaner must not free the pointer read above.
        Reference.reachabilityFence(this);
    }

    /**
     * Reads and checks the policy in {@code text}.
     *
     * @param text the policy, YAML
     * @return the policy
     * @throws AgilityException {@link AgilityException#INVALID_POLICY}, with
     *     the line, column and key of the problem
     */
    public static Policy fromYaml(String text) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.POLICY_FROM_YAML.invokeExact(
                Native.c(arena, text), out, error));
            return new Policy(out.get(ADDRESS, 0));
        }
    }

    /**
     * Reads and checks the policy in the file {@code path}.
     *
     * @param path the file
     * @return the policy
     * @throws AgilityException {@link AgilityException#IO} or
     *     {@link AgilityException#INVALID_POLICY}
     */
    public static Policy fromFile(Path path) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.POLICY_FROM_FILE.invokeExact(
                Native.c(arena, path), out, error));
            return new Policy(out.get(ADDRESS, 0));
        }
    }

    /**
     * Reads and checks the policy in {@code text}, which must be signed by one
     * of {@code keys} (docs/rust/agility.md#signed-policies).
     *
     * @param text the policy, its signature as its last line
     * @param keys the keys it may be signed by
     * @return the policy
     * @throws AgilityException {@link AgilityException#SIGNATURE} or
     *     {@link AgilityException#INVALID_POLICY}
     */
    public static Policy fromSignedYaml(String text, List<TrustedKey> keys) {
        List<TrustedKey> signers = List.copyOf(keys);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.POLICY_FROM_SIGNED_YAML.invokeExact(
                Native.c(arena, text), Native.pointers(arena, signers), (long) signers.size(), out, error),
                signers.toArray(Owned[]::new));
            return new Policy(out.get(ADDRESS, 0));
        }
    }

    /**
     * Whether the server of {@code client} can make the key of each recipe,
     * as far as can be known without making one: a <em>Query</em> is sent
     * and nothing else, and the policy is not applied
     * (docs/agility.md#can-the-kms-do-it). The <em>Query</em> passes the
     * client's hook, as any other request.
     *
     * @param client the program's client
     * @return the report
     * @throws KmipException the client's own, if the <em>Query</em> fails
     * @throws AgilityException if the answer cannot be read
     */
    public KmsReport check(Client client) {
        // Held from before the Query: nothing is sent for a policy that is closed.
        return holding(() -> report(
            client.sendRaw(new QueryRequest().queryFunctions(CHECK_ASKS)), client.version()));
    }

    /**
     * {@link #check} over the connections of {@code pool}: no thread waits.
     * From 1.4.0 on.
     *
     * @param pool the asynchronous pool
     * @return the report, or the failures of {@code check}
     */
    public CompletableFuture<KmsReport> checkAsync(AsyncPool pool) {
        KmipVersion version = pool.version();
        // Until the answer is read, as in check.
        hold();
        CompletableFuture<Item> answer;
        try {
            answer = pool.sendRaw(new QueryRequest().queryFunctions(CHECK_ASKS));
        } catch (RuntimeException | Error why) {
            release();
            throw why;
        }
        return Steps.Stoppable.sent(
            answer.thenApply(payload -> report(payload, version)).whenComplete((report, why) -> release()),
            () -> answer.cancel(true));
    }

    /**
     * The report of {@link #check(Client)} from the answer of a server to a
     * <em>Query</em> of {@link #CHECK_ASKS} that the program sent itself:
     * nothing is sent. From 1.3.0 on.
     *
     * @param answer the payload of the answer, as a {@code sendRaw} of a
     *     client or of a pool gives it
     * @param version the version of KMIP it was asked over
     * @return the report
     * @throws AgilityException if the answer cannot be read
     */
    public KmsReport checkAnswer(Item answer, KmipVersion version) {
        return holding(() -> report(answer, version));
    }

    /** What {@code answer} says of this policy, which the caller holds: it may be closed meanwhile. */
    private KmsReport report(Item answer, KmipVersion version) {
        byte[] payload = answer.encode(Encoding.TTLV);
        int number = version.number();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            MemorySegment data = arena.allocateFrom(JAVA_BYTE, payload);
            Native.check(arena, error -> (int) Native.POLICY_REPORT.invokeExact(
                pointer(), number, data, (long) payload.length, out, error));
            return KmsReport.of((Map<?, ?>) Json.read(Native.owned(out.get(ADDRESS, 0))));
        }
    }

    /** A copy of the lent policy at {@code pointer}. */
    static Policy copy(MemorySegment lent) {
        return new Policy((MemorySegment) Native.get(Native.POLICY_CLONE, lent));
    }

    /**
     * Its {@code name}: what the policy is known by.
     *
     * @return the name
     */
    public String name() {
        return name;
    }

    /**
     * Its version: the first 16 hexadecimal digits of the SHA-256 of the text
     * it was read from, signature included.
     *
     * @return the version
     */
    public String version() {
        return version;
    }

    /**
     * Its {@code serial}, an unsigned number ({@link Long#toUnsignedString(long)}).
     *
     * @return the serial
     */
    public long serial() {
        return serial;
    }

    /**
     * Whether it says {@code deprecated: true}: it is then no longer applied.
     *
     * @return whether it is deprecated
     */
    public boolean deprecated() {
        return deprecated;
    }

    /**
     * The names of its recipes.
     *
     * @return the names, which cannot be changed
     */
    public List<String> recipes() {
        return recipes;
    }

    /**
     * What its recipe {@code name} says. From 1.4.0 on, with
     * kmipkit_agility_c 1.3.0 or later.
     *
     * @param name the recipe's name
     * @return the recipe; null if the policy does not have it
     */
    public Recipe recipe(String name) {
        holding(() -> null); // It fails if this is closed: a closed policy does not say it has none.
        Native.requireRecipe(); // An older library says so for every name.
        if (!recipes.contains(name)) {
            return null;
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment made = arena.allocate(Native.KEY_REQUEST);
            made.set(JAVA_LONG, 0, Native.KEY_REQUEST.byteSize());
            MemorySegment seconds = arena.allocate(JAVA_LONG);
            Native.check(arena, error -> (int) Native.POLICY_RECIPE.invokeExact(
                pointer(), Native.c(arena, name), made, seconds, error), this);
            try {
                long every = seconds.get(JAVA_LONG, 0);
                return new Recipe(name, Guard.request(made), every == 0 ? null : Duration.ofSeconds(every));
            } finally {
                Native.run(Native.KEY_REQUEST_FREE, made);
            }
        }
    }

    /**
     * This policy limited by {@code floor}: the floor's rules come first and
     * are always applied, with {@code floor/} before their names, then this
     * policy's own. The floor's recipes are not used, and of a deprecated
     * policy only the floor is left. From 1.4.0 on, with kmipkit_agility_c
     * 1.3.0 or later.
     *
     * @param floor the policy that limits this one
     * @return the two together, a policy of its own
     * @throws AgilityException {@link AgilityException#INVALID_POLICY} if a
     *     recipe of this policy breaks a rule of the floor
     */
    public Policy under(Policy floor) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.POLICY_UNDER.invokeExact(
                pointer(), floor.pointer(), out, error), this, floor);
            return new Policy(out.get(ADDRESS, 0));
        }
    }

    @Override
    public String toString() {
        return "Policy[" + name + " " + version + ", serial " + Long.toUnsignedString(serial)
            + (deprecated ? ", deprecated]" : "]");
    }
}
