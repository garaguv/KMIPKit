package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Objects;

/**
 * The commands of whoever administers a central server's folder: check it,
 * deprecate a policy, restore it, ask what the KMSs of the programs can do
 * (docs/agility/central-server.md). A policy
 * is never deleted: deprecated, it is no longer applied.
 */
public final class Admin {
    private Admin() {}

    /**
     * Checks a folder as a central server would publish it, without starting
     * anything: each file, that no two say the same name, the assignments,
     * and with the server's state folder, that no serial goes down.
     *
     * @param folder the folder
     * @param clients the assignments; null for {@code clients.yaml} in the folder
     * @param keys the keys policies must be signed by; null: no signature is asked for
     * @param state the server's state folder, or null
     * @return one line per mistake, as a compiler writes them; none if it can be published
     * @throws IllegalArgumentException if {@code keys} is an empty list
     */
    public static List<String> validate(Path folder, Path clients, List<TrustedKey> keys, Path state) {
        List<TrustedKey> signers = keys == null ? List.of() : TrustedKey.signers(keys);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.VALIDATE.invokeExact(
                Native.c(arena, folder), Native.c(arena, clients), Native.pointers(arena, signers),
                (long) signers.size(), Native.c(arena, state), out, error),
                signers.toArray(Owned[]::new));
            return Native.strings(out.get(ADDRESS, 0));
        }
    }

    /**
     * Deprecates the policy {@code name} of {@code folder}: a new version of
     * its file, with {@code deprecated: true} and its serial raised by one.
     *
     * @param folder the folder
     * @param name the policy's name
     * @param signing the key a signed file is signed again with, or null
     * @return the file written
     * @throws AgilityException {@link AgilityException#FAILED} if it cannot be written
     */
    public static Path deprecate(Path folder, String name, SigningKey signing) {
        return mark(Native.DEPRECATE, folder, name, signing);
    }

    /**
     * Restores the deprecated policy {@code name} of {@code folder}.
     *
     * @param folder the folder
     * @param name the policy's name
     * @param signing the key a signed file is signed again with, or null
     * @return the file written
     * @throws AgilityException {@link AgilityException#FAILED} if it cannot be written
     */
    public static Path restore(Path folder, String name, SigningKey signing) {
        return mark(Native.RESTORE, folder, name, signing);
    }

    /**
     * Has the central server that runs with the state folder {@code state},
     * in this process or another, do what {@link CentralServer#check} does,
     * as the command {@code kmipkit-agility-server check}: the question is
     * left in that folder, where the caller must be able to write.
     *
     * @param state the server's state folder
     * @param policy the text of a policy, which need not be published nor signed
     * @param cn the Common Names, where {@code *} stands for any text
     * @param wait how long the answers are waited for, an hour at most
     * @return one answer for each program, in the order of the names
     * @throws AgilityException {@link AgilityException#FAILED} if the policy
     *     is not valid or no server answers
     */
    public static List<CheckAnswer> checkWithServer(Path state, String policy, String cn, Duration wait) {
        long millis = Native.millis(Objects.requireNonNull(wait, "wait"), "the wait");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.CHECK_WITH_SERVER.invokeExact(Native.c(arena, state),
                Native.c(arena, policy), Native.c(arena, cn), millis, out, error));
            return CheckAnswer.all(Native.owned(out.get(ADDRESS, 0)));
        }
    }

    private static Path mark(MethodHandle command, Path folder, String name, SigningKey signing) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            MemorySegment key = signing == null ? MemorySegment.NULL : signing.pointer();
            Native.check(arena, error -> (int) command.invokeExact(
                Native.c(arena, folder), Native.c(arena, name), key, out, error), signing);
            return Path.of(Native.owned(out.get(ADDRESS, 0)));
        }
    }
}
