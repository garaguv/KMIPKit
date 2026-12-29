package io.github.kmipkit.agility;

import java.lang.foreign.Arena;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Server profiles (docs/profiles/format.md) loaded into the agility library,
 * for {@link Connection#profile}. From 1.6.0 on a profile loaded with the core's
 * {@code Profile.load} is here too, and needs no call of this.
 */
public final class Profiles {
    private Profiles() {}

    /**
     * Loads the server profile in the file {@code path}, as the core's
     * {@code Profile.load} does into the core's library.
     *
     * @param path the file
     * @throws AgilityException {@link AgilityException#INVALID_ARGUMENT} if
     *     the file cannot be read or is refused, and why
     */
    public static void load(Path path) {
        Objects.requireNonNull(path, "path");
        try (Arena arena = Arena.ofConfined()) {
            Native.check(arena, error -> (int) Native.PROFILE_LOAD_FILE.invokeExact(
                Native.c(arena, path), error));
        }
    }

    /**
     * Loads a server profile from its text, as {@link #load} does from a file.
     *
     * @param text the profile, in the format of its files
     * @throws AgilityException {@link AgilityException#INVALID_ARGUMENT} if
     *     the text is refused, and why
     */
    public static void loadText(String text) {
        Objects.requireNonNull(text, "text");
        try (Arena arena = Arena.ofConfined()) {
            Native.check(arena, error -> (int) Native.PROFILE_LOAD_TEXT.invokeExact(
                Native.c(arena, text), error));
        }
    }
}
