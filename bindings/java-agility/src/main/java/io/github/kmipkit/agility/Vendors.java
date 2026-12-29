package io.github.kmipkit.agility;

import java.lang.foreign.Arena;
import java.nio.file.Path;
import java.util.Objects;

/**
 * What the products of vendors add to KMIP (vendors/README.md) loaded into the
 * agility library, for the vendors of the {@link io.github.kmipkit.ClientOptions}
 * of a store. Each library has its own: one loaded with the core's
 * {@code Kmip.loadVendor} is not seen here, so a program that needs one in both
 * loads it in both.
 *
 * @since 1.6.0
 */
public final class Vendors {
    private Vendors() {}

    /**
     * Loads the product in the file {@code path}, a {@code vendor.yaml}.
     *
     * @param path the file
     * @throws AgilityException {@link AgilityException#INVALID_ARGUMENT} if
     *     the file cannot be read or is refused, and all that is wrong
     */
    public static void load(Path path) {
        Objects.requireNonNull(path, "path");
        try (Arena arena = Arena.ofConfined()) {
            Native.check(arena, error -> (int) Native.VENDOR_LOAD_FILE.invokeExact(
                Native.c(arena, path), error));
        }
    }

    /**
     * Loads it from the text of a {@code vendor.yaml}, as {@link #load} does from a file.
     *
     * @param text the text
     * @throws AgilityException {@link AgilityException#INVALID_ARGUMENT} if
     *     the text is refused, and all that is wrong
     */
    public static void loadText(String text) {
        Objects.requireNonNull(text, "text");
        try (Arena arena = Arena.ofConfined()) {
            Native.check(arena, error -> (int) Native.VENDOR_LOAD_TEXT.invokeExact(
                Native.c(arena, text), error));
        }
    }
}
