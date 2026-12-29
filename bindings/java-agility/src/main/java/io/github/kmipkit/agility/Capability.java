package io.github.kmipkit.agility;

import java.util.Locale;

/** Whether a KMS can make the key of a recipe. */
public enum Capability {
    /** The verification made such a key on this product, over this version of KMIP. */
    YES,
    /**
     * The server does not say it can, that version of KMIP does not have
     * what the recipe asks, or the verification was refused such a key.
     */
    NO,
    /** Nothing says; or an answer of a newer library that this package does not know. */
    UNKNOWN;

    static Capability of(String word) {
        return switch (word) {
            case "yes" -> YES;
            case "no" -> NO;
            default -> UNKNOWN;
        };
    }

    String word() {
        return name().toLowerCase(Locale.ROOT);
    }
}
