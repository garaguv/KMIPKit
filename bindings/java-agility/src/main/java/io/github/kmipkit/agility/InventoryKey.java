package io.github.kmipkit.agility;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * A key of an {@link Inventory}. Its texts come from the server: escape their
 * control characters before a terminal sees them. In an inventory without
 * policies ({@link Inventory#read}) nothing is said of them: {@code madeUnder}
 * is {@link MadeUnder#NOT_ASKED}, {@code today} is
 * {@link RulesToday.Answer#NOT_ASKED}, {@code policies} is empty, and
 * {@code recipe} and {@code due} are null.
 *
 * @param uniqueIdentifier its <em>Unique Identifier</em>
 * @param objectType its type, a number of {@link io.github.kmipkit.spec.ObjectType}
 * @param names its names
 * @param state a number of {@link io.github.kmipkit.spec.State}, or null if the server does not say it
 * @param algorithm a number of {@link io.github.kmipkit.spec.CryptographicAlgorithm}, or null
 * @param length its <em>Cryptographic Length</em>, or null
 * @param madeUnder which policies it was made under
 * @param policies the policies its mark names
 * @param recipe the recipe its mark names, or null
 * @param today whether the rules would allow it today
 * @param due whether it is older than its recipe's {@code rotate_every}; null if it is not known
 * @param error why the key could not be read, or null; in an inventory without policies, also which attribute
 *     the server gave and cannot be read
 * @param quantumSafe whether it resists a quantum computer, from its algorithm and length; null if it is not
 *     known (from 1.2.0 on)
 */
public record InventoryKey(String uniqueIdentifier, int objectType, List<String> names, Integer state,
        Integer algorithm, Integer length, MadeUnder madeUnder, List<MarkedPolicy> policies, String recipe,
        RulesToday today, Boolean due, String error, Boolean quantumSafe) {

    /**
     * A key without {@code quantumSafe}, as before 1.2.0.
     *
     * @param uniqueIdentifier its <em>Unique Identifier</em>
     * @param objectType its type
     * @param names its names
     * @param state its state, or null
     * @param algorithm its algorithm, or null
     * @param length its length, or null
     * @param madeUnder which policies it was made under
     * @param policies the policies its mark names
     * @param recipe the recipe its mark names, or null
     * @param today whether the rules would allow it today
     * @param due whether it is due to rotate, or null
     * @param error why the key could not be read, or null
     */
    public InventoryKey(String uniqueIdentifier, int objectType, List<String> names, Integer state,
            Integer algorithm, Integer length, MadeUnder madeUnder, List<MarkedPolicy> policies, String recipe,
            RulesToday today, Boolean due, String error) {
        this(uniqueIdentifier, objectType, names, state, algorithm, length, madeUnder, policies, recipe, today,
            due, error, null);
    }

    /**
     * Whether the other is the same key, as before 1.2.0: {@link #quantumSafe()} follows from the algorithm and the
     * length, and is not looked at.
     *
     * @param other another key
     * @return whether they are equal
     */
    @Override
    public boolean equals(Object other) {
        return other instanceof InventoryKey that && compared().equals(that.compared());
    }

    @Override
    public int hashCode() {
        return compared().hashCode();
    }

    private List<Object> compared() {
        return Arrays.asList(uniqueIdentifier, objectType, names, state, algorithm, length, madeUnder, policies, recipe,
            today, due, error);
    }

    /** Which policies a key was made under, as its mark says. */
    public enum MadeUnder {
        /** Those in force. */
        IN_FORCE,
        /** Another version, or another set of policies. */
        OTHER,
        /** It has no mark. */
        UNMARKED,
        /**
         * Its mark cannot be read; or an answer of a newer library that this
         * package does not know.
         */
        UNKNOWN,
        /** Not looked at, in an inventory without policies ({@link Inventory#read}). From 1.4.0 on. */
        NOT_ASKED;

        static MadeUnder of(String word) {
            return switch (word) {
                case null -> NOT_ASKED;
                case "in force" -> IN_FORCE;
                case "other" -> OTHER;
                case "unmarked" -> UNMARKED;
                default -> UNKNOWN;
            };
        }
    }

    /** What {@link #of} reads. */
    Map<String, Object> json() {
        Map<String, Object> json = new HashMap<>();
        json.put("unique_identifier", uniqueIdentifier);
        json.put("object_type", Json.number(objectType));
        json.put("names", names);
        json.put("state", Json.number(state));
        json.put("algorithm", Json.number(algorithm));
        json.put("length", Json.number(length));
        json.put("error", error);
        json.put("quantum_safe", quantumSafe);
        if (madeUnder != MadeUnder.NOT_ASKED) {
            json.put("made_under", madeUnder.name().toLowerCase(Locale.ROOT).replace('_', ' '));
            json.put("policies", policies.stream().map(policy -> Map.of("name", policy.name(), "version",
                policy.version(), "serial", new BigInteger(Long.toUnsignedString(policy.serial())))).toList());
            json.put("recipe", recipe);
            json.put("today", today.json());
            json.put("due", due);
        }
        return json;
    }

    static InventoryKey of(Map<?, ?> json) {
        return new InventoryKey(
            (String) json.get("unique_identifier"),
            Json.integer(json.get("object_type")),
            ((List<?>) json.get("names")).stream().map(name -> (String) name).toList(),
            Json.integer(json.get("state")),
            Json.integer(json.get("algorithm")),
            Json.integer(json.get("length")),
            MadeUnder.of((String) json.get("made_under")),
            (json.get("policies") instanceof List<?> marked ? marked : List.of()).stream()
                .map(policy -> (Map<?, ?>) policy)
                .map(policy -> new MarkedPolicy((String) policy.get("name"), (String) policy.get("version"),
                    (Long) policy.get("serial")))
                .toList(),
            (String) json.get("recipe"),
            RulesToday.of((Map<?, ?>) json.get("today")),
            (Boolean) json.get("due"),
            (String) json.get("error"),
            (Boolean) json.get("quantum_safe"));
    }
}
