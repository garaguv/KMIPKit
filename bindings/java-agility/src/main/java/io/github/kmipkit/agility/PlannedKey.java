package io.github.kmipkit.agility;

import io.github.kmipkit.Id;
import java.util.Map;

/**
 * A key of a {@link MigrationPlan}. What is null, the server or the recipe did not say. From 2.0.0 on.
 *
 * @param uniqueIdentifier the key; null if it is still to be made
 * @param algorithm a number of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
 * @param length its <em>Cryptographic Length</em>, in bits
 * @param usage the numbers of {@link io.github.kmipkit.spec.CryptographicUsageMask}, together
 * @param state a number of {@link io.github.kmipkit.spec.State}; null too if it is still to be made
 */
public record PlannedKey(Id uniqueIdentifier, Integer algorithm, Integer length, Integer usage, Integer state) {
    static PlannedKey of(Map<?, ?> json) {
        return json == null ? null : new PlannedKey(Json.id(json, "unique_identifier"),
            Json.integer(json.get("algorithm")), Json.integer(json.get("length")),
            Json.integer(json.get("usage")), Json.integer(json.get("state")));
    }
}
