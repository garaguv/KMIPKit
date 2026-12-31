package io.github.kmipkit.agility;

import io.github.kmipkit.Id;
import java.util.List;
import java.util.Map;

/**
 * What {@link Guard#migrate} would do, as the server was when it was asked. It is advice: {@code migrate}
 * looks at everything again. {@link #toString()} says it all, for a person. From 2.0.0 on.
 *
 * @param recipe the recipe of the new key
 * @param name the name that moves
 * @param replaced the key that loses the name, which stays in the server (of a pair, the private one)
 * @param replacedPublic of a pair, its public key; null otherwise
 * @param replacement the key that gets the name
 * @param replacementPublic of a pair, its public key; null otherwise
 * @param goesOn whether an earlier migration made the new key and did not end: {@code migrate} goes on
 *     with it, and makes no other
 * @param certificates the certificates of the replaced public key, as its <em>Certificate Link</em> says:
 *     they are not of the new one, which needs its own. Null if the server did not let it be read
 * @param otherOperation the usages of the replaced key, or of its public key, that neither new one has, as
 *     numbers of {@link io.github.kmipkit.spec.CryptographicUsageMask} together: 0 if none, null if a usage
 *     is not known
 * @param trial whether the new pair is tried before it gets the name, unless
 *     {@link MigrateOptions#trial()} turns it off; null if the server did not say whether its uses are
 *     counted
 * @param text all of it in words, a line for each thing
 */
public record MigrationPlan(String recipe, String name, PlannedKey replaced, PlannedKey replacedPublic,
        PlannedKey replacement, PlannedKey replacementPublic, boolean goesOn, List<Id> certificates,
        Integer otherOperation, Boolean trial, String text) {
    static MigrationPlan of(Map<?, ?> json) {
        return new MigrationPlan((String) json.get("recipe"), (String) json.get("name"),
            key(json, "replaced"), key(json, "replaced_public"),
            key(json, "replacement"), key(json, "replacement_public"),
            (Boolean) json.get("goes_on"),
            certificates((List<?>) json.get("certificates")),
            Json.integer(json.get("other_operation")), (Boolean) json.get("trial"), (String) json.get("text"));
    }

    private static List<Id> certificates(List<?> json) {
        return json == null ? null
            : json.stream().map(id -> Json.id((Map<?, ?>) id, "unique_identifier")).toList();
    }

    private static PlannedKey key(Map<?, ?> json, String name) {
        return PlannedKey.of((Map<?, ?>) json.get(name));
    }

    @Override
    public String toString() {
        return text;
    }
}
