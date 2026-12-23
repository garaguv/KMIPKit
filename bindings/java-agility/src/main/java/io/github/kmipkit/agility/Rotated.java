package io.github.kmipkit.agility;

import java.util.List;
import java.util.Map;

/**
 * What {@link Guard#rotate} or {@link Guard#migrate} did. A state is one of the numbers of
 * {@link io.github.kmipkit.spec.State}, read afterwards; null if it could not
 * be read, and those of the public keys if it is not a pair.
 *
 * @param created the new key, which has the name now
 * @param state its state
 * @param publicState the state of its public key
 * @param replaced the key it replaces, which the server keeps: what decrypts
 *     the data encrypted before
 * @param replacedState the state the server left it in
 * @param replacedPublicState the state of its public key
 * @param problems what is not as it should be; empty if nothing is
 */
public record Rotated(Created created, Integer state, Integer publicState, Created replaced,
        Integer replacedState, Integer replacedPublicState, List<RotationProblem> problems) {

    /** The rotation the library's JSON says. */
    static Rotated of(Map<?, ?> json) {
        Map<?, ?> created = (Map<?, ?>) json.get("created");
        Map<?, ?> replaced = (Map<?, ?>) json.get("replaced");
        return new Rotated(
            key(created), Json.integer(created.get("state")), Json.integer(created.get("public_state")),
            key(replaced), Json.integer(replaced.get("state")), Json.integer(replaced.get("public_state")),
            RotationProblem.all(json));
    }

    private static Created key(Map<?, ?> json) {
        return new Created((String) json.get("unique_identifier"), (String) json.get("public_key"));
    }
}
