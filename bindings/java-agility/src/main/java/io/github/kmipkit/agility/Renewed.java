package io.github.kmipkit.agility;

import java.util.List;
import java.util.Map;

/**
 * What {@link Certificates#renew} did: the server has the new certificate,
 * whatever the problems are. From 1.3.0 on.
 *
 * @param created the new certificate, read afterwards
 * @param replaced the one it replaces, which the server keeps
 * @param problems what is not as it should be; empty if nothing is. Look at
 *     them before you install the new one
 */
public record Renewed(InventoryCertificate created, InventoryCertificate replaced, List<RotationProblem> problems) {
    static Renewed of(Map<?, ?> json) {
        return new Renewed(InventoryCertificate.of((Map<?, ?>) json.get("created")),
            InventoryCertificate.of((Map<?, ?>) json.get("replaced")), RotationProblem.all(json));
    }
}
