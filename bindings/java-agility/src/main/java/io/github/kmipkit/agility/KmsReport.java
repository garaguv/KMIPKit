package io.github.kmipkit.agility;

import io.github.kmipkit.KmipVersion;
import java.util.List;
import java.util.Map;

/**
 * What a KMS can do of what a policy asks ({@link Policy#check}).
 *
 * @param vendorIdentification <em>Vendor Identification</em>, as the server
 *     says it, or null
 * @param serverName <em>Server Name</em>, as the server says it, or null
 * @param productName <em>Product Name</em>, as the server says it, or null
 * @param serverVersion <em>Server Version</em>, as the server says it, or null
 * @param version the version of KMIP of the connection; null for one of a
 *     newer library that {@link KmipVersion} does not have
 * @param measured what the recipes were compared with; null if the product is
 *     not recognised, or was not verified over this version of KMIP
 * @param recipes each recipe of the policy, in its order
 */
public record KmsReport(String vendorIdentification, String serverName, String productName,
        String serverVersion, KmipVersion version, MeasuredOn measured, List<RecipeCheck> recipes) {

    /** The report the library's JSON says. */
    static KmsReport of(Map<?, ?> json) {
        KmipVersion version = null;
        for (KmipVersion known : KmipVersion.values()) {
            if (known.toString().equals(json.get("kmip"))) {
                version = known;
            }
        }
        MeasuredOn measured = json.get("measured") instanceof Map<?, ?> on
            ? new MeasuredOn((String) on.get("product"), (String) on.get("version")) : null;
        List<RecipeCheck> recipes = ((List<?>) json.get("recipes")).stream()
            .map(recipe -> (Map<?, ?>) recipe)
            .map(recipe -> new RecipeCheck((String) recipe.get("recipe"),
                Capability.of((String) recipe.get("can")), (String) recipe.get("why")))
            .toList();
        return new KmsReport((String) json.get("vendor"), (String) json.get("server"),
            (String) json.get("product"), (String) json.get("server_version"), version, measured, recipes);
    }

    /**
     * It as JSON: the document that every language gives (docs/agility.md, "The reports as JSON"). From 1.6.0 on.
     *
     * @return the JSON
     */
    public String json() {
        return Json.write(written());
    }

    /** The same, to write it. */
    Map<String, Object> written() {
        return Json.object("vendor", vendorIdentification, "server", serverName, "product", productName,
            "server_version", serverVersion, "kmip", version == null ? null : version.toString(),
            "measured", measured == null ? null
                : Json.object("product", measured.product(), "version", measured.version()),
            "recipes", recipes.stream().map(recipe -> Json.object("recipe", recipe.recipe(),
                "can", recipe.can().word(), "why", recipe.why())).toList());
    }
}
