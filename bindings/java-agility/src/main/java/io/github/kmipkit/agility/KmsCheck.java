package io.github.kmipkit.agility;

import java.util.Map;

/**
 * One connection registered with {@link Store#checkWith}, checked.
 *
 * @param name the name it was registered with
 * @param report the report; null if the KMS could not be asked
 * @param error why it could not be asked; null if there is a report
 */
public record KmsCheck(String name, KmsReport report, String error) {
    static KmsCheck of(Map<?, ?> json) {
        String error = (String) json.get("error");
        return new KmsCheck((String) json.get("name"), error == null ? KmsReport.of(json) : null, error);
    }

    /** It as the library's JSON has it. */
    Map<String, Object> written() {
        Map<String, Object> json = report == null ? Json.object("error", error) : report.written();
        json.put("name", name);
        return json;
    }
}
