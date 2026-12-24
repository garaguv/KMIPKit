package io.github.kmipkit.agility;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * A certificate of a server: its attributes, and what its X.509 value says.
 * Its texts come from the server: escape their control characters before a
 * terminal sees them. From 1.3.0 on.
 *
 * @param uniqueIdentifier its <em>Unique Identifier</em>
 * @param names its names; one that was renewed has none
 * @param state a number of {@link io.github.kmipkit.spec.State}, or null if the server does not say it,
 *     or if it cannot be read, which {@code error} says
 * @param subject its subject, {@code CN=web.example.com, O=Example}, or null
 * @param alternativeNames its <em>Subject Alternative Names</em>, {@code DNS:web.example.com}
 * @param issuer the subject of who signed it, or null
 * @param serialNumber its serial number in hexadecimal, or null
 * @param notBefore from when it is valid, or null
 * @param notAfter until when it is valid, or null: the date in the
 *     certificate, not the <em>Deactivation Date</em> of the object
 * @param publicKey the identifier of its public key in the server, or null
 * @param replacedBy the identifier of the certificate that replaces it, or null
 * @param expiring whether it ends within the time asked, or has ended; false
 *     if it is not in use; null if it is not known, which is not a no
 * @param error why it, or its <em>State</em>, could not be read, or null
 */
public record InventoryCertificate(String uniqueIdentifier, List<String> names, Integer state, String subject,
        List<String> alternativeNames, String issuer, String serialNumber, Instant notBefore, Instant notAfter,
        String publicKey, String replacedBy, Boolean expiring, String error) {

    static InventoryCertificate of(Map<?, ?> json) {
        return new InventoryCertificate((String) json.get("unique_identifier"), texts(json.get("names")),
            Json.integer(json.get("state")), (String) json.get("subject"), texts(json.get("alternative_names")),
            (String) json.get("issuer"), (String) json.get("serial_number"), date(json.get("not_before")),
            date(json.get("not_after")), (String) json.get("public_key"), (String) json.get("replaced_by"),
            (Boolean) json.get("expiring"), (String) json.get("error"));
    }

    private static List<String> texts(Object list) {
        return ((List<?>) list).stream().map(text -> (String) text).toList();
    }

    private static Instant date(Object seconds) {
        return seconds == null ? null : Instant.ofEpochSecond((Long) seconds);
    }
}
