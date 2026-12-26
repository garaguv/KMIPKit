package io.github.kmipkit.agility;

import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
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
 * @param signatureAlgorithm what it was signed with, by its name in OpenSSL
 *     ({@code sha256WithRSAEncryption}), or null (from 1.4.0 on, as the two after it)
 * @param keyAlgorithm the algorithm of its public key, by its name in KMIP
 *     ({@code RSA}, {@code EC}, {@code ML-DSA-65}), or null
 * @param keyLength the bits of an RSA, a DSA or an EC key, or null
 */
public record InventoryCertificate(String uniqueIdentifier, List<String> names, Integer state, String subject,
        List<String> alternativeNames, String issuer, String serialNumber, Instant notBefore, Instant notAfter,
        String publicKey, String replacedBy, Boolean expiring, String error, String signatureAlgorithm,
        String keyAlgorithm, Integer keyLength) {

    /**
     * A certificate without its algorithms, as before 1.4.0.
     *
     * @param uniqueIdentifier its <em>Unique Identifier</em>
     * @param names its names
     * @param state its state, or null
     * @param subject its subject, or null
     * @param alternativeNames its <em>Subject Alternative Names</em>
     * @param issuer the subject of who signed it, or null
     * @param serialNumber its serial number, or null
     * @param notBefore from when it is valid, or null
     * @param notAfter until when it is valid, or null
     * @param publicKey the identifier of its public key, or null
     * @param replacedBy the identifier of the certificate that replaces it, or null
     * @param expiring whether it ends within the time asked, or null
     * @param error why it could not be read, or null
     */
    public InventoryCertificate(String uniqueIdentifier, List<String> names, Integer state, String subject,
            List<String> alternativeNames, String issuer, String serialNumber, Instant notBefore, Instant notAfter,
            String publicKey, String replacedBy, Boolean expiring, String error) {
        this(uniqueIdentifier, names, state, subject, alternativeNames, issuer, serialNumber, notBefore, notAfter,
            publicKey, replacedBy, expiring, error, null, null, null);
    }

    /**
     * Whether the other is the same certificate, as before 1.4.0: its algorithms follow from it, and are not
     * looked at.
     *
     * @param other another certificate
     * @return whether they are equal
     */
    @Override
    public boolean equals(Object other) {
        return other instanceof InventoryCertificate that && compared().equals(that.compared());
    }

    @Override
    public int hashCode() {
        return compared().hashCode();
    }

    private List<Object> compared() {
        return Arrays.asList(uniqueIdentifier, names, state, subject, alternativeNames, issuer, serialNumber,
            notBefore, notAfter, publicKey, replacedBy, expiring, error);
    }

    /** What {@link #of} reads. */
    Map<String, Object> json() {
        Map<String, Object> json = new HashMap<>();
        json.put("unique_identifier", uniqueIdentifier);
        json.put("names", names);
        json.put("state", Json.number(state));
        json.put("subject", subject);
        json.put("alternative_names", alternativeNames);
        json.put("issuer", issuer);
        json.put("serial_number", serialNumber);
        json.put("not_before", notBefore == null ? null : notBefore.getEpochSecond());
        json.put("not_after", notAfter == null ? null : notAfter.getEpochSecond());
        json.put("public_key", publicKey);
        json.put("replaced_by", replacedBy);
        json.put("expiring", expiring);
        json.put("error", error);
        json.put("signature_algorithm", signatureAlgorithm);
        json.put("key_algorithm", keyAlgorithm);
        json.put("key_length", Json.number(keyLength));
        return json;
    }

    static InventoryCertificate of(Map<?, ?> json) {
        return new InventoryCertificate((String) json.get("unique_identifier"), texts(json.get("names")),
            Json.integer(json.get("state")), (String) json.get("subject"), texts(json.get("alternative_names")),
            (String) json.get("issuer"), (String) json.get("serial_number"), date(json.get("not_before")),
            date(json.get("not_after")), (String) json.get("public_key"), (String) json.get("replaced_by"),
            (Boolean) json.get("expiring"), (String) json.get("error"),
            (String) json.get("signature_algorithm"), (String) json.get("key_algorithm"),
            Json.integer(json.get("key_length")));
    }

    private static List<String> texts(Object list) {
        return ((List<?>) list).stream().map(text -> (String) text).toList();
    }

    private static Instant date(Object seconds) {
        return seconds == null ? null : Instant.ofEpochSecond((Long) seconds);
    }
}
