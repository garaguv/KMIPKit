package io.github.kmipkit.agility;

import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The certificates a client sees ({@link Certificates#list}). From 1.3.0 on.
 *
 * @param certificates the certificates
 * @param complete false if the server did not give every certificate it says it has
 * @param json the library's JSON of it, as it was read; null if it was made without one (from 1.4.0 on).
 *     {@link Inventory#cbom(CertificateInventory)} does not look at it: it writes the {@code certificates}
 *     there are
 */
public record CertificateInventory(List<InventoryCertificate> certificates, boolean complete, String json) {
    /**
     * An inventory of these certificates: some of those read, or as the program changed them.
     *
     * @param certificates the certificates
     * @param complete false if the server did not give every certificate it says it has
     */
    public CertificateInventory(List<InventoryCertificate> certificates, boolean complete) {
        this(certificates, complete, null);
    }

    /**
     * Whether the other has the same certificates and is as complete. {@link #json()} is not looked at: one made
     * by the program has none, and is equal to the one read that has its certificates.
     *
     * @param other another inventory
     * @return whether they are equal
     */
    @Override
    public boolean equals(Object other) {
        return other instanceof CertificateInventory that && complete == that.complete
            && certificates.equals(that.certificates);
    }

    @Override
    public int hashCode() {
        return Objects.hash(certificates, complete);
    }

    /** The JSON the library reads, of the certificates there are now. */
    String written() {
        return Json.write(Map.of("complete", complete, "certificates",
            certificates.stream().map(InventoryCertificate::json).toList()));
    }

    static CertificateInventory of(String text) {
        Map<?, ?> json = (Map<?, ?>) Json.read(text);
        return new CertificateInventory(((List<?>) json.get("certificates")).stream()
            .map(one -> InventoryCertificate.of((Map<?, ?>) one)).toList(), (Boolean) json.get("complete"), text);
    }
}
