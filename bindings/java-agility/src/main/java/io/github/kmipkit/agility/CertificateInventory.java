package io.github.kmipkit.agility;

import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The certificates a client sees ({@link Certificates#list}). From 1.3.0 on.
 *
 * @param certificates the certificates
 * @param complete false if the server did not give every certificate it says it has
 * @param json the library's JSON of it, for {@link Inventory#cbom(CertificateInventory)}; null if it was made
 *     without one (from 1.4.0 on)
 */
public record CertificateInventory(List<InventoryCertificate> certificates, boolean complete, String json) {
    /**
     * An inventory without its JSON, as before 1.4.0: no CBOM can have it.
     *
     * @param certificates the certificates
     * @param complete false if the server did not give every certificate it says it has
     */
    public CertificateInventory(List<InventoryCertificate> certificates, boolean complete) {
        this(certificates, complete, null);
    }

    /**
     * Whether the other has the same certificates and is as complete, as before 1.4.0: {@link #json()} says the
     * same again, and is not looked at.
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

    static CertificateInventory of(String text) {
        Map<?, ?> json = (Map<?, ?>) Json.read(text);
        return new CertificateInventory(((List<?>) json.get("certificates")).stream()
            .map(one -> InventoryCertificate.of((Map<?, ?>) one)).toList(), (Boolean) json.get("complete"), text);
    }
}
