package io.github.kmipkit.agility;

import java.util.List;
import java.util.Map;

/**
 * The certificates a client sees ({@link Certificates#list}). From 1.3.0 on.
 *
 * @param certificates the certificates
 * @param complete false if the server did not give every certificate it says it has
 */
public record CertificateInventory(List<InventoryCertificate> certificates, boolean complete) {
    static CertificateInventory of(Map<?, ?> json) {
        return new CertificateInventory(((List<?>) json.get("certificates")).stream()
            .map(one -> InventoryCertificate.of((Map<?, ?>) one)).toList(), (Boolean) json.get("complete"));
    }
}
