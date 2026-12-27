package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.Client;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.RequestHook;
import io.github.kmipkit.Verdict;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * The certificates of a server and their renewal, with the client of the
 * core's package and no guard, against a server that is an authority.
 */
class CertificatesTest {
    private static final Duration MONTH = Duration.ofDays(30);

    private static Client connect(int port, RequestHook hook) {
        return Client.connect(TestServer.get().options().port(port).requestHook(hook));
    }

    private static InventoryCertificate named(Client client, String name) {
        return Certificates.list(client, MONTH).certificates().stream()
            .filter(one -> one.names().contains(name)).findFirst().orElseThrow();
    }

    @Test
    void theListSaysWhichExpire() throws Exception {
        try (Client client = connect(TestServer.get().certificates(), null)) {
            CertificateInventory found = Certificates.list(client, MONTH, 1);
            assertTrue(found.complete());
            assertEquals(3, found.certificates().size());
            InventoryCertificate web = named(client, "web");
            assertEquals(true, web.expiring());
            assertEquals("CN=web.example.com, O=Example", web.subject());
            assertEquals("CN=Fake authority", web.issuer());
            assertEquals("1234", web.serialNumber());
            assertEquals(State.ACTIVE, web.state());
            assertTrue(web.notBefore().isBefore(Instant.now()));
            assertTrue(web.notAfter().isAfter(Instant.now().plus(Duration.ofDays(9))));
            assertNotNull(web.publicKey());
            assertNull(web.replacedBy());
            assertNull(web.error());
            InventoryCertificate shop = named(client, "shop");
            assertEquals(false, shop.expiring());
            assertEquals(List.of("DNS:shop.example.com", "DNS:www.shop.example.com"), shop.alternativeNames());
            InventoryCertificate broken = named(client, "broken");
            assertNull(broken.expiring());
            assertNull(broken.notAfter());
            assertNotNull(broken.error());
            assertThrows(IllegalArgumentException.class,
                () -> Certificates.list(client, Duration.ofDays(-1)));
        }
    }

    @Test
    void theCbomHasThemAndNeedsNoPolicy() throws Exception {
        try (Client client = connect(TestServer.get().certificates(), null)) {
            InventoryCertificate web = named(client, "web");
            assertEquals("ecdsa-with-SHA256", web.signatureAlgorithm());
            assertEquals("EC", web.keyAlgorithm());
            assertEquals(256, web.keyLength());
            Inventory keys = Inventory.read(client, 1);
            assertTrue(keys.complete());
            assertEquals(2, keys.keys().size());
            for (InventoryKey key : keys.keys()) {
                assertEquals(State.ACTIVE, key.state());
                assertNull(key.error());
                assertEquals(InventoryKey.MadeUnder.NOT_ASKED, key.madeUnder());
                assertEquals(new RulesToday(RulesToday.Answer.NOT_ASKED, null, null, null), key.today());
                assertEquals(List.of(), key.policies());
                assertNull(key.recipe());
                assertNull(key.due());
            }
            assertTrue(keys.csv().contains(",web-key,Active,,256,unknown,,,,,,"), keys.csv());
            assertFalse(keys.cbom().contains("kmipkit:rules-today"));
            assertFalse(keys.cbom().contains("\"certificate\""));

            CertificateInventory found = Certificates.list(client, Duration.ZERO);
            String cbom = keys.cbom(found);
            assertTrue(cbom.contains("CN=web.example.com, O=Example"), cbom);
            assertTrue(cbom.contains("\"subjectPublicKeyRef\": \"key:" + web.publicKey() + "\""), cbom);
            CertificateInventory made = new CertificateInventory(found.certificates(), true);
            assertEquals(found, made);
            // Those there are now, and not those that were read.
            assertEquals(cbom, keys.cbom(made));
            assertEquals(keys.cbom(), keys.cbom(new CertificateInventory(List.of(), true)));
        }
        assertThrows(UnsupportedOperationException.class, () -> Native.require130(name -> Optional.empty(), "this"));
        assertThrows(UnsupportedOperationException.class, () -> Native.requireInventory(name -> Optional.empty()));
        assertThrows(UnsupportedOperationException.class, () -> Native.requireRecipe(name -> Optional.empty()));
    }

    @Test
    void theSameKeyAndANewOne() throws Exception {
        try (Client client = connect(TestServer.get().certificates(), null)) {
            Id old = named(client, "web").uniqueIdentifier();
            Renewed renewed = Certificates.renew(client, old);
            assertEquals(List.of(), renewed.problems());
            assertEquals(List.of("web"), renewed.created().names());
            assertEquals(old, renewed.replaced().uniqueIdentifier());
            assertEquals(State.ACTIVE, renewed.replaced().state());
            Id id = renewed.created().uniqueIdentifier();
            assertEquals(id, renewed.replaced().replacedBy());
            assertEquals(id, Certificates.renew(client, old).created().uniqueIdentifier());

            String key = client.createKeyPair(CryptographicAlgorithm.EC, 256).send()
                .publicKeyUniqueIdentifier().toString();
            // Without the O of the old one: it does not take the name.
            RenewOptions other = new RenewOptions().publicKey(key).offset(Duration.ofHours(1))
                .attributes(List.of(Item.text(Tag.CERTIFICATE_SUBJECT_CN, "web.example.com")));
            Renewed wrong = Certificates.renew(client, id, other);
            assertEquals(RotationProblem.Kind.NOT_AS_REPLACED, wrong.problems().get(0).kind());
            assertEquals(Id.of(key), wrong.created().publicKey());
            assertEquals(List.of("web" + Certificates.RENEWING_SUFFIX), wrong.created().names());
            assertEquals(List.of("web"), wrong.replaced().names());

            // Out of use, it replaces nothing: the old one warns again.
            client.revoke(id, Item.structure(Tag.REVOCATION_REASON,
                Item.enumeration(Tag.REVOCATION_REASON_CODE, RevocationReasonCode.SUPERSEDED))).send();
            assertEquals(List.of(true), Certificates.list(client, MONTH).certificates().stream()
                .filter(one -> one.uniqueIdentifier().equals(old)).map(InventoryCertificate::expiring).toList());
            AgilityException why = assertThrows(AgilityException.class, () -> Certificates.renew(client, old));
            assertEquals(AgilityException.REFUSED, why.status());
        }
    }

    @Test
    void whatCannotBeRenewed() throws Exception {
        try (Client client = connect(TestServer.get().certificates(), null)) {
            Id broken = named(client, "broken").uniqueIdentifier();
            AgilityException why = assertThrows(AgilityException.class, () -> Certificates.renew(client, broken));
            assertEquals(AgilityException.NOT_KNOWN, why.status());
            Id web = named(client, "web").uniqueIdentifier();
            byte[] request = "not one".getBytes(StandardCharsets.US_ASCII);
            why = assertThrows(AgilityException.class,
                () -> Certificates.renew(client, web, new RenewOptions().certificateRequest(request)));
            assertEquals(AgilityException.REFUSED, why.status());
        }
        // A server that has no Re-certify says so, and nothing changed.
        try (Client client = connect(TestServer.get().port, null)) {
            assertThrows(KmipException.class, () -> Certificates.renew(client, "no such one"));
        }
    }

    @Test
    void anErrorAfterTheReCertifyLosesNothing() throws Exception {
        OutOfMemoryError stop = new OutOfMemoryError("a test's");
        boolean[] made = {false};
        try (Client client = connect(TestServer.get().certificates(), message -> {
            if (made[0]) {
                throw stop;
            }
            made[0] = message.find(Tag.OPERATION).enumerationValue() == Operation.RE_CERTIFY;
            return Verdict.send();
        })) {
            Id old = named(client, "web").uniqueIdentifier();
            Renewed renewed = Certificates.renew(client, old);
            assertTrue(renewed.problems().stream().anyMatch(it -> it.kind() == RotationProblem.Kind.UNREAD));
            made[0] = false;
            // Called again, it goes on with the same one.
            Renewed again = Certificates.renew(client, old);
            made[0] = false;
            assertEquals(renewed.created().uniqueIdentifier(), again.created().uniqueIdentifier());
            assertEquals(List.of(), again.problems());
        }
    }
}
