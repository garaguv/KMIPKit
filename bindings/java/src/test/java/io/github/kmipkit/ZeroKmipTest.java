package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.NameType;
import io.github.kmipkit.types.Name;
import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;

final class ZeroKmipTest {
    @Test
    void level1PresetsAndPqcSelectorsWork() {
        assertNotNull(ZeroKmip.aesGcm());
        assertNotNull(ZeroKmip.aesGcmForDecrypt());
        assertNotNull(ZeroKmip.aesCcm(96, 16));
        assertThrows(KmipLibraryException.class, () -> ZeroKmip.aesCcm(96, 5));
        assertNotNull(ZeroKmip.aesCbcPkcs5(true));
        assertNotNull(ZeroKmip.aesCtr(32, 1));
        assertNotNull(ZeroKmip.aesXts());
        assertNotNull(ZeroKmip.aesKw(false));
        assertNotNull(ZeroKmip.chacha20Poly1305(true));
        assertNotNull(ZeroKmip.rsaOaep());
        assertNotNull(ZeroKmip.rsaPss(HashingAlgorithm.SHA_384, 48));
        assertNotNull(ZeroKmip.rsaPkcs1V15(HashingAlgorithm.SHA_256));
        assertNotNull(ZeroKmip.ecdsa(HashingAlgorithm.SHA_256));
        assertNotNull(ZeroKmip.ed25519());
        assertNotNull(ZeroKmip.ed448());
        assertNotNull(ZeroKmip.hmac(HashingAlgorithm.SHA_512));
        assertNotNull(ZeroKmip.cmac());
        assertNotNull(ZeroKmip.mlKem());
        assertNotNull(ZeroKmip.dhKem());
        assertNotNull(ZeroKmip.rsaSve());

        assertEquals(CryptographicAlgorithm.ML_KEM_512, ZeroKmip.mlKemForNistCategory(1));
        assertEquals(CryptographicAlgorithm.ML_KEM_768, ZeroKmip.mlKemForNistCategory(3));
        assertEquals(CryptographicAlgorithm.ML_KEM_1024, ZeroKmip.mlKemForNistCategory(5));
        assertThrows(KmipLibraryException.class, () -> ZeroKmip.mlKemForNistCategory(2));

        assertEquals(CryptographicAlgorithm.ML_DSA_44, ZeroKmip.mlDsaForNistCategory(2));
        assertEquals(CryptographicAlgorithm.ML_DSA_65, ZeroKmip.mlDsaForNistCategory(3));
        assertEquals(CryptographicAlgorithm.ML_DSA_87, ZeroKmip.mlDsaForNistCategory(5));
        assertThrows(KmipLibraryException.class, () -> ZeroKmip.mlDsaForNistCategory(1));

        Set<Integer> seen = new HashSet<>();
        int[] cats = {1, 3, 5};
        for (boolean shake : new boolean[] {false, true}) {
            for (int cat : cats) {
                for (boolean fast : new boolean[] {false, true}) {
                    for (boolean prehash : new boolean[] {false, true}) {
                        seen.add(ZeroKmip.slhDsaAlgorithm(shake, cat, fast, prehash));
                    }
                }
            }
        }
        assertEquals(24, seen.size());
    }

    @Test
    void level2TypedRequestsAndFiveServerToClientHandlersWork() {
        ModifyAttributeRequest req = new ModifyAttributeRequest()
            .uniqueIdentifier("key-1")
            .newAttribute(new Name().value("rotated-java").nameType(NameType.UNINTERPRETED_TEXT_STRING));
        assertNotNull(req.uniqueIdentifier());
        assertNotNull(req.newAttribute());

        Handler handler = new Handler()
            .onDiscoverVersions((dv, version, answer) -> answer)
            .onSetEndpointRole((ser, version, answer) -> answer);
        assertNotNull(handler);
    }
}
