"""Phase 5 verification tests for Level-1 Zero-KMIP, Level-2 fluent API, and S->C handlers."""

from __future__ import annotations

import unittest

import kmipkit
from kmipkit import (
    Attributes,
    CryptoPresets,
    Handler,
    Name,
    ml_dsa_for_nist_category,
    ml_kem_for_nist_category,
    slh_dsa_algorithm,
)
from kmipkit.operations import ModifyAttributeRequest
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    HashingAlgorithm,
    KemAlgorithm,
    PaddingMethod,
)
from kmipkit.errors import KmipError


class TestZeroKmip(unittest.TestCase):
    def test_all_level_1_crypto_presets_round_trip(self) -> None:
        gcm = CryptoPresets.aes_gcm()
        self.assertEqual(gcm.block_cipher_mode, BlockCipherMode.GCM)
        self.assertEqual(gcm.iv_length, 96)
        self.assertEqual(gcm.tag_length, 16)
        self.assertIs(gcm.random_iv, True)

        gcm_dec = CryptoPresets.aes_gcm_for_decrypt()
        self.assertEqual(gcm_dec.block_cipher_mode, BlockCipherMode.GCM)
        self.assertIsNone(gcm_dec.random_iv)

        ccm = CryptoPresets.aes_ccm(96, 16)
        self.assertEqual(ccm.block_cipher_mode, BlockCipherMode.CCM)
        self.assertEqual(ccm.iv_length, 96)
        self.assertEqual(ccm.tag_length, 16)
        with self.assertRaises(KmipError):
            CryptoPresets.aes_ccm(96, 5)

        cbc = CryptoPresets.aes_cbc_pkcs5(for_encrypt=True)
        self.assertEqual(cbc.block_cipher_mode, BlockCipherMode.CBC)
        self.assertEqual(cbc.padding_method, PaddingMethod.PKCS5)

        ctr = CryptoPresets.aes_ctr(32, 1)
        self.assertEqual(ctr.block_cipher_mode, BlockCipherMode.CTR)

        xts = CryptoPresets.aes_xts()
        self.assertEqual(xts.block_cipher_mode, BlockCipherMode.XTS)

        kw = CryptoPresets.aes_kw(padded=False)
        self.assertEqual(kw.block_cipher_mode, BlockCipherMode.NISTKEYWRAP)

        chacha = CryptoPresets.chacha20_poly1305(random_iv=True)
        self.assertEqual(chacha.cryptographic_algorithm, CryptographicAlgorithm.CHACHA20POLY1305)

        oaep = CryptoPresets.rsa_oaep(HashingAlgorithm.SHA_256)
        self.assertEqual(oaep.padding_method, PaddingMethod.OAEP)
        self.assertEqual(oaep.hashing_algorithm, HashingAlgorithm.SHA_256)

        pss = CryptoPresets.rsa_pss(HashingAlgorithm.SHA_384, 48)
        self.assertEqual(pss.padding_method, PaddingMethod.PSS)
        self.assertEqual(pss.salt_length, 48)

        pkcs1 = CryptoPresets.rsa_pkcs1_v15(HashingAlgorithm.SHA_256)
        self.assertEqual(pkcs1.padding_method, PaddingMethod.PKCS1_V1_5)

        ecdsa = CryptoPresets.ecdsa(HashingAlgorithm.SHA_256)
        self.assertEqual(ecdsa.hashing_algorithm, HashingAlgorithm.SHA_256)

        self.assertEqual(
            CryptoPresets.ed25519().cryptographic_algorithm, CryptographicAlgorithm.ED25519
        )
        self.assertEqual(
            CryptoPresets.ed448().cryptographic_algorithm, CryptographicAlgorithm.ED448
        )
        self.assertEqual(
            CryptoPresets.hmac(HashingAlgorithm.SHA_512).hashing_algorithm,
            HashingAlgorithm.SHA_512,
        )
        self.assertEqual(
            CryptoPresets.cmac(CryptographicAlgorithm.AES).cryptographic_algorithm,
            CryptographicAlgorithm.AES,
        )

        self.assertEqual(CryptoPresets.ml_kem().kem_algorithm, KemAlgorithm.MLKEM)
        self.assertEqual(CryptoPresets.dh_kem().kem_algorithm, KemAlgorithm.DHKEM)
        self.assertEqual(CryptoPresets.rsa_sve().kem_algorithm, KemAlgorithm.RSASVE)

    def test_pqc_nist_and_all_24_slh_dsa_variants(self) -> None:
        self.assertEqual(ml_kem_for_nist_category(1), CryptographicAlgorithm.ML_KEM_512)
        self.assertEqual(ml_kem_for_nist_category(3), CryptographicAlgorithm.ML_KEM_768)
        self.assertEqual(ml_kem_for_nist_category(5), CryptographicAlgorithm.ML_KEM_1024)
        with self.assertRaises(KmipError):
            ml_kem_for_nist_category(2)

        self.assertEqual(ml_dsa_for_nist_category(2), CryptographicAlgorithm.ML_DSA_44)
        self.assertEqual(ml_dsa_for_nist_category(3), CryptographicAlgorithm.ML_DSA_65)
        self.assertEqual(ml_dsa_for_nist_category(5), CryptographicAlgorithm.ML_DSA_87)
        with self.assertRaises(KmipError):
            ml_dsa_for_nist_category(1)

        seen = set()
        for shake in (False, True):
            for cat in (1, 3, 5):
                for fast in (False, True):
                    for prehash in (False, True):
                        alg = slh_dsa_algorithm(
                            shake=shake, category=cat, fast=fast, prehash=prehash
                        )
                        seen.add(alg)
        self.assertEqual(len(seen), 24)

    def test_level_2_typed_structures_without_manual_to_item(self) -> None:
        req = ModifyAttributeRequest(
            unique_identifier="key-1",
            new_attribute=Name("rotated-name"),
        )
        self.assertEqual(req.unique_identifier, "key-1")
        self.assertIsNotNone(req.new_attribute)

        attrs = Attributes().add_name("hello")
        self.assertIsNotNone(attrs.single_item())

    def test_all_five_server_to_client_handler_hooks_exist(self) -> None:
        handler = Handler()
        self.assertTrue(hasattr(handler, "on_put"))
        self.assertTrue(hasattr(handler, "on_notify"))
        self.assertTrue(hasattr(handler, "on_query"))
        self.assertTrue(hasattr(handler, "on_discover_versions"))
        self.assertTrue(hasattr(handler, "on_set_endpoint_role"))
        self.assertIsNotNone(kmipkit.ZeroKmip)


if __name__ == "__main__":
    unittest.main()
