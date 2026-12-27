/*
 * A key of the KMS as what other libraries sign and decrypt with
 * (docs/platform-keys.md), and the keys of tokens over a change (docs/jwt.md).
 * The library verifies each signature with the public key before it gives it,
 * so one that arrives is right.
 *
 * The counterpart of ../rust/src/checks/signing.rs: the same checks, in the
 * same order, with the same rows, variants and texts.
 */

#include "checks.hpp"

#include <kmipkit/jws.hpp>
#include <kmipkit/kmip_key.hpp>

#include "../c/tls.h"

namespace kmipkit::verify {

namespace {

constexpr std::string_view MESSAGE = "signed by a key that never leaves the KMS";
constexpr const char* NEEDS[] = {"Create Key Pair", "Get", "Sign", nullptr};

std::span<const std::uint8_t> message() {
    return {reinterpret_cast<const std::uint8_t*>(MESSAGE.data()), MESSAGE.size()};
}

/// A pair of the server.
kit::Pair pair_of(Session& s, CryptographicAlgorithm algorithm, std::int32_t bits,
                  CryptographicUsageMask private_usage = CryptographicUsageMask::Sign,
                  CryptographicUsageMask public_usage = CryptographicUsageMask::Verify) {
    return kit::key_pair(s, {.algorithm = algorithm,
                             .bits = bits,
                             .curve = algorithm == CryptographicAlgorithm::EC
                                          ? RecommendedCurve::P256
                                          : RecommendedCurve{},
                             .private_usage = private_usage,
                             .public_usage = public_usage});
}

KmipKey key_of(Session& s, const kit::Pair& pair) {
    Client& client = s.client();
    return s.settle("Read the public key",
                    [&] { return KmipKey(client, pair.private_id, pair.public_id); });
}

Bytes sign(Session& s, const KmipKey& key, std::optional<HashingAlgorithm> hash,
           std::optional<PaddingMethod> padding, std::span<const std::uint8_t> data) {
    Client& client = s.client();
    return s.settle("Sign", [&] { return key.sign(client, hash, padding, data); });
}

void changed_keys(Session& s) {
    std::vector<JwsKey> keys;
    for (int i = 0; i < 2; i++) {
        const kit::Pair pair = pair_of(s, CryptographicAlgorithm::EC, 256);
        Client& client = s.client();
        keys.push_back(s.settle("Read the public key",
                                [&] { return JwsKey(client, pair.public_id, "ES256"); }));
        s.settle("Sign", [&] { return keys.back().sign(client, pair.private_id, MESSAGE); });
    }
    const JwsKey &old = keys[0], &fresh = keys[1];
    ensure(old.kid() != fresh.kid(), "the two keys have the same kid");
    // Who verifies finds each by its kid, and the same one twice is there once.
    ensure(JwsKey::jwk_set({old, fresh, old}) ==
               std::format("{{\"keys\":[{},{}]}}", old.jwk(), fresh.jwk()),
           "the set has not the two keys, once each");
}

struct Signer {
    const char* row;
    CryptographicAlgorithm algorithm;
    std::int32_t bits;
    std::vector<std::optional<PaddingMethod>> paddings;
};

void signs_a_message(Session& s, const Signer& signer) {
    const KmipKey key = key_of(s, pair_of(s, signer.algorithm, signer.bits));
    for (const auto padding : signer.paddings) {
        sign(s, key, HashingAlgorithm::SHA256, padding, message());
    }
}

void signs_a_digest(Session& s, const Signer& signer) {
    const KmipKey key = key_of(s, pair_of(s, signer.algorithm, signer.bits));
    const Bytes digest = local(s, local_hashed, HashingAlgorithm::SHA256, message());
    for (const auto padding : signer.paddings) {
        Client& client = s.client();
        s.settle("Sign a digest", [&] {
            return key.sign_digest(client, HashingAlgorithm::SHA256, padding, digest);
        });
    }
}

void ed25519(Session& s) {
    const KmipKey key = key_of(s, pair_of(s, CryptographicAlgorithm::Ed25519, 256));
    sign(s, key, {}, {}, message());
}

void decrypts(Session& s) {
    const KmipKey key = key_of(s, pair_of(s, CryptographicAlgorithm::RSA, 2048,
                                          CryptographicUsageMask::Decrypt,
                                          CryptographicUsageMask::Encrypt));
    EVP_PKEY* public_key =
        made(s, local_public_key_from_der(s.raw(), local_argument(key.public_key())));
    const Bytes encrypted =
        local(s, local_rsa_encrypt, public_key, HashingAlgorithm::SHA256, message());
    Client& client = s.client();
    const Secret opened = s.settle(
        "Decrypt", [&] { return key.decrypt(client, HashingAlgorithm::SHA256, encrypted); });
    ensure(kit::same(opened, message()), "Decrypt gave something else than what was encrypted");
}

void certificate_request(Session& s) {
    const std::string common_name = s.name();
    const KmipKey key = key_of(s, pair_of(s, CryptographicAlgorithm::EC, 256));
    EVP_PKEY* public_key =
        made(s, local_public_key_from_der(s.raw(), local_argument(key.public_key())));
    kmip_bytes request{}, to_sign{};
    if (!local_ok(s.raw(), local_request_to_sign(s.raw(), public_key, common_name.c_str(), &request,
                                                 &to_sign))) {
        throw Fail(s.raw());
    }
    const Bytes signature =
        sign(s, key, HashingAlgorithm::SHA256, {}, std::span(to_sign.data, to_sign.len));
    bool valid = false;
    if (!local_ok(s.raw(), local_request_signed(s.raw(), request, local_argument(signature),
                                                public_key, &valid))) {
        throw Fail(s.raw());
    }
    ensure(valid, "OpenSSL does not accept the request");
}

void tls(Session& s) {
    const KmipKey key = key_of(s, pair_of(s, CryptographicAlgorithm::EC, 256));
    const Folder folder(s);
    if (!tls_with_a_key_of_the_kms(s.raw(), folder.path().c_str(), key.private_key().text.c_str(),
                                   local_argument(key.public_key()))) {
        throw Fail(s.raw());
    }
}

} // namespace

} // namespace kmipkit::verify

void checks_signing(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    s.check_if(AREA_TOKENS, "JWK Set: the old key and the new one after a change",
               "two pairs of P-256, ES256",
               "Create Key Pair; Activate; Get the public key; Sign (for each pair)", NEEDS,
               changed_keys);
    const Signer signers[] = {
        {"Platform key: RSA, PKCS#1 v1.5 and PSS",
         CryptographicAlgorithm::RSA,
         2048,
         {PaddingMethod::PKCS1V1_5, PaddingMethod::PSS}},
        {"Platform key: EC P-256", CryptographicAlgorithm::EC, 256, {std::nullopt}},
    };
    for (const Signer& signer : signers) {
        s.check_if(AREA_PLATFORM_KEYS, signer.row, "a message, with SHA-256",
                   "Create Key Pair; Activate; Get the public key; Sign (Data)", NEEDS,
                   [&](Session& run) { signs_a_message(run, signer); });
        s.check_if(AREA_PLATFORM_KEYS, signer.row, "a digest made here, of SHA-256",
                   "Create Key Pair; Activate; Get the public key; Sign (Digested Data)", NEEDS,
                   [&](Session& run) { signs_a_digest(run, signer); });
    }
    s.check_if(AREA_PLATFORM_KEYS, "Platform key: Ed25519", "a message",
               "Create Key Pair; Activate; Get the public key; Sign (Data)", NEEDS, ed25519);
    static constexpr const char* to_decrypt[] = {"Create Key Pair", "Get", "Decrypt", nullptr};
    s.check_if(AREA_PLATFORM_KEYS, "Platform key: decrypts RSA-OAEP",
               "SHA-256, of what OpenSSL encrypted here with the public key",
               "Create Key Pair (RSA-2048); Activate; Get the public key; Decrypt", to_decrypt,
               decrypts);
    s.check_if(AREA_PLATFORM_KEYS, "Platform key: a certificate request",
               "PKCS#10 of a P-256 key, with SHA-256",
               "Create Key Pair; Activate; Get the public key; Sign (what the request signs)", NEEDS,
               certificate_request);
    static constexpr const char* with_the_module[] = {"--pkcs11-module", "Create Key Pair", "Get",
                                                      "Sign", nullptr};
    s.check_if(AREA_PLATFORM_KEYS, "Platform key: a TLS server",
               "TLS 1.3 on this machine, with a P-256 key",
               "Create Key Pair; Activate; Get the public key; Sign (in the handshake)",
               with_the_module, tls);
}
