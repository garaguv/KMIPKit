// A TLS server whose private key never leaves the KMS, on Windows, macOS and Linux: with BoringSSL or
// AWS-LC, which ask the program for the signature of each handshake. KmsKey is what a program needs, to
// copy.
//
// OpenSSL takes no such callback: docs/cpp/platform-keys.md says what to use with it. This example is
// built only with KMIPKIT_CPP_BORINGSSL, because it needs one of those two libraries. From 1.4.0 on.
//
// The client knows nothing of the KMS. Both ends are in this program, joined in memory: a real one gives
// SSL_set_fd its socket.
#include "common.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
#include <iostream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

#include <openssl/bio.h>
#include <openssl/ec_key.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

namespace {

using namespace kmipkit;
using Mask = spec::CryptographicUsageMask;

/// The key, and connections for the threads that sign at once.
struct KmsKey {
    Pool& pool;
    KmipKey key;

    /// Makes the handshakes of `ssl` sign with this key, which has to outlive it.
    bool serve(SSL* ssl) {
        static constexpr SSL_PRIVATE_KEY_METHOD kMethod{sign, no_decryption, nothing_left};
        SSL_set_private_key_method(ssl, &kMethod);
        return SSL_set_app_data(ssl, this) == 1;
    }

private:
    /// What an algorithm of TLS is for the KMS.
    struct Scheme {
        std::uint16_t algorithm;
        spec::HashingAlgorithm hash;
        std::optional<spec::PaddingMethod> padding;
    };

    /// The signature of a handshake. TLS gives the whole message, and the KMS hashes it: one Sign. The
    /// thread waits for the KMS meanwhile; a server that must not wait answers ssl_private_key_retry,
    /// and signs in another thread.
    static ssl_private_key_result_t sign(SSL* ssl, std::uint8_t* out, std::size_t* out_len, std::size_t max_out,
                                         std::uint16_t algorithm, const std::uint8_t* message,
                                         std::size_t size) {
        using Hash = spec::HashingAlgorithm;
        using Padding = spec::PaddingMethod;
        static constexpr std::array<Scheme, 9> kSchemes{{
            {SSL_SIGN_ECDSA_SECP256R1_SHA256, Hash::SHA256, std::nullopt},
            {SSL_SIGN_ECDSA_SECP384R1_SHA384, Hash::SHA384, std::nullopt},
            {SSL_SIGN_ECDSA_SECP521R1_SHA512, Hash::SHA512, std::nullopt},
            {SSL_SIGN_RSA_PSS_RSAE_SHA256, Hash::SHA256, Padding::PSS},
            {SSL_SIGN_RSA_PSS_RSAE_SHA384, Hash::SHA384, Padding::PSS},
            {SSL_SIGN_RSA_PSS_RSAE_SHA512, Hash::SHA512, Padding::PSS},
            // The three of TLS 1.2 with an RSA key.
            {SSL_SIGN_RSA_PKCS1_SHA256, Hash::SHA256, Padding::PKCS1V1_5},
            {SSL_SIGN_RSA_PKCS1_SHA384, Hash::SHA384, Padding::PKCS1V1_5},
            {SSL_SIGN_RSA_PKCS1_SHA512, Hash::SHA512, Padding::PKCS1V1_5},
        }};
        // No exception may go through the TLS library, which is C.
        try {
            const auto& kms = *static_cast<const KmsKey*>(SSL_get_app_data(ssl));
            const auto scheme = std::find_if(kSchemes.begin(), kSchemes.end(),
                [&](const Scheme& known) { return known.algorithm == algorithm; });
            if (scheme == kSchemes.end()) {
                return ssl_private_key_failure;
            }
            auto client = kms.pool.get(); // it goes back to the pool at the end
            const auto signature = kms.key.sign(client, scheme->hash, scheme->padding, {message, size});
            if (signature.size() > max_out) {
                return ssl_private_key_failure;
            }
            std::copy(signature.begin(), signature.end(), out);
            *out_len = signature.size();
            return ssl_private_key_success;
        } catch (const std::exception& error) {
            // The peer sees a failed handshake, and this program why.
            std::cerr << "the KMS did not sign: " << examples::escaped(error.what()) << '\n';
            return ssl_private_key_failure;
        }
    }

    /// Only TLS 1.2 with the exchange of keys of RSA decrypts, which nobody should offer.
    static ssl_private_key_result_t no_decryption(SSL*, std::uint8_t*, std::size_t*, std::size_t,
                                                  const std::uint8_t*, std::size_t) {
        return ssl_private_key_failure;
    }

    /// Never called: the signature is made at once.
    static ssl_private_key_result_t nothing_left(SSL*, std::uint8_t*, std::size_t*, std::size_t) {
        return ssl_private_key_failure;
    }
};

/// What a function of the TLS library gave, if it did not fail.
template <typename Result>
Result checked(Result result) {
    if (!result) {
        ERR_print_errors_fp(stderr);
        throw std::runtime_error("the TLS library refused");
    }
    return result;
}

/// The certificate of the key for `localhost`, which a real program gets from its authority. Here the
/// authority is a key made for this run, and the client trusts this certificate alone.
bssl::UniquePtr<X509> certificate_of(const KmipKey& key) {
    const auto& der = key.public_key();
    const std::uint8_t* at = der.data();
    const bssl::UniquePtr<EVP_PKEY> subject(checked(d2i_PUBKEY(nullptr, &at, static_cast<long>(der.size()))));
    const bssl::UniquePtr<EC_KEY> curve(checked(EC_KEY_new_by_curve_name(NID_X9_62_prime256v1)));
    const bssl::UniquePtr<EVP_PKEY> authority(checked(EVP_PKEY_new()));
    checked(EC_KEY_generate_key(curve.get()));
    checked(EVP_PKEY_set1_EC_KEY(authority.get(), curve.get()));

    bssl::UniquePtr<X509> certificate(checked(X509_new()));
    const bssl::UniquePtr<X509_NAME> issuer(checked(X509_NAME_new()));
    checked(X509_NAME_add_entry_by_txt(issuer.get(), "CN", MBSTRING_ASC,
        reinterpret_cast<const std::uint8_t*>("Example CA"), -1, -1, 0));
    checked(X509_set_version(certificate.get(), X509_VERSION_3));
    checked(ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), 1));
    checked(X509_gmtime_adj(X509_getm_notBefore(certificate.get()), -300));
    checked(X509_gmtime_adj(X509_getm_notAfter(certificate.get()), 86400));
    checked(X509_set_issuer_name(certificate.get(), issuer.get()));
    checked(X509_set_pubkey(certificate.get(), subject.get()));
    X509V3_CTX context;
    X509V3_set_ctx(&context, certificate.get(), certificate.get(), nullptr, nullptr, 0);
    const bssl::UniquePtr<X509_EXTENSION> names(
        checked(X509V3_EXT_nconf_nid(nullptr, &context, NID_subject_alt_name, "DNS:localhost")));
    checked(X509_add_ext(certificate.get(), names.get(), -1));
    checked(X509_sign(certificate.get(), authority.get(), EVP_sha256()));
    return certificate;
}

/// Goes on with a handshake as far as it can: whether it ended.
bool handshake(SSL* ssl) {
    const int result = SSL_do_handshake(ssl);
    checked(result == 1 || SSL_get_error(ssl, result) == SSL_ERROR_WANT_READ);
    return result == 1;
}

/// A server and a client that trusts its certificate, for one connection.
void serve(KmsKey& kms) {
    const auto certificate = certificate_of(kms.key);
    const bssl::UniquePtr<SSL_CTX> of_server(checked(SSL_CTX_new(TLS_method())));
    checked(SSL_CTX_use_certificate(of_server.get(), certificate.get()));
    const bssl::UniquePtr<SSL> server(checked(SSL_new(of_server.get())));
    checked(kms.serve(server.get())); // in place of SSL_use_PrivateKey

    const bssl::UniquePtr<SSL_CTX> of_client(checked(SSL_CTX_new(TLS_method())));
    SSL_CTX_set_verify(of_client.get(), SSL_VERIFY_PEER, nullptr);
    checked(X509_STORE_add_cert(SSL_CTX_get_cert_store(of_client.get()), certificate.get()));
    checked(X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(of_client.get()), X509_V_FLAG_PARTIAL_CHAIN));
    const bssl::UniquePtr<SSL> client(checked(SSL_new(of_client.get())));
    checked(SSL_set_tlsext_host_name(client.get(), "localhost"));
    checked(SSL_set1_host(client.get(), "localhost"));

    BIO* one = nullptr;
    BIO* other = nullptr;
    checked(BIO_new_bio_pair(&one, 0, &other, 0));
    SSL_set_bio(server.get(), one, one); // they belong to the SSL from now on
    SSL_set_bio(client.get(), other, other);
    SSL_set_accept_state(server.get());
    SSL_set_connect_state(client.get());
    for (bool asked = false, served = false; !asked || !served;) {
        asked = handshake(client.get());
        served = handshake(server.get());
    }

    const std::string_view hello = "hello, signed by the KMS";
    const int length = static_cast<int>(hello.size());
    std::string answer(hello.size(), '\0');
    checked(SSL_write(server.get(), hello.data(), length) == length);
    checked(SSL_read(client.get(), answer.data(), length) == length);
    std::cout << SSL_get_version(client.get()) << ", and the server says: " << answer << '\n';
}

void example(Client& client, Pool& pool) {
    // A real program has the identifiers of its key in its settings.
    const auto pair = client.create_key_pair(spec::CryptographicAlgorithm::EC, 256)
                          .curve(spec::RecommendedCurve::P256)
                          .usage(Mask::Sign, Mask::Verify)
                          .send();
    const std::string private_key = pair.private_key_unique_identifier.text;
    const std::string public_key = pair.public_key_unique_identifier.text;
    try {
        client.activate(private_key).send();
        KmsKey kms{pool, KmipKey(client, private_key, public_key)};
        serve(kms);
    } catch (...) {
        client.retire(private_key, examples::revocation_reason());
        client.retire(public_key, examples::revocation_reason());
        throw;
    }
    client.retire(private_key, examples::revocation_reason());
    client.retire(public_key, examples::revocation_reason());
}

} // namespace

int main() {
    try {
        const auto options = examples::options_from_env();
        auto client = Client::connect(options);
        auto pool = Pool::open(options, 4);
        example(client, pool);
    } catch (const std::exception& error) {
        std::cerr << "error: " << examples::escaped(error.what()) << '\n';
        return 1;
    }
    return 0;
}
