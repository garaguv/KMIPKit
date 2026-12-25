// Have the server issue an X.509 certificate for a key pair it holds, and write it as PEM.
//
//     example_certificate
//     KMIP_PROFILE="Cosmian KMS 5.30.0" example_certificate
//
// The first form is KMIP and nothing else. With the profile of Cosmian KMS, which reads the subject
// only from a structure of its own, the example sends that structure instead: it shows how a
// vendor's extension is used (kmipkit/vendors) with the same methods as everything else.
//
// common.hpp says which variables name the server.
#include "common.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

#include <kmipkit/vendors/cosmian.hpp>

namespace {

using namespace kmipkit;
using examples::Made;
using Mask = spec::CryptographicUsageMask;

/// Whether the profile the environment names (KMIP_PROFILE) is Cosmian KMS's.
bool for_cosmian() { return examples::options_from_env().profile_product == "Cosmian KMS"; }

/// The subject as Cosmian KMS 5.30.0 reads it: its own *Certificate Attributes* structure, which
/// kmipkit/vendors builds from named fields (every field is sent, the empty ones too).
Item cosmian_subject(const std::string& common_name) {
    vendors::cosmian::CertificateAttributes subject{};
    subject.subject_cn = common_name;
    subject.subject_o = "Example";
    subject.subject_c = "ES";
    return subject.to_item();
}

/// Writes DER bytes as a PEM certificate: base64, in lines of 64 characters.
void print_pem(std::span<const std::uint8_t> der) {
    static constexpr std::string_view kDigits =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string lines;
    for (std::size_t at = 0; at < der.size(); at += 3) {
        const auto three = der.subspan(at, std::min<std::size_t>(3, der.size() - at));
        std::uint32_t group = 0;
        for (std::size_t i = 0; i < 3; ++i) {
            group = group << 8 | (i < three.size() ? three[i] : 0u);
        }
        lines += kDigits[group >> 18];
        lines += kDigits[group >> 12 & 63];
        lines += three.size() > 1 ? kDigits[group >> 6 & 63] : '=';
        lines += three.size() > 2 ? kDigits[group & 63] : '=';
        if (at % 48 == 45 || at + 3 >= der.size()) {
            lines += '\n';
        }
    }
    std::cout << "-----BEGIN CERTIFICATE-----\n" << lines << "-----END CERTIFICATE-----\n";
}

/// Gives the identifier of what was issued.
std::string certify(Client& client, const std::string& public_key) {
    const std::string common_name = examples::unique_name("certificate");

    // Certify the public key. Without an issuer, the certificate is signed with the private key of
    // the same pair: self-signed.
    auto call = client.certify(public_key);
    if (for_cosmian()) {
        // A vendor's attribute goes in the list as the item it is.
        call.attribute(cosmian_subject(common_name));
    } else {
        // KMIP 2.x: the subject is one attribute per field.
        call.attribute(Item::enumeration(Tag::CertificateType, spec::CertificateType::X509))
            .attribute(Item::text(Tag::CertificateSubjectCN, common_name))
            .attribute(Item::text(Tag::CertificateSubjectO, "Example"))
            .attribute(Item::text(Tag::CertificateSubjectC, "ES"));
    }
    return call.send().unique_identifier.text;
}

void show(Client& client, const std::string& certificate) {
    // A certificate is a managed object like a key: Get returns it, in DER.
    const auto got = client.get(certificate).send();
    if (got.object_type != spec::ObjectType::Certificate) {
        throw std::runtime_error("what was issued is not a certificate");
    }
    const Item* value = got.object.child(Tag::CertificateValue);
    const auto der = value != nullptr ? value->as_bytes() : std::nullopt;
    if (!der) {
        throw std::runtime_error("the certificate has no value");
    }
    print_pem(*der);
}

void example(Client& client) {
    // The private key signs the certificate (CertificateSign); the public key is the one certified.
    const auto pair = client.create_key_pair(spec::CryptographicAlgorithm::RSA, 2048)
                          .usage(Mask::Sign | Mask::CertificateSign, Mask::Verify)
                          .send();
    const Made public_key(client, pair.public_key_unique_identifier.text);
    const Made private_key(client, pair.private_key_unique_identifier.text);
    client.activate(private_key.id()).send();
    client.activate(public_key.id()).send();

    const Made certificate(client, certify(client, public_key.id()));
    std::cout << "issued certificate " << examples::escaped(certificate.id()) << '\n';
    show(client, certificate.id());
}

} // namespace

int main() { return examples::run(example); }
