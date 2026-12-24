#include "common.hpp"

#include <iostream>
#include <vector>

int main() {
    using namespace kmipkit;
    auto client = Client::connect(examples::options_from_env());

    auto kp = client.create_key_pair(spec::CryptographicAlgorithm::EC, 256)
        .private_attribute(Structures::name("sign-demo"))
        .public_attribute(Structures::name("sign-demo-public"))
        .curve(spec::RecommendedCurve::P256)
        .usage(spec::CryptographicUsageMask::Sign, spec::CryptographicUsageMask::Verify)
        .send();

    const std::string priv_id = kp.private_key_unique_identifier.text;
    const std::string pub_id = kp.public_key_unique_identifier.text;
    client.activate(priv_id).send();
    client.activate(pub_id).send();

    CryptographicParameters sig_params{};
    sig_params.digital_signature_algorithm = spec::DigitalSignatureAlgorithm::ECDSAWithSHA256;

    const std::vector<std::uint8_t> message = {'m', 's', 'g'};
    auto signed_res = client.sign(priv_id, message).cryptographic_parameters(sig_params).send();

    auto verified = client.signature_verify(pub_id, message, signed_res.signature_data.value())
        .cryptographic_parameters(sig_params)
        .send();
    std::cout << "Validity: "
              << (verified.validity_indicator ? spec::to_string(*verified.validity_indicator)
                                              : "none")
              << '\n';

    client.retire(priv_id);
    client.retire(pub_id);
    // Only Valid is a good signature: Invalid, Unknown and none are not.
    return verified.validity_indicator == spec::ValidityIndicator::Valid ? 0 : 1;
}
