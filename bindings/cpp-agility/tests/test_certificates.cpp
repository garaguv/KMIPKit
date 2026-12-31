// The certificates of a server and their renewal, with the client of the core's binding and no
// guard, against a server that is an authority.

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <stop_token>

#include "agility_harness.hpp"
#include "detail/steps.hpp"

using namespace kmipkit;
using namespace kmipkit::agility;
using namespace kmipkit::agility::test;
using namespace std::chrono_literals;

using spec::Operation;

namespace {

constexpr std::chrono::days kMonth(30);

Client connect() { return Client::connect(options(certificates_port(), nullptr)); }

InventoryCertificate named(Client& client, const std::string& name) {
    for (const auto& one : certificates(client, kMonth).certificates) {
        if (one.names == std::vector<std::string>{name}) {
            return one;
        }
    }
    throw kmipkit::test::AssertionFailed("no certificate " + name);
}

void the_list_says_which_expire() {
    auto client = connect();
    const auto found = certificates(client, kMonth, 1);
    KMIP_CHECK(found.complete);
    KMIP_CHECK_EQ(found.certificates.size(), 3u);
    const auto web = named(client, "web");
    const auto now = std::chrono::system_clock::now();
    KMIP_CHECK(web.expiring == true);
    KMIP_CHECK_EQ(web.subject.value(), "CN=web.example.com, O=Example");
    KMIP_CHECK_EQ(web.issuer.value(), "CN=Fake authority");
    KMIP_CHECK_EQ(web.serial_number.value(), "1234");
    KMIP_CHECK(web.state == spec::State::Active);
    KMIP_CHECK(web.not_after.value() > now + std::chrono::days(9));
    KMIP_CHECK(web.not_after.value() < now + std::chrono::days(11));
    KMIP_CHECK(web.not_before.value() < now);
    KMIP_CHECK(web.public_key && !web.replaced_by && !web.error);
    const auto shop = named(client, "shop");
    KMIP_CHECK(shop.expiring == false);
    KMIP_CHECK((shop.alternative_names ==
                std::vector<std::string>{"DNS:shop.example.com", "DNS:www.shop.example.com"}));
    const auto broken = named(client, "broken");
    KMIP_CHECK(!broken.expiring && !broken.not_after && broken.error);
    fails(Status::InvalidArgument, [&] { (void)certificates(client, -1s); });
}

void the_cbom_has_them_and_needs_no_policy() {
    auto client = connect();
    const auto web = named(client, "web");
    KMIP_CHECK_EQ(web.signature_algorithm.value(), "ecdsa-with-SHA256");
    KMIP_CHECK_EQ(web.key_algorithm.value(), "EC");
    KMIP_CHECK_EQ(web.key_length.value(), 256);
    const auto keys = inventory(client, 1);
    KMIP_CHECK(keys.complete);
    KMIP_CHECK_EQ(keys.keys.size(), 2u);
    for (const auto& key : keys.keys) {
        KMIP_CHECK(key.state == spec::State::Active && !key.error);
        KMIP_CHECK_EQ(to_string(key.made_under), "NOT_ASKED");
        KMIP_CHECK(key.today == RulesToday{RulesToday::Answer::NotAsked});
        KMIP_CHECK(key.policies.empty() && !key.recipe && !key.due);
    }
    const auto has = [](const std::string& text, std::string_view part) {
        return text.find(part) != std::string::npos;
    };
    KMIP_CHECK(has(keys.csv(), ",web-key,Active,,256,unknown,,,,,,"));
    KMIP_CHECK(!has(keys.cbom(), "kmipkit:rules-today") && !has(keys.cbom(), "\"certificate\""));

    const auto found = certificates(client, 0s);
    const std::string cbom = keys.cbom(found);
    KMIP_CHECK(has(cbom, "CN=web.example.com, O=Example"));
    KMIP_CHECK(has(cbom, "\"subjectPublicKeyRef\": \"key:" + web.public_key.value().text + "\""));
    const CertificateInventory made{found.certificates, true};
    KMIP_CHECK(made == found);
    // Those there are now, and not those that were read.
    KMIP_CHECK_EQ(keys.cbom(made), cbom);
    KMIP_CHECK_EQ(keys.cbom(CertificateInventory{{}, true}), keys.cbom());
}

void the_same_key_and_a_new_one() {
    auto client = connect();
    const Id old = named(client, "web").unique_identifier;
    const auto renewed = renew_certificate(client, old);
    KMIP_CHECK(renewed.problems.empty());
    KMIP_CHECK((renewed.created.names == std::vector<std::string>{"web"}));
    KMIP_CHECK_EQ(renewed.replaced.unique_identifier, old);
    KMIP_CHECK(renewed.replaced.state == spec::State::Active);
    const Id id = renewed.created.unique_identifier;
    KMIP_CHECK_EQ(renewed.replaced.replaced_by.value(), id);
    KMIP_CHECK_EQ(renew_certificate(client, old).created.unique_identifier, id);
    const auto again = by_hand(renew_certificate_steps(client.version(), old), client);
    KMIP_CHECK_EQ(again.created.unique_identifier, id);

    const std::string key = client.create_key_pair(spec::CryptographicAlgorithm::EC, 256, kmipkit::KeyPurpose::Sign)
                                .send()
                                .public_key_unique_identifier.text;
    // Without the O of the old one: it does not take the name.
    RenewOptions other{};
    other.public_key = key;
    other.offset = 1h;
    other.attributes.add_text(Tag::CertificateSubjectCN, "web.example.com");
    const auto wrong = renew_certificate(client, id, other);
    KMIP_CHECK(wrong.problems.at(0).kind == RotationProblem::Kind::NotAsReplaced);
    KMIP_CHECK_EQ(to_string(wrong.problems.at(0).kind), "NOT_AS_REPLACED");
    KMIP_CHECK_EQ(wrong.created.public_key.value(), Id::of(key));
    KMIP_CHECK((wrong.created.names ==
                std::vector<std::string>{"web" + std::string(kRenewingSuffix)}));
    KMIP_CHECK((wrong.replaced.names == std::vector<std::string>{"web"}));

    // Out of use, it replaces nothing: the old one warns again.
    (void)client
        .revoke(id, Structures::revocation_reason(spec::RevocationReasonCode::Superseded))
        .send();
    for (const auto& one : certificates(client, kMonth).certificates) {
        KMIP_CHECK(one.unique_identifier != old || one.expiring == true);
    }
    fails(Status::Refused, [&] { renew_certificate(client, old); });
}

void what_cannot_be_renewed() {
    auto client = connect();
    const Id broken = named(client, "broken").unique_identifier;
    fails(Status::NotKnown, [&] { renew_certificate(client, broken); });
    const Id web = named(client, "web").unique_identifier;
    RenewOptions wrong{};
    wrong.certificate_request = std::vector<std::uint8_t>{1, 2, 3};
    fails(Status::Refused, [&] { renew_certificate(client, web, wrong); });
    wrong = {};
    wrong.offset = -1s;
    fails(Status::InvalidArgument, [&] { renew_certificate(client, web, wrong); });
    bool thrown = false;
    try {
        renew_certificate(client, "no such one");
    } catch (const kmipkit::Error&) {
        thrown = true;
    }
    KMIP_CHECK(thrown);
}

void an_error_after_the_re_certify_loses_nothing() {
    bool made = false;
    auto client = Client::connect(options(certificates_port(), [&](Item message) -> Verdict {
        if (made) {
            throw std::runtime_error("a mistake of the program");
        }
        made = operation_of(message) == Operation::ReCertify;
        return Verdict::send();
    }));
    const Id old = named(client, "web").unique_identifier;
    const auto renewed = renew_certificate(client, old);
    KMIP_CHECK(std::any_of(
        renewed.problems.begin(), renewed.problems.end(),
        [](const auto& problem) { return problem.kind == RotationProblem::Kind::Unread; }));
    made = false;
    // Called again, it goes on with the same one.
    const auto again = renew_certificate(client, old);
    KMIP_CHECK_EQ(again.created.unique_identifier, renewed.created.unique_identifier);
    KMIP_CHECK(again.problems.empty());
}

void the_same_over_an_asynchronous_pool() {
    const auto given = options(certificates_port(), nullptr);
    auto client = Client::connect(given);
    auto pool = AsyncPool::open(given, 1);
    const auto found = certificates_async(pool, kMonth).get();
    KMIP_CHECK(found.complete);
    KMIP_CHECK_EQ(found.certificates.size(), 3u);
    const Id old = named(client, "web").unique_identifier;
    const Renewed renewed = renew_certificate_async(pool, old).get();
    KMIP_CHECK(renewed.problems.empty());
    KMIP_CHECK_EQ(renewed.replaced.unique_identifier, old);
    KMIP_CHECK_EQ(renewed.created.unique_identifier, named(client, "web").unique_identifier);
    // By its identifier as a text: the one it has already.
    const Renewed again = renew_certificate_async(pool, old.text).get();
    KMIP_CHECK_EQ(again.created.unique_identifier, renewed.created.unique_identifier);
}

/// It asks for nothing more: it has one problem, and not one for each thing not read.
void a_stop_does_not_lose_the_new_certificate() {
    const auto port = certificates_port();
    auto client = Client::connect(options(port, nullptr));
    std::stop_source stop;
    bool made = false;
    auto pool = AsyncPool::open(
        options(port, [&](Item message) -> Verdict {
            made = made || operation_of(message) == Operation::ReCertify;
            if (made && operation_of(message) == Operation::GetAttributes) {
                stop.request_stop();
            }
            return Verdict::send();
        }),
        1);
    const Id old = named(client, "web").unique_identifier;
    const Renewed renewed = renew_certificate_async(pool, old, {}, stop.get_token()).get();
    KMIP_CHECK_EQ(renewed.problems.size(), 1u);
    KMIP_CHECK_EQ(
        renew_certificate(client, old).created.unique_identifier, renewed.created.unique_identifier);
}

} // namespace

int main() {
    return kmipkit::test::run_suite(
        "certificates",
        {{"the_list_says_which_expire", the_list_says_which_expire},
         {"the_cbom_has_them_and_needs_no_policy", the_cbom_has_them_and_needs_no_policy},
         {"the_same_key_and_a_new_one", the_same_key_and_a_new_one},
         {"what_cannot_be_renewed", what_cannot_be_renewed},
         {"a_stop_does_not_lose_the_new_certificate", a_stop_does_not_lose_the_new_certificate},
         {"the_same_over_an_asynchronous_pool", the_same_over_an_asynchronous_pool},
         {"an_error_after_the_re_certify_loses_nothing",
          an_error_after_the_re_certify_loses_nothing}});
}
