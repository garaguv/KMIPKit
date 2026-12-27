#include "test_harness.hpp"

#include <algorithm>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

/// Answers in the process, and counts.
struct Counted : LoopBack {
    explicit Counted(int& count) : asked(count) {}
    std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) override {
        ++asked;
        return LoopBack::exchange(request);
    }
    int& asked;
};

} // namespace

int main() {
    auto server = TestServer::start();

    return run_suite("Shortcuts", {
        {"create_activate_get_attributes_locate_crypto_and_retire", [&] {
            auto opts = server.tls_options();
            opts.unreadable_attributes = UnreadableAttributes::Keep;
            auto client = Client::connect(opts);

            auto created = client.create_aes_key(256)
                .name("shortcut-aes")
                .usage(spec::CryptographicUsageMask::Encrypt |
                       spec::CryptographicUsageMask::Decrypt)
                .send();
            const std::string id = created.unique_identifier.text;
            KMIP_CHECK(!id.empty());

            // Preview & validate through shortcut
            auto get_call = client.get_attributes(id)
                .attribute(Tag::State)
                .attribute(Tag::Name);
            get_call.validate();
            KMIP_CHECK(!get_call.preview().empty());

            auto pre_attrs = get_call.send();
            KMIP_CHECK(pre_attrs.attributes.state() == spec::State::PreActive);
            KMIP_CHECK(pre_attrs.attributes.name() == std::optional<std::string>("shortcut-aes"));

            client.activate(id).send();
            auto active_attrs = client.get_attributes(id).attribute(Tag::State).send();
            KMIP_CHECK(active_attrs.attributes.state() == spec::State::Active);

            // Locate by name
            auto located = client.locate().name("shortcut-aes").maximum_items(10).send();
            bool found = false;
            for (const auto& lid : located.unique_identifiers) {
                if (lid.text == id) found = true;
            }
            KMIP_CHECK(found);

            // Get object
            auto got = client.get(id).send();
            KMIP_CHECK(!got.object.empty());

            // Encrypt + Decrypt via shortcuts
            const std::vector<std::uint8_t> plain = {1, 2, 3, 4, 5, 6, 7, 8};
            auto enc = client.encrypt(id, plain).send();
            KMIP_CHECK(enc.data.has_value());
            auto dec_call = client.decrypt(id, enc.data->span());
            if (enc.iv_counter_nonce) {
                dec_call.iv(*enc.iv_counter_nonce);
            }
            auto dec = dec_call.send();
            KMIP_CHECK(dec.data.has_value());
            KMIP_CHECK(dec.data->constant_time_equals(plain));

            // Add / Set / Delete attribute shortcuts
            client.add_attribute(id, Item::text(Tag::ObjectGroup, "cpp-group")).send();
            client.delete_attribute(id, Tag::ObjectGroup).send();

            // Revoke & Destroy via shortcuts
            client.revoke(
                id,
                Structures::revocation_reason(
                    spec::RevocationReasonCode::CessationOfOperation, "done"))
                .send();
            client.destroy(id).send();
        }},
        {"register_shortcut_infers_object_type", [&] {
            auto client = Client::connect(server.tls_options());
            std::vector<std::uint8_t> raw_key(32, 0x42);
            auto kb = Structures::key_block(
                spec::KeyFormatType::Raw, raw_key, spec::CryptographicAlgorithm::AES, 256);
            auto sym = Structures::symmetric_key(std::move(kb));

            auto reg = client.register_object(std::move(sym))
                .name("registered-cpp-key")
                .usage(spec::CryptographicUsageMask::Encrypt |
                       spec::CryptographicUsageMask::Decrypt)
                .send();
            KMIP_CHECK(!reg.unique_identifier.empty());
            KMIP_CHECK(
                client.key_bytes(client.get(reg.unique_identifier.text).send().object) ==
                Secret(raw_key));
            client.retire(reg.unique_identifier.text, no_longer_used());

            (void)error_of([&] {
                (void)client.register_object(Structures::name("not a managed object"));
            });
        }},
        {"a_call_is_sent_where_it_was_made", [&] {
            int here = 0;
            int there = 0;
            // The client is gone before the call is sent.
            auto late = Client::over(std::make_unique<Counted>(here), Version::V2_1).destroy("k");
            (void)error_of([&] { (void)late.send(); });
            (void)error_of([&] { (void)late.preview(); });
            (void)error_of([&] { late.validate(); });
            auto later = AsyncPool::open(server.tls_options(), 1).destroy("k");
            (void)error_of([&] { (void)later.send().get(); });

            // Moved, it is the same client; another in its place is not.
            auto client = Client::over(std::make_unique<Counted>(here), Version::V2_1);
            auto call = client.destroy("k");
            {
                const Client moved = std::move(client);
                client = Client::over(std::make_unique<Counted>(there), Version::V2_1);
                const int before = here;
                (void)error_of<ServerError>([&] { (void)call.send(); }, ErrorKind::Server);
                KMIP_CHECK_EQ(here, before + 1);
            }
            (void)error_of([&] { (void)call.send(); });
            KMIP_CHECK(client.is_open());
            KMIP_CHECK_EQ(there, 0);

            // Cancelled, nothing is sent.
            std::stop_source stopped;
            stopped.request_stop();
            const auto cancelled = error_of<CancelledError>(
                [&] { (void)client.destroy("k").send(stopped.get_token()); }, ErrorKind::Cancelled);
            KMIP_CHECK(cancelled.nothing_was_sent());
            KMIP_CHECK_EQ(there, 0);
        }},
        {"the_data_may_be_the_output_of_an_earlier_request", [&] {
            auto client = Client::over(std::make_unique<LoopBack>(), Version::V2_1);
            auto pool = AsyncPool::open(server.tls_options(), 1);
            const std::vector<std::uint8_t> other = {1, 2, 3};
            const auto output = [] { return OperationData::output_of(spec::Data::Decrypt); };
            const auto same = [&](const auto& form, const auto& call, const auto& asynchronous) {
                KMIP_CHECK_EQ(call.preview(), client.preview_request(form));
                KMIP_CHECK_EQ(asynchronous.preview(), pool.preview_request(form));
                KMIP_CHECK(call.request().data->kind == DataKind::OutputOf);
            };
            const auto id = Id::of("k");
            same(SignRequest{.unique_identifier = id, .data = output()},
                 client.sign("k", output()), pool.sign("k", output()));
            same(SignatureVerifyRequest{
                     .unique_identifier = id, .data = output(), .signature_data = other},
                 client.signature_verify("k", output(), other),
                 pool.signature_verify("k", output(), other));
            same(MACRequest{.unique_identifier = id, .data = output()},
                 client.mac("k", output()), pool.mac("k", output()));
            same(MACVerifyRequest{.unique_identifier = id, .data = output(), .mac_data = other},
                 client.mac_verify("k", output(), other), pool.mac_verify("k", output(), other));
            // No bytes, as in 1.2.0.
            KMIP_CHECK(client.sign("k", {}).request().data->kind == DataKind::Bytes);
            KMIP_CHECK(client.mac("k", {}).request().data->kind == DataKind::Bytes);
            (void)client.signature_verify("k", {}, other);
            (void)client.mac_verify("k", {}, other);
            (void)pool.sign("k", {});
            (void)pool.mac("k", {});
            (void)pool.signature_verify("k", {}, other);
            (void)pool.mac_verify("k", {}, other);
            // And what is bytes, and what is data, is taken as before.
            const auto literal = OperationData::of(other);
            auto changing = literal;
            const auto bytes = client.preview_request(
                SignRequest{.unique_identifier = id, .data = literal});
            for (const auto& call : {client.sign("k", other), client.sign("k", {other}),
                     client.sign("k", literal), client.sign("k", changing), client.sign(id, literal),
                     client.sign("k", OperationData::of(other))}) {
                KMIP_CHECK_EQ(call.preview(), bytes);
            }
            KMIP_CHECK_EQ(pool.sign("k", literal).preview(), pool.sign("k", other).preview());
        }},
        {"calls_carry_what_they_are_given", [&] {
            auto client = Client::over(std::make_unique<LoopBack>(), Version::V2_1);
            const auto attributes =
                Attributes{}.add_raw(Item::text(Tag::ObjectGroup, "a")).object_group("b");
            const auto create = client.create(spec::ObjectType::SymmetricKey).attributes(attributes);
            KMIP_CHECK(create.request().attributes.is_raw(0));
            KMIP_CHECK(!create.request().attributes.is_raw(1));

            KMIP_CHECK(client.re_key("k").name("n").request().attributes->name() == "n");
            KMIP_CHECK(client.certify("k").name("n").request().attributes->name() == "n");
            const auto pair = client.create_key_pair(spec::CryptographicAlgorithm::RSA, 2048)
                                  .attribute(Item::text(Tag::ObjectGroup, "g"))
                                  .name("signing", "verifying");
            KMIP_CHECK(pair.request().private_key_attributes->name() == "signing");
            KMIP_CHECK(pair.request().public_key_attributes->name() == "verifying");
            KMIP_CHECK(pair.request().common_attributes->get(Tag::Name) == nullptr);
            KMIP_CHECK(pair.request().common_attributes->get(Tag::ObjectGroup) != nullptr);
            const auto revoke =
                client
                    .revoke("k", Structures::revocation_reason(
                                     spec::RevocationReasonCode::KeyCompromise))
                    .compromised_at(std::chrono::system_clock::time_point(std::chrono::seconds(7)));
            KMIP_CHECK(revoke.request().compromise_occurrence_date == 7);
        }},
    });
}
