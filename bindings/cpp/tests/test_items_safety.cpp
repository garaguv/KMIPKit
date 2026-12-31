#include "test_harness.hpp"

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string_view>
#include <utility>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

#ifdef __GNUC__
// GCC takes the malloc of the operator new below, once inlined, for another allocator.
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
#endif

// Every block this program frees is searched for this secret first.
constexpr std::string_view kSecret = "correct horse battery staple";
static std::atomic<int> freed_with_the_secret{0};
constexpr std::size_t kHeader = alignof(std::max_align_t);

// After how many allocations of this thread one fails; none if negative.
static thread_local int fail_after = -1;

void* operator new(std::size_t size) {
    if (fail_after >= 0 && fail_after-- == 0) {
        throw std::bad_alloc();
    }
    auto* block = static_cast<unsigned char*>(std::malloc(size + kHeader));
    if (block == nullptr) {
        throw std::bad_alloc();
    }
    std::memcpy(block, &size, sizeof(size));
    return block + kHeader;
}

void operator delete(void* pointer) noexcept {
    if (pointer == nullptr) {
        return;
    }
    auto* bytes = static_cast<unsigned char*>(pointer);
    std::size_t size = 0;
    std::memcpy(&size, bytes - kHeader, sizeof(size));
    if (std::search(bytes, bytes + size, kSecret.begin(), kSecret.end()) != bytes + size) {
        ++freed_with_the_secret;
    }
    std::free(bytes - kHeader);
}

void operator delete(void* pointer, std::size_t) noexcept { operator delete(pointer); }

namespace {

/// Answers what is not a message, with the secret in it.
struct Silent : CustomTransport {
    std::vector<std::uint8_t> exchange(std::span<const std::uint8_t>) override { return {}; }
};

struct Nonsense : CustomTransport {
    std::vector<std::uint8_t> exchange(std::span<const std::uint8_t>) override {
        return {kSecret.begin(), kSecret.end()};
    }
};

} // namespace

int main() {
    return run_suite("ItemsAndSafety", {
        {"abi_version_metadata_and_spec_names", [&] {
            check_abi();
            KMIP_CHECK_EQ(abi_version(), kExpectedAbiVersion);
            KMIP_CHECK(has_async());
            KMIP_CHECK(has_probe());

            KMIP_CHECK_EQ(tag_name(Tag::UniqueIdentifier), std::string("Unique Identifier"));
            KMIP_CHECK(tag_in_version(Tag::UniqueIdentifier, Version::V2_1));
            KMIP_CHECK_EQ(
                value_name(Tag::ObjectType, spec::to_raw(spec::ObjectType::SymmetricKey)),
                std::string("Symmetric Key"));
            KMIP_CHECK_EQ(version_name(Version::V2_1), std::string("2.1"));
            KMIP_CHECK_EQ(spec::to_string(spec::CryptographicAlgorithm::AES), std::string("AES"));

            auto mask =
                spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt;
            KMIP_CHECK(spec::has(mask, spec::CryptographicUsageMask::Encrypt));
            KMIP_CHECK(!spec::has(mask, spec::CryptographicUsageMask::Sign));
            KMIP_CHECK(spec::to_string(mask).find("Encrypt") != std::string::npos);
            KMIP_CHECK(spec::has(spec::ObjectClassMask::User, spec::ObjectClassMask::User));
            using Protection = spec::ProtectionStorageMask;
            KMIP_CHECK(!spec::has(Protection::None, Protection::Software));
            using Storage = spec::StorageStatusMask;
            KMIP_CHECK(!spec::has(Storage::None, Storage::OnLineStorage));
            KMIP_CHECK_EQ(spec::to_raw(spec::Data::Encrypt), 2u);
            KMIP_CHECK_EQ(spec::to_raw(spec::Ephemeral::Empty), 2u);
            KMIP_CHECK_EQ(spec::to_raw(spec::ItemType::Integer), 2u);
            KMIP_CHECK_EQ(spec::to_raw(spec::PKCS11Function::CFinalize), 2u);
            KMIP_CHECK_EQ(spec::to_raw(spec::PKCS11ReturnCode::Cancel), 1u);

            auto vendors = vendor_products();
            KMIP_CHECK(!vendors.empty());
            KMIP_CHECK(!vendor_product("cosmian").empty());
            int listed = 0;
            for (const auto& entry : vendor_tags("cosmian")) {
                if (entry.wire_name == "CertificateAttributes") {
                    ++listed;
                    KMIP_CHECK_EQ(entry.value, vendor_tag("Cosmian KMS", "CertificateAttributes"));
                    KMIP_CHECK(entry.item_type == ItemType::Structure);
                    KMIP_CHECK_EQ(entry.since, "5.30.0");
                    KMIP_CHECK(!entry.introduced && entry.enumeration.empty());
                }
            }
            for (const auto& entry : vendor_values("cosmian")) {
                if (entry.wire_name == "GCMSIV") {
                    ++listed;
                    KMIP_CHECK_EQ(entry.enumeration, "Block Cipher Mode");
                    KMIP_CHECK(entry.tags == std::vector<Tag>{Tag::BlockCipherMode});
                    KMIP_CHECK(!entry.item_type.has_value());
                }
            }
            KMIP_CHECK_EQ(listed, 2);
            KMIP_CHECK(vendor_tags("no such product").empty());

            KMIP_CHECK(!library_version().empty());
            KMIP_CHECK(openssl_version().rfind("OpenSSL ", 0) == 0);
            KMIP_CHECK_EQ(
                mask_describe(Tag::CryptographicUsageMask, spec::to_raw(mask)),
                std::string("Encrypt | Decrypt"));
            KMIP_CHECK(mask_describe(Tag::ObjectType, 1u).empty());
            KMIP_CHECK(link_tag(spec::LinkType::PublicKeyLink, Version::V2_1) == Tag::Link);
            KMIP_CHECK(
                link_tag(spec::LinkType::PublicKeyLink, Version::V3_0) == Tag::PublicKeyLink);
            KMIP_CHECK_EQ(to_string(ErrorKind::PoolTimeout), std::string_view("POOL_TIMEOUT"));
        }},
        {"item_roundtrip_ttlv_json_xml_and_wipe", [&] {
            Item root = Item::structure(Tag::Attributes);
            root.add(Item::enumeration(Tag::CryptographicAlgorithm, spec::CryptographicAlgorithm::AES));
            root.add(Item::integer(Tag::CryptographicLength, 256));
            root.add(Item::boolean(Tag::Sensitive, true));
            root.add(Item::text(Tag::ObjectGroup, "vault"));
            root.add(Item::bytes(Tag::KeyMaterial, std::vector<std::uint8_t>{0xDE, 0xAD, 0xBE, 0xEF}));

            for (Encoding enc : {Encoding::Ttlv, Encoding::Json, Encoding::Xml}) {
                auto encoded = root.encode(enc);
                KMIP_CHECK(!encoded.empty());
                auto decoded = Item::decode(enc, encoded);
                KMIP_CHECK_EQ(decoded.tag(), Tag::Attributes);
                KMIP_CHECK_EQ(decoded.count(), std::size_t{5});
                const Item* len_item = decoded.child(Tag::CryptographicLength);
                KMIP_CHECK(len_item != nullptr);
                KMIP_CHECK(len_item->as_integer() == 256);
            }

            KMIP_CHECK(!root.describe().empty());
            root.wipe();
            const Item* km = root.child(Tag::KeyMaterial);
            KMIP_CHECK(km != nullptr);
            KMIP_CHECK(km->as_bytes()->empty());
        }},
        {"only_a_structure_has_children", [&] {
            Item number = Item::integer(Tag::BatchCount, 1);
            (void)error_of([&] { (void)number.children(); });
            KMIP_CHECK(std::as_const(number).children().empty());
            Item structure = Item::structure(Tag::Attributes);
            structure.children().push_back(std::move(number));
            KMIP_CHECK_EQ(structure.count(), std::size_t{1});
        }},
        {"an_item_inside_another_is_changed_in_place", [&] {
            Item message = Item::structure(
                Tag::RequestPayload, {Item::structure(Tag::Attributes), Item::boolean(Tag::Sensitive, true)});
            message.find(Tag::Attributes)->add(Item::integer(Tag::CryptographicLength, 256));
            message.at(1) = Item::boolean(Tag::Sensitive, false);
            KMIP_CHECK(
                message ==
                Item::structure(
                    Tag::RequestPayload,
                    {Item::structure(
                         Tag::Attributes, {Item::integer(Tag::CryptographicLength, 256)}),
                     Item::boolean(Tag::Sensitive, false)}));
            KMIP_CHECK(message.find(Tag::Digest) == nullptr);
        }},
        {"an_item_is_read_within_limits", [&] {
            const Item item = Item::structure(
                Tag::Attributes, {Item::integer(Tag::CryptographicLength, 256)});
            for (Encoding enc : {Encoding::Ttlv, Encoding::Json, Encoding::Xml}) {
                const auto whole = item.encode(enc);
                KMIP_CHECK(Item::decode(enc, whole, DecodeLimits{.max_message_size = whole.size(), .max_depth = 2}) == item);
                KMIP_CHECK(Item::decode(enc, whole, DecodeLimits{}) == item);
                (void)error_of<Error>(
                    [&] { (void)Item::decode(enc, whole, DecodeLimits{.max_message_size = whole.size() - 1}); },
                    ErrorKind::InvalidArgument);
                (void)error_of<Error>(
                    [&] { (void)Item::decode(enc, whole, DecodeLimits{.max_depth = 1}); }, ErrorKind::InvalidArgument);
            }
        }},
        {"braces_are_the_limits_and_not_no_names", [&] {
            const Item item = Item::bytes(Tag::Data, std::vector<std::uint8_t>(17 << 20));
            const auto whole = item.encode(Encoding::Ttlv);
            KMIP_CHECK(Item::decode(Encoding::Ttlv, whole) == item);
            (void)error_of<Error>(
                [&] { (void)Item::decode(Encoding::Ttlv, whole, {}); }, ErrorKind::InvalidArgument);
        }},
        {"an_item_read_deep_is_used", [&] {
            // Deeper than a message is sent: handed back to the library all the same.
            std::string xml =
                "<SymmetricKey><KeyBlock><KeyFormatType type=\"Enumeration\" value=\"Raw\"/><KeyValue>"
                "<KeyMaterial type=\"ByteString\" value=\"010203\"/><Attributes><Attribute>"
                "<VendorIdentification type=\"TextString\" value=\"acme\"/>"
                "<AttributeName type=\"TextString\" value=\"deep\"/>";
            for (int level = 0; level < 70; ++level) xml += "<AttributeValue>";
            for (int level = 0; level < 70; ++level) xml += "</AttributeValue>";
            xml += "</Attribute></Attributes></KeyValue></KeyBlock></SymmetricKey>";
            const std::vector<std::uint8_t> bytes(xml.begin(), xml.end());
            const Item key = Item::decode(Encoding::Xml, bytes, DecodeLimits{.max_depth = 100});
            KMIP_CHECK(key.describe().starts_with("SymmetricKey\n"));
            KMIP_CHECK(!Structures::link_type_of(key).has_value());
            KMIP_CHECK(Structures::object_type_of(key) == spec::ObjectType::SymmetricKey);
            KMIP_CHECK(Structures::key_bytes(key, Version::V2_1).size() == 3);
            const Item* attribute = key.find(Tag::Attribute);
            KMIP_CHECK(attribute != nullptr);
            KMIP_CHECK(types::VendorAttribute::from_item(*attribute).attribute_name == "deep");
        }},
        {"an_item_is_described_with_the_names_of_a_vendor", [&] {
            const Item theirs = Item::structure(
                static_cast<Tag>(vendor_tag("Cosmian KMS", "CertificateAttributes")));
            KMIP_CHECK(theirs.describe().find("Certificate Attributes") == std::string::npos);
            Naming names;
            names.vendors = {"Cosmian KMS"};
            KMIP_CHECK_EQ(theirs.describe(names), std::string("Certificate Attributes\n"));
            names.vendors = {"no such product"};
            (void)error_of<InvalidArgumentError>(
                [&] { (void)theirs.describe(names); }, ErrorKind::InvalidArgument);
        }},
        {"listener_options_say_whether_they_verify_clients", [&] {
            ListenerOptions options;
            KMIP_CHECK(options.verifies_clients());
            options.insecure_accept_anyone = true;
            KMIP_CHECK(!options.verifies_clients());
        }},
        {"ttlv_of_any_size_is_read", [&] {
            const Item large = Item::bytes(
                Tag::Data, std::vector<std::uint8_t>((std::size_t{16} << 20) + 1));
            KMIP_CHECK(Item::decode(Encoding::Ttlv, large.encode(Encoding::Ttlv)) == large);
            const Item empty = Item::bytes(Tag::Data, std::vector<std::uint8_t>{});
            KMIP_CHECK(Item::decode(Encoding::Ttlv, empty.encode(Encoding::Ttlv)) == empty);
        }},
        {"nothing_is_half_done_without_memory", [&] {
            Attributes list;
            for (int i = 0; i < 200; ++i) {
                // Each allocation of the two lists fails in turn.
                for (int after = 0; after < 2; ++after) {
                    Item item = Item::integer(Tag::CryptographicLength, i);
                    fail_after = after;
                    try {
                        list.add_raw(std::move(item));
                    } catch (const std::bad_alloc&) {
                    }
                    fail_after = -1;
                }
                list.add_integer(Tag::CryptographicLength, i);
            }
            for (std::size_t i = 0; i < list.size(); ++i) {
                const bool last_of_its_round =
                    i + 1 == list.size() || list.at(i + 1).as_integer() != list.at(i).as_integer();
                KMIP_CHECK_EQ(list.is_raw(i), !last_of_its_round);
            }

            // An operation without its receipt is not in the batch.
            auto client = Client::over(std::make_unique<LoopBack>(), Version::V2_1);
            auto batch = client.batch();
            std::size_t added = 0;
            for (int after = 0; after < 40; ++after) {
                fail_after = after;
                try {
                    (void)batch.add(query_operations());
                    ++added;
                } catch (const std::bad_alloc&) {
                }
                fail_after = -1;
            }
            KMIP_CHECK(added > 0 && added < 40);
            KMIP_CHECK_EQ(batch.send().count(), added);
        }},
        {"the_identifiers_of_kmip_3_are_read_and_written", [&] {
            auto newest = Client::over(std::make_unique<LoopBack>(), Version::V3_0);
            LocateRequest by_id{};
            by_id.attributes.unique_identifier("k", newest.version());
            newest.validate_request(by_id);
            const std::vector<std::uint8_t> wire = {
                0x42, 0x00, 0x94, 0x0C, 0, 0, 0, 2, 'i', 'd', 0, 0, 0, 0, 0, 0};
            const Item id = Item::decode(Encoding::Ttlv, wire);
            KMIP_CHECK(id == Item::identifier(Tag::UniqueIdentifier, "id"));
            KMIP_CHECK(id != Item::text(Tag::UniqueIdentifier, "id"));
            KMIP_CHECK(id.as_text() == std::string_view("id"));
            KMIP_CHECK(id.encode(Encoding::Ttlv) == wire);
            for (const Item& item : {Item::reference(Tag::UniqueIdentifier, "r"),
                                     Item::name_reference(Tag::UniqueIdentifier, "n")}) {
                KMIP_CHECK(Item::decode(Encoding::Ttlv, item.encode(Encoding::Ttlv)) == item);
            }
            KMIP_CHECK(
                Structures::unique_identifier("id", Version::V3_0) == id);
        }},
        {"a_text_with_a_nul_is_written_again", [&] {
            const std::string zero("a\0b", 3);
            for (const Item& text : {Item::text(Tag::Comment, zero), Item::identifier(Tag::Comment, zero),
                     Item::reference(Tag::Comment, zero), Item::name_reference(Tag::Comment, zero)}) {
                const Item item = Item::structure(Tag::Attributes, {text});
                for (const Encoding encoding : {Encoding::Ttlv, Encoding::Json}) {
                    const auto bytes = item.encode(encoding);
                    const Item read = Item::decode(encoding, bytes);
                    KMIP_CHECK(read == item);
                    KMIP_CHECK(read.encode(encoding) == bytes);
                }
            }
        }},
        {"what_cannot_be_written_is_refused", [&] {
            const auto refused = [](const std::function<void()>& body) {
                const auto error =
                    error_of<InvalidArgumentError>(body, ErrorKind::InvalidArgument);
                KMIP_CHECK(error.nothing_was_sent());
                KMIP_CHECK_EQ(error.message().rfind("KMIPKit: ", 0), std::size_t{0});
            };
            const auto encode = [](const Item& child) {
                (void)Item::structure(Tag::Attributes, {child}).encode(Encoding::Ttlv);
            };
            refused([&] { encode(Item{}); });
            refused([&] { encode(Item::integer(static_cast<Tag>(1u), 1)); });
            refused([&] { encode(Item::text(Tag::ObjectGroup, "\xFF")); });
            refused([] { (void)Structures::name(std::string_view("a\0b", 3)); });
            refused([] { (void)Structures::symmetric_key(Item{}); });
            refused([] { (void)vendor_product(std::string_view("cosmian\0", 8)); });
        }},
        {"only_a_protocol_version_says_one", [&] {
            const std::vector<Item> numbers = {
                Item::integer(Tag::ProtocolVersionMajor, 1),
                Item::integer(Tag::ProtocolVersionMinor, 4)};
            KMIP_CHECK(
                Item::structure(Tag::ProtocolVersion, numbers).as_protocol_version() ==
                (ProtocolVersion{1, 4}));
            KMIP_CHECK(!Item::structure(Tag::Attributes, numbers).as_protocol_version());
            KMIP_CHECK(!Item{}.as_protocol_version());
        }},
        {"attributes_keep_which_are_raw", [&] {
            Attributes list({Item::integer(Tag::CryptographicLength, 256)});
            list.add_raw(Item::text(Tag::ObjectGroup, "a"));
            list.append(list);
            KMIP_CHECK_EQ(list.size(), std::size_t{4});
            KMIP_CHECK(!list.is_raw(0) && list.is_raw(1) && !list.is_raw(2) && list.is_raw(3));
            KMIP_CHECK_EQ(list.all(Tag::ObjectGroup).size(), std::size_t{2});

            using std::chrono::system_clock;
            list.add_date_time(
                Tag::ActivationDate, system_clock::time_point(std::chrono::milliseconds(-500)));
            KMIP_CHECK(list.get(Tag::ActivationDate)->as_date_time() == -1);

            const Attributes vendor = Attributes{}.vendor_attribute({"example", "tier"}, "gold");
            KMIP_CHECK(
                vendor.at(0) ==
                Item::structure(
                    Tag::Attribute,
                    {Item::text(Tag::VendorIdentification, "example"),
                     Item::text(Tag::AttributeName, "tier"),
                     Item::text(Tag::AttributeValue, "gold")}));
        }},
        {"freed_memory_has_no_secret", [&] {
            const std::span<const std::uint8_t> bytes(
                reinterpret_cast<const std::uint8_t*>(kSecret.data()), kSecret.size());
            freed_with_the_secret = 0;
            {
                Item item = Structures::username_password_credential("user", kSecret);
                (void)Structures::object_type_of(item); // To C and back.
                Item copy = item;
                copy = Item::bytes(Tag::KeyMaterial, bytes);
                copy = Item::integer(Tag::BatchCount, 1);

                std::vector<std::uint8_t> kept(bytes.begin(), bytes.end());
                UnreadAnswer answer(
                    std::move(kept), kSecret.size(), Encoding::Ttlv, std::string{});
                answer = UnreadAnswer{};

                ResponseInfo info{};
                info.raw_ttlv = Secret(bytes);
            }
            KMIP_CHECK_EQ(freed_with_the_secret.load(), 0);
            {
                // A short one is in the item itself.
                Item item = Item::text(Tag::Password, "hunter2");
                item = Item::integer(Tag::BatchCount, 1);
                unsigned char left[sizeof(Item)];
                std::memcpy(left, static_cast<const void*>(&item), sizeof(left));
                const std::string_view tail = "unter2";
                KMIP_CHECK(
                    std::search(std::begin(left), std::end(left), tail.begin(), tail.end()) ==
                    std::end(left));
            }
            {
                auto client = Client::over(std::make_unique<Nonsense>(), Version::V2_1);
                (void)error_of<Error>([&] { (void)client.query({}); }, ErrorKind::InvalidResponse);
            }
            KMIP_CHECK_EQ(freed_with_the_secret.load(), 0);
            {
                // The message a request hook is given, and the one it gives back.
                auto client = Client::over(std::make_unique<LoopBack>(), Version::V2_1);
                client.set_request_hook(
                    [](Item message) { return Verdict::fill(std::move(message)); });
                (void)client.encrypt("k", bytes).preview();
            }
            KMIP_CHECK_EQ(freed_with_the_secret.load(), 0);
        }},
        {"secret_wipes_and_constant_time_equals", [&] {
            Secret s1("super-secret-value");
            Secret s2("super-secret-value");
            Secret s3("other-secret-value");
            KMIP_CHECK(s1 == s2);
            KMIP_CHECK(s1 != s3);
            s1.wipe();
            KMIP_CHECK(s1.empty());
        }},
        {"structures_and_cosmian_certificate_attributes", [&] {
            CryptographicParameters cp{};
            cp.block_cipher_mode = spec::BlockCipherMode::GCM;
            cp.tag_length = 16;
            cp.iv_length = 96;
            auto cp_item = cp.to_item();
            KMIP_CHECK_EQ(cp_item.tag(), Tag::CryptographicParameters);
            KMIP_CHECK(cp_item.child(Tag::BlockCipherMode) != nullptr);

            vendors::cosmian::CertificateAttributes ca{};
            ca.subject_cn = "app.example.com";
            ca.subject_o = "Example Corp";
            auto ca_item = ca.to_item();
            KMIP_CHECK(!ca_item.empty());

            auto link = Structures::link(spec::LinkType::PublicKeyLink, "pub-123");
            KMIP_CHECK(Structures::link_type_of(link) == spec::LinkType::PublicKeyLink);
            KMIP_CHECK(Structures::linked_object_of(link) == std::optional<std::string>("pub-123"));
            KMIP_CHECK_EQ(
                Attributes{}.link(spec::LinkType::PublicKeyLink, "p", Version::V3_0).at(0).tag(),
                Tag::PublicKeyLink);

            const auto wrapping = Structures::key_wrapping_specification(
                spec::WrappingMethod::Encrypt, "kek", {}, {}, Version::V3_0);
            KMIP_CHECK(
                *wrapping.find(Tag::UniqueIdentifier) ==
                Item::identifier(Tag::UniqueIdentifier, "kek"));

            const auto key = Structures::symmetric_key(Structures::key_block(
                spec::KeyFormatType::Raw, std::vector<std::uint8_t>{1, 2, 3}));
            KMIP_CHECK(Structures::key_bytes(key, Version::V2_1) == Secret({1, 2, 3}));
            (void)error_of<InvalidArgumentError>(
                [] {
                    (void)Structures::key_bytes(
                        Structures::certificate(
                            spec::CertificateType::X509, std::vector<std::uint8_t>{1}),
                        Version::V2_1);
                },
                ErrorKind::InvalidArgument);
        }},
        {"no_bytes_are_bytes_of_length_zero", [&] {
            const auto block = Structures::key_block(spec::KeyFormatType::Raw, {});
            KMIP_CHECK(!block.child(Tag::CryptographicLength));
            const auto zero = Structures::key_block(spec::KeyFormatType::Raw, {}, std::nullopt, 0);
            KMIP_CHECK(zero.child(Tag::CryptographicLength)->as_integer() == 0);
            KMIP_CHECK(block.find(Tag::KeyMaterial)->as_bytes()->empty());
            const auto certificate = Structures::certificate(spec::CertificateType::X509, {});
            KMIP_CHECK(certificate.child(Tag::CertificateValue)->as_bytes()->empty());
            // Refused for what they are, not as an argument that was not given.
            const std::span<const std::uint8_t> none;
            const auto decoded =
                error_of<Error>([&] { (void)Item::decode(Encoding::Ttlv, none); });
            KMIP_CHECK(decoded.message().find("null") == std::string::npos);
            KMIP_CHECK(!respond(Handler{}, none).response.empty());
            auto client = Client::over(std::make_unique<Silent>(), Version::V2_1);
            (void)error_of<Error>([&] { (void)client.query({}); }, ErrorKind::InvalidResponse);
        }},
        {"settings_or_else_merges_only_unset_fields", [&] {
            Settings a{};
            a.mask_names = MaskNames::Number;
            Settings b{};
            b.mask_names = MaskNames::ByName;
            b.tag_names = TagNames::Hexadecimal;
            auto merged = a.or_else(b);
            KMIP_CHECK(merged.mask_names == MaskNames::Number);
            KMIP_CHECK(merged.tag_names == TagNames::Hexadecimal);
        }},
    });
}
