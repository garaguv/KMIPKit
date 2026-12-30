// The structures of KMIP as structures of C++ (kmipkit::types): every one is built from
// crates/kmipkit-ffi/tests/types.txt, compared with the bytes Rust writes and read back.

#include <algorithm>
#include <map>
#include <type_traits>

#include "samples.hpp"

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

void every_structure_is_written_as_rust_does_and_read_back() {
    KMIP_CHECK(samples().size() > 150);
    for (const auto& [name, sample] : samples()) {
        const std::string type = name.substr(0, name.find(' '));
        if (type == "ProtocolVersion") {
            continue; // kmipkit::ProtocolVersion, which is not one of them.
        }
        try {
            with_type(type, [&, &name = name, &sample = sample](auto empty) {
                using T = decltype(empty);
                T made = build<T>(name);
                const Item item = made.to_item();
                KMIP_CHECK(item.encode(Encoding::Ttlv) == sample.ttlv);
                KMIP_CHECK(by_methods(made).to_item() == item);
                T read = T::from_item(item);
                each_field(read, [&](std::string_view field, auto& value) {
                    std::remove_cvref_t<decltype(value)> expected{};
                    for (const Line& line : sample.lines) {
                        if (line.field == field) {
                            put(expected, line.kind, line.value);
                        }
                    }
                    if (!same(value, expected)) {
                        throw AssertionFailed("read otherwise: " + std::string(field));
                    }
                });
                read.wipe();
            });
        } catch (const std::exception& failed) {
            throw AssertionFailed(name + ": " + failed.what());
        }
    }
}

void a_wrapping_specification() {
    types::KeyInformation with;
    with.unique_identifier = Id::of("wrapping");
    with.cryptographic_parameters = CryptographicParameters{
        .block_cipher_mode = spec::BlockCipherMode::NISTKeyWrap};
    types::KeyWrappingSpecification how;
    how.wrapping_method = spec::WrappingMethod::Encrypt;
    how.encryption_key_information = with;
    how.encoding_option = spec::EncodingOption::NoEncoding;

    // What the function there was before gives.
    KMIP_CHECK(how.to_item() ==
        Structures::key_wrapping_specification(spec::WrappingMethod::Encrypt, "wrapping",
            with.cryptographic_parameters, spec::EncodingOption::NoEncoding));
    const auto read = types::KeyWrappingSpecification::from_item(how.to_item());
    KMIP_CHECK_EQ(read.encryption_key_information->unique_identifier.text, "wrapping");
    KMIP_CHECK(read.encryption_key_information->cryptographic_parameters->block_cipher_mode ==
        spec::BlockCipherMode::NISTKeyWrap);
}

void what_has_no_place_is_an_error_that_names_it() {
    types::UsageLimits limits;
    limits.total = 100;
    limits.unit = static_cast<spec::UsageLimitsUnit>(0x80000001); // of no version: its number
    Item item = limits.to_item();
    KMIP_CHECK(types::UsageLimits::from_item(item).unit == limits.unit);
    item.add(Item::integer(static_cast<Tag>(0x540001), 7));
    const auto more = error_of<InvalidArgumentError>([&] { (void)types::UsageLimits::from_item(item); });
    KMIP_CHECK(std::string(more.what()).find("540001") != std::string::npos);
    KMIP_CHECK(more.values().value().unexpected && !more.values().value().missing);
    const auto less = error_of<InvalidArgumentError>(
        [] { (void)types::UsageLimits::from_item(Item::structure(Tag::UsageLimits)); });
    KMIP_CHECK(std::string(less.what()).find("Usage Limits Total") != std::string::npos);
    KMIP_CHECK(less.values().value().missing && !less.values().value().unexpected);
    KMIP_CHECK(less.values().value().tag == Tag::UsageLimitsTotal);
    (void)error_of<InvalidArgumentError>([] { (void)types::UsageLimits::from_item(Item::structure(Tag::Name)); });
    (void)error_of<InvalidArgumentError>([] { (void)types::KeyInformation{}.to_item(); });
}

/// Checks an attribute by its name against its line of tests/attributes.txt, which Rust wrote:
/// `add` gives a list its value, and `read` says it back (nothing if there is none).
template <typename Add, typename Read>
void attribute_is(std::string_view name, Add add, Read read) {
    static const auto lines = [] {
        std::ifstream in("crates/kmipkit-ffi/tests/attributes.txt", std::ios::binary);
        std::map<std::string, std::pair<std::string, std::string>, std::less<>> all;
        for (std::string line; std::getline(in, line);) {
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }
            if (line.starts_with('#')) {
                continue;
            }
            const auto ttlv = line.rfind('\t');
            const auto value = line.rfind('\t', ttlv - 1);
            all[line.substr(0, line.find('\t'))] = {
                line.substr(value + 1, ttlv - value - 1), line.substr(ttlv + 1)};
        }
        return all;
    }();
    const auto line = lines.find(name);
    if (line == lines.end()) {
        throw AssertionFailed("no line of " + std::string(name));
    }
    const Item expected = item_of(line->second.second);
    Attributes attributes;
    const bool none = !read(std::as_const(attributes)).has_value();
    const auto value = add(attributes, line->second.first, expected);
    if (!none || attributes.size() != 1 || !(attributes.at(0) == expected) ||
        !(read(std::as_const(attributes)) == value)) {
        throw AssertionFailed("not as Rust writes it, or read otherwise: " + std::string(name));
    }
}

void every_attribute_is_added_by_its_name_and_read_back() {
#define ATTRIBUTE(name, snake, make)                                                              \
    attribute_is(                                                                                 \
        #name,                                                                                    \
        [](Attributes& list, [[maybe_unused]] const std::string& text,                            \
            [[maybe_unused]] const Item& item) {                                                  \
            using Value = decltype(std::as_const(list).snake())::value_type;                      \
            Value value = make;                                                                   \
            list.snake(value);                                                                    \
            return std::optional<Item>(list.at(0));                                               \
        },                                                                                        \
        [](const Attributes& list) {                                                              \
            const auto value = list.snake();                                                      \
            /* What was read, given to another list, is the same item. */                         \
            return value ? std::optional<Item>(Attributes().snake(*value).at(0)) : std::nullopt;  \
        });
#define NUMBER(name, snake, type) ATTRIBUTE(name, snake, static_cast<Value>(std::stoll(text)))
#define BOOLEAN(name, snake) ATTRIBUTE(name, snake, text == "true")
#undef TEXT // One of windows.h.
#define TEXT(name, snake) ATTRIBUTE(name, snake, text)
#define BYTES(name, snake) ATTRIBUTE(name, snake, hex(text))
#define STRUCTURE(name, snake, type) ATTRIBUTE(name, snake, Value::from_item(item))
#include "../../../crates/kmipkit-ffi/tests/c/attributes.inc"
#undef ATTRIBUTE
#undef NUMBER
#undef BOOLEAN
#undef TEXT
#undef BYTES
#undef STRUCTURE
}

void the_first_attribute_is_read_and_one_of_another_type_is_not() {
    Attributes attributes;
    attributes.comment("one").comment("two").add_text(Tag::ActivationDate, "soon");
    attributes.add_item(Item::structure(Tag::Digest));
    KMIP_CHECK_EQ(attributes.comment().value(), "one");
    KMIP_CHECK(!attributes.activation_date());
    const auto refused = error_of<InvalidArgumentError>([&] { (void)attributes.digest(); });
    KMIP_CHECK(std::string(refused.what()).find("Hashing Algorithm") != std::string::npos);
    (void)error_of<InvalidArgumentError>([&] { attributes.usage_limits(types::UsageLimits{}); });
    KMIP_CHECK_EQ(attributes.size(), 4u);
}

void the_answer_of_poll_is_the_response_of_the_operation_polled() {
    constexpr auto vendor = static_cast<Tag>(0x540001);
    PollResponse polled{};
    polled.fields.push_back(Item::text(Tag::UniqueIdentifier, "made-1"));
    polled.fields.push_back(Item::enumeration(Tag::ObjectType, spec::ObjectType::SymmetricKey));
    polled.info.extensions.push_back(Item::integer(vendor, 7));
    polled.info.unread_attributes.push_back(Item::integer(Tag::State, 1));
    polled.info.raw_ttlv = Secret(std::vector<std::uint8_t>{1, 2});
    const auto created = CreateResponse::from_poll(polled, Version::V2_1);
    KMIP_CHECK_EQ(created.unique_identifier.text, "made-1");
    KMIP_CHECK(created.info.extensions.size() == 1 && created.info.extensions[0].tag() == vendor);
    KMIP_CHECK(created.info.unread_attributes.size() == 1);
    KMIP_CHECK_EQ(created.info.raw_ttlv.size(), 2u);
    KMIP_CHECK(created.info.raw_json.empty());
    const auto refused =
        error_of<InvalidArgumentError>([&] { (void)DestroyResponse::from_poll(polled, Version::V2_1); });
    KMIP_CHECK(std::string(refused.what()).find("Object Type") != std::string::npos);
    // KMIP 3.0 writes an identifier in another way.
    (void)error_of<InvalidArgumentError>(
        [&] { (void)CreateResponse::from_poll(polled, Version::V3_0); });
}

/// An Operation in the answer of a Query is an Integer.
class IntegerOperation : public LoopBack {
public:
    std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) override {
        auto reply = LoopBack::exchange(request);
        const std::uint8_t operation[] = {
            0x42, 0, 0x5C, 5, 0, 0, 0, 4, 0, 0, 0,
            static_cast<std::uint8_t>(spec::Operation::DiscoverVersions)};
        const auto at = std::search(
            reply.begin(), reply.end(), std::begin(operation), std::end(operation));
        KMIP_CHECK(at != reply.end());
        at[3] = 2;
        return reply;
    }
};

void the_payload_of_a_response_that_cannot_be_read() {
    auto client = Client::over(std::make_unique<IntegerOperation>(), Version::V2_1);
    auto batch = client.batch();
    const auto query = batch.add(query_operations());
    const auto read = batch.add(DiscoverVersionsRequest{});
    const auto results = batch.send();
    (void)error_of<InvalidResponseError>(
        [&] { (void)results.get(query); }, ErrorKind::InvalidResponse);
    KMIP_CHECK(!results.payload(query).children_with(Tag::Operation).empty());
    const auto unreadable = results.error(query);
    KMIP_CHECK(unreadable && unreadable->kind() == ErrorKind::InvalidResponse);
    KMIP_CHECK(!unreadable->message().empty());
    KMIP_CHECK(!results.error(read));
    auto another = client.batch();
    const auto foreign = another.add(DiscoverVersionsRequest{});
    (void)error_of<InvalidArgumentError>([&] { (void)results.error(foreign); });
    (void)results.get(read);
    (void)error_of<InvalidArgumentError>([&] { (void)results.payload(read); });
}

/// As in the other languages: it is the server that refuses it. `Id{}` is still no identifier.
void an_empty_identifier_is_sent() {
    auto client = Client::over(std::make_unique<LoopBack>(), Version::V3_0);
    for (const Id& id : {Id::reference(""), Id::by_name("")}) {
        KMIP_CHECK(!client.preview_request(GetRequest{.unique_identifier = id}).empty());
    }
    // Left out, the server would take the object an earlier request of the batch made.
    auto older = Client::over(std::make_unique<LoopBack>(), Version::V2_1);
    const auto with_empty = older.preview_request(DestroyRequest{.unique_identifier = Id::of("")});
    KMIP_CHECK(with_empty.find("UniqueIdentifier") != std::string::npos);
    KMIP_CHECK(
        older.preview_request(DestroyRequest{}).find("UniqueIdentifier") == std::string::npos);
    (void)error_of<InvalidArgumentError>(
        [&] { (void)older.preview_request(DeactivateRequest{}); });
    // Where it is not optional, and in a list, too.
    const auto sent = [&](const auto& request) {
        KMIP_CHECK(client.preview_request(request).find("UniqueIdentifier") != std::string::npos);
    };
    const Id none = Id::of("");
    KMIP_CHECK(none != Id{} && none.empty());
    sent(DeactivateRequest{.unique_identifier = none});
    sent(ObliterateRequest{.unique_identifier = none});
    sent(ValidateRequest{.unique_identifiers = {none}});
    (void)error_of<InvalidArgumentError>(
        [&] { (void)client.preview_request(ValidateRequest{.unique_identifiers = {Id{}}}); });
    KMIP_CHECK((!types::Link{spec::LinkType::ParentLink, none}.to_item().empty()));
    (void)error_of<InvalidArgumentError>(
        [] { (void)types::Link{spec::LinkType::ParentLink, Id{}}.to_item(); });
}

} // namespace

int main() {
    return run_suite("test_types", {
        {"every structure is written as Rust does and read back",
            every_structure_is_written_as_rust_does_and_read_back},
        {"every attribute is added by its name and read back",
            every_attribute_is_added_by_its_name_and_read_back},
        {"the first attribute is read, and one of another type is not",
            the_first_attribute_is_read_and_one_of_another_type_is_not},
        {"the answer of Poll is the response of the operation polled",
            the_answer_of_poll_is_the_response_of_the_operation_polled},
        {"a wrapping specification", a_wrapping_specification},
        {"what has no place is an error that names it",
            what_has_no_place_is_an_error_that_names_it},
        {"an empty identifier is sent", an_empty_identifier_is_sent},
        {"the payload of a response that cannot be read is given",
            the_payload_of_a_response_that_cannot_be_read},
    });
}
