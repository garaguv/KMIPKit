/*
 * One or more checks for every operation of KMIP 2.0 and 2.1, the ones the
 * server says it does not support included. Those KMIP 3.0 adds are in
 * checks_versions.cpp.
 *
 * The counterpart of ../c/checks_operations.c: the same checks, in the same
 * order, with the same rows, variants and texts. The steps other files of
 * checks need are here too.
 */

#include "checks.hpp"

#include <algorithm>

#include <kmipkit/vendors/cosmian.hpp>

namespace kmipkit::verify {

namespace {

constexpr area OP = AREA_OPERATION;

// ---- What the checks of this file share

/// The identifiers of a response as the Rust verifier prints them: [Id("a"), Id("b")].
std::string ids_line(const std::vector<Id>& ids) {
    std::vector<std::string> parts;
    for (const Id& id : ids) {
        parts.push_back(std::format("Id(\"{}\")", id.text));
    }
    return std::format("[{}]", kit::join(parts));
}

/// Whether the identifiers are this one and no other.
bool only_id(const std::vector<Id>& ids, const std::string& id) {
    return ids.size() == 1 && id == ids[0].text;
}

/// Whether the two lists have the same identifiers, in any order.
bool same_ids(const std::vector<Id>& found, const std::vector<Id>& expected) {
    return found.size() == expected.size() && std::ranges::all_of(expected, [&](const Id& id) {
               return std::ranges::find(found, id.text, &Id::text) != found.end();
           });
}

/// Whether the items are this one and no other.
bool only_item(const std::vector<Item>& items, const Item& item) {
    return items.size() == 1 && kit::item_equal(items[0], item);
}

/// The versions the library speaks, the newest first.
constexpr Version VERSIONS[] = {Version::V3_0, Version::V2_1, Version::V2_0};

} // namespace

std::string maybe_line(const Item& item) {
    return item.empty() ? "None" : std::format("Some({})", kit::item_line(item));
}

Item gcm() {
    return kit::mode(CryptographicAlgorithm::AES, BlockCipherMode::GCM);
}

Item gcm_random_iv() {
    return CryptographicParameters{
        .block_cipher_mode = BlockCipherMode::GCM,
        .cryptographic_algorithm = CryptographicAlgorithm::AES,
        .random_iv = true,
        .tag_length = 16}
        .to_item();
}

std::string create_aes(Session& s, std::int32_t bits, const std::string& name, const Item& extra) {
    auto attributes = Attributes{}
                          .cryptographic_algorithm(CryptographicAlgorithm::AES)
                          .cryptographic_length(bits);
    if (!name.empty()) {
        attributes.name(name);
    }
    attributes.usage(kit::cipher_usage);
    if (!extra.empty()) {
        attributes.add_item(extra);
    }
    const Id id =
        s.go("Create",
             CreateRequest{.object_type = ObjectType::SymmetricKey, .attributes = attributes})
            .unique_identifier;
    s.track(id);
    return id.text;
}

QueryResponse query(
    Session& s, const std::string& step, const std::vector<QueryFunction>& functions) {
    return s.go(step, QueryRequest{.query_functions = functions});
}

namespace {

// ---- Discover Versions, Query, Ping, Log

std::int32_t integer_of(const Item& parent, Tag tag) {
    return kit::child(parent, tag).as_integer().value_or(0);
}

/// "2.1" for a Protocol Version structure.
std::string protocol_version_label(const Item& version) {
    return std::format(
        "{}.{}", integer_of(version, Tag::ProtocolVersionMajor),
        integer_of(version, Tag::ProtocolVersionMinor));
}

void discover_without_list(Session& s) {
    const DiscoverVersionsResponse answer = s.go("Discover Versions", DiscoverVersionsRequest{});
    const std::string version{to_string(s.version())};
    std::vector<std::string> listed;
    for (const Item& item : answer.protocol_versions) {
        listed.push_back(protocol_version_label(item));
    }
    s.note("versions: " + kit::join(listed));
    ensure(std::ranges::find(listed, version) != listed.end(), [&] {
        return std::format("{} is not among {}", version, kit::quoted(listed));
    });
}

/// A version as Rust prints a pair: (2, 1).
std::string version_pair(std::int32_t major, std::int32_t minor) {
    return std::format("({}, {})", major, minor);
}

/// The versions of an answer to Discover Versions, as pairs.
std::vector<std::string> version_pairs(const DiscoverVersionsResponse& answer) {
    std::vector<std::string> pairs;
    for (const Item& version : answer.protocol_versions) {
        pairs.push_back(version_pair(
            integer_of(version, Tag::ProtocolVersionMajor),
            integer_of(version, Tag::ProtocolVersionMinor)));
    }
    return pairs;
}

void discover_with_list(Session& s) {
    std::vector<Item> versions;
    std::vector<std::string> spoken;
    for (const Version version : VERSIONS) {
        const auto major = static_cast<std::int32_t>(static_cast<std::uint32_t>(version) >> 8);
        const auto minor = static_cast<std::int32_t>(static_cast<std::uint32_t>(version) & 0xFF);
        versions.push_back(
            Item::structure(
                Tag::ProtocolVersion,
                {Item::integer(Tag::ProtocolVersionMajor, major),
                 Item::integer(Tag::ProtocolVersionMinor, minor)}));
        spoken.push_back(version_pair(major, minor));
    }
    const DiscoverVersionsResponse answer =
        s.go("Discover Versions", DiscoverVersionsRequest{.protocol_versions = versions});
    const std::vector<std::string> listed = version_pairs(answer);
    // Those of the list the server also says it has without one.
    std::vector<std::string> shared =
        version_pairs(s.go("Discover Versions", DiscoverVersionsRequest{}));
    std::erase_if(shared, [&](const std::string& pair) {
        return std::ranges::find(spoken, pair) == spoken.end();
    });
    ensure(!listed.empty() && listed == shared, [&] {
        return std::format(
            "the server answered [{}], expected the versions shared: [{}]", kit::join(listed),
            kit::join(shared));
    });
}

void query_main(Session& s) {
    const QueryResponse answer = query(
        s, "Query",
        {QueryFunction::QueryOperations, QueryFunction::QueryObjects,
         QueryFunction::QueryServerInformation});
    std::vector<std::string> names;
    for (const auto operation : answer.operations) {
        names.push_back(to_string(operation));
    }
    s.note("operations: " + kit::join(names));
    names.clear();
    for (const auto type : answer.object_types) {
        names.push_back(to_string(type));
    }
    s.note("object types: " + kit::join(names));
    if (answer.vendor_identification) {
        s.note(std::format("vendor: Some(\"{}\")", *answer.vendor_identification));
    } else {
        s.note("vendor: None");
    }
    ensure(!answer.operations.empty(), "no operations");
    ensure(!answer.object_types.empty(), "no object types");
    ensure(answer.server_information.has_value(), "no Server Information");
}

/// One of the other things Query can be asked, and the base object its answer carries (null: none
/// of the catalogue).
struct QueryAsked {
    QueryFunction function;
    std::string label;
    std::string base_object;
};

const std::vector<QueryAsked> OTHER_QUERIES = {
    {QueryFunction::QueryApplicationNamespaces, "Query Application Namespaces", {}},
    {QueryFunction::QueryExtensionList, "Query Extension List", "Extension Information"},
    {QueryFunction::QueryExtensionMap, "Query Extension Map", "Extension Information"},
    {QueryFunction::QueryAttestationTypes, "Query Attestation Types", {}},
    {QueryFunction::QueryRNGs, "Query RNGs", "RNG Parameters"},
    {QueryFunction::QueryValidations, "Query Validations", "Validation Information"},
    {QueryFunction::QueryProfiles, "Query Profiles", "Profile Information"},
    {QueryFunction::QueryCapabilities, "Query Capabilities", "Capability Information"},
    {QueryFunction::QueryClientRegistrationMethods, "Query Client Registration Methods", {}},
    {QueryFunction::QueryDefaultsInformation, "Query Defaults Information", {}},
    {QueryFunction::QueryStorageProtectionMasks, "Query Storage Protection Masks", {}}};

void query_base_object(Session& s, const QueryAsked& asked) {
    const QueryResponse answer = query(s, "Query", {asked.function});
    const std::vector<Item> carried = [&] {
        switch (asked.function) {
        case QueryFunction::QueryExtensionList:
        case QueryFunction::QueryExtensionMap:
            return answer.extension_information;
        case QueryFunction::QueryRNGs:
            return answer.rng_parameters;
        case QueryFunction::QueryValidations:
            return answer.validation_information;
        case QueryFunction::QueryProfiles:
            return answer.profile_information;
        default:
            return answer.capability_information;
        }
    }();
    if (carried.empty()) {
        // It has none to tell of, which is an answer.
        throw Fail::not_run(std::format("the server offers no {}", asked.base_object));
    }
}

void discovery(Session& s) {
    // [operations/discover-versions/without-a-list]
    // The server says every version it has, and that of this connection is one of them.
    // KMIP: Discover Versions (6.1.16 in 2.0 and 2.1, 6.1.21 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DiscoverVersions"/>
    //   <RequestPayload/>
    s.check(
        OP, "Discover Versions", "without a list", "Discover Versions with no Protocol Version",
        discover_without_list);
    // [operations/discover-versions/with-the-client-s-list]
    // Asked for three versions, the server answers with those of the three that it has, in its
    // order of preference, and no other.
    // KMIP: Discover Versions (6.1.16 in 2.0 and 2.1, 6.1.21 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DiscoverVersions"/>
    //   <RequestPayload>
    //     <ProtocolVersion>
    //       <ProtocolVersionMajor type="Integer" value="3"/>
    //       <ProtocolVersionMinor type="Integer" value="0"/>
    //     </ProtocolVersion>
    //     <ProtocolVersion>
    //       <ProtocolVersionMajor type="Integer" value="2"/>
    //       <ProtocolVersionMinor type="Integer" value="1"/>
    //     </ProtocolVersion>
    //     <ProtocolVersion>
    //       <ProtocolVersionMajor type="Integer" value="2"/>
    //       <ProtocolVersionMinor type="Integer" value="0"/>
    //     </ProtocolVersion>
    //   </RequestPayload>
    s.check(
        OP, "Discover Versions", "with the client's list",
        "Discover Versions with Protocol Version 3.0, 2.1, 2.0", discover_with_list);

    // [operations/query/operations-objects-server]
    // The server says its operations, its types of object and who it is: none of the three may be
    // missing.
    // It makes 2 checks: Query | Server Information.
    // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0); Server Information (7.31 in 2.0,
    // 7.37 in 2.1, 7.38 in 3.0).
    // It sends, in KMIP 2.1, for Query:
    //   <Operation type="Enumeration" value="Query"/>
    //   <RequestPayload>
    //     <QueryFunction type="Enumeration" value="QueryOperations"/>
    //     <QueryFunction type="Enumeration" value="QueryObjects"/>
    //     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    //   </RequestPayload>
    s.check(
        OP, "Query", "operations, objects, server information",
        "Query with Query Operations, Query Objects, Query Server Information", query_main);
    s.also(AREA_BASE_OBJECT, "Server Information");

    for (const QueryAsked& asked : OTHER_QUERIES) {
        const std::string sent = std::format("Query with {}", asked.label);
        // The operation works when the server answers; the base object
        // counts as supported only if the answer carries it.
        // [operations/query/other-functions]
        // The server answers each of the other functions of Query. What it answers is looked at in
        // the base objects.
        // It makes 11 checks: Query Application Namespaces | Query Extension List | Query Extension
        // Map | Query Attestation Types | and more.
        // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
        // It sends, in KMIP 2.1, for Query Application Namespaces (in the others change
        // QueryFunction):
        //   <Operation type="Enumeration" value="Query"/>
        //   <RequestPayload>
        //     <QueryFunction type="Enumeration" value="QueryApplicationNamespaces"/>
        //   </RequestPayload>
        s.check(OP, "Query", asked.label, sent, [&](Session& x) {
            query(x, "Query", {asked.function});
        });
        if (!asked.base_object.empty()) {
            // [base-objects/of-query]
            // The answer to that function has the structure it asks for. One of a server that has
            // nothing to tell of is not run, and is no failure.
            // It makes 6 checks: Extension Information: returned by Query Extension List |
            // Extension Information: returned by Query Extension Map | RNG Parameters: returned by
            // Query RNGs | Validation Information: returned by Query Validations | and more.
            // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
            // It sends, in KMIP 2.1, for RNG Parameters: returned by Query RNGs:
            //   <Operation type="Enumeration" value="Query"/>
            //   <RequestPayload>
            //     <QueryFunction type="Enumeration" value="QueryRNGs"/>
            //   </RequestPayload>
            s.check(
                AREA_BASE_OBJECT, asked.base_object, std::format("returned by {}", asked.label),
                sent, [&](Session& x) { query_base_object(x, asked); });
        }
    }

    // [operations/ping/plain]
    // The server answers a request that has nothing in it.
    // KMIP: Ping (6.1.36 in 2.1, 6.1.43 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Ping"/>
    //   <RequestPayload/>
    s.check(OP, "Ping", "plain", "Ping", [&](Session& x) { x.go("Ping", PingRequest{}); });
    // [operations/log/a-message]
    // The server takes a line for its log.
    // KMIP: Log (6.1.28 in 2.0, 6.1.29 in 2.1, 6.1.35 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Log"/>
    //   <RequestPayload>
    //     <LogMessage type="TextString" value="kmipkit-interop: a line for the server's log"/>
    //   </RequestPayload>
    s.check(OP, "Log", "a message", "Log with a Log Message", [&](Session& x) {
        x.go("Log", LogRequest{.log_message = "kmipkit-interop: a line for the server's log"});
    });
}

// ---- Create, Activate, Revoke, Destroy, Locate, Check

void create_aes256(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    const auto key = kit::get_bytes(s, id);
    ensure(key.size() == 32, [&] { return std::format("the key has {} bytes", key.size()); });
    kit::expect_state(s, id, State::PreActive);
}

/// Get of a key that was revoked with `reason`.
void get_revoked(Session& s, RevocationReasonCode reason, State state) {
    const std::string id = kit::active_aes(s, 256, kit::cipher_usage);
    if (state == State::Deactivated && s.version() >= Version::V3_0) {
        s.go("Deactivate", DeactivateRequest{.unique_identifier = Id::of(id)});
    } else {
        kit::revoke(s, id, reason);
    }
    kit::expect_state(s, id, state);
    const auto key = kit::get_bytes(s, id);
    ensure(key.size() == 32, [&] { return std::format("the key has {} bytes", key.size()); });
}

void activate_pre_active(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    kit::activate(s, id);
    kit::expect_state(s, id, State::Active);
}

void revoke_cessation(Session& s) {
    const std::string id = kit::active_aes(s, 256, kit::cipher_usage);
    kit::revoke(s, id, RevocationReasonCode::CessationOfOperation);
    // KMIP 3.0 (6.1.51): Compromised, whatever the reason is.
    kit::expect_state(
        s, id, s.version() >= Version::V3_0 ? State::Compromised : State::Deactivated);
}

void revoke_compromise_date(Session& s) {
    const std::string id = kit::active_aes(s, 256, kit::cipher_usage);
    // The reason alone, with no message.
    const Item reason = Item::structure(
        Tag::RevocationReason,
        {Item::enumeration(Tag::RevocationReasonCode, RevocationReasonCode::KeyCompromise)});
    s.go(
        "Revoke",
        RevokeRequest{
            .unique_identifier = Id::of(id),
            .revocation_reason = reason,
            .compromise_occurrence_date = 1700000000});
    kit::expect_state(s, id, State::Compromised);
}

void destroy(Session& s, const std::string& id) {
    s.go("Destroy", DestroyRequest{.unique_identifier = Id::of(id)});
}

void destroy_pre_active(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    // Without this Get, a server that refuses every Get would pass.
    kit::get_bytes(s, id);
    destroy(s, id);
    bool got{};
    try {
        kit::get(s, id);
        got = true;
    } catch (const Fail& f) {
        s.note(std::format("Get after Destroy: {}", f.refusal()));
        got = false;
    }
    if (got) {
        throw Fail::wrong("Get returns the key after Destroy");
    }
    State state{};
    try {
        state = kit::state(s, id);
    } catch (const Fail& f) {
        // A server may forget a destroyed object altogether, and says so.
        if (!kit::is_gone(f)) {
            throw;
        }
        s.note(std::format("Get Attributes after Destroy: {}", f.refusal()));
        return;
    }
    ensure(state == State::Destroyed, [&] {
        return "the State after Destroy is " + to_string(state);
    });
}

void destroy_active(Session& s) {
    const std::string id = kit::active_aes(s, 256, kit::cipher_usage);
    try {
        destroy(s, id);
    } catch (const Fail& f) {
        s.note(std::format("refused with {}", f.refusal()));
        return;
    }
    throw Fail::wrong("an Active key was destroyed");
}

} // namespace

LocateResponse locate(
    Session& s, const Attributes& attributes, std::optional<std::int32_t> maximum_items,
    std::optional<std::int32_t> offset_items) {
    return s.go(
        "Locate",
        LocateRequest{
            .maximum_items = maximum_items,
            .offset_items = offset_items,
            .attributes = attributes});
}

namespace {

/// A list of attributes that starts with this Name.
Attributes named(const std::string& name) {
    return Attributes{}.name(name);
}

void locate_by_name(Session& s) {
    const std::string name = s.name();
    const std::string id = create_aes(s, 128, name);
    const std::vector<Id> found = locate(s, named(name)).unique_identifiers;
    ensure(only_id(found, id), [&] {
        return std::format("Locate found {}, expected [{}]", ids_line(found), id);
    });
}

void locate_by_several(Session& s) {
    const std::string name = s.name();
    const std::string id = create_aes(s, 192, name);
    const Attributes all = named(name)
                               .object_type(ObjectType::SymmetricKey)
                               .cryptographic_algorithm(CryptographicAlgorithm::AES)
                               .cryptographic_length(192);
    const std::vector<Id> found = locate(s, all).unique_identifiers;
    ensure(only_id(found, id), [&] {
        return std::format("Locate found {}, expected [{}]", ids_line(found), id);
    });
    for (const Item& other :
         {Item::enumeration(Tag::ObjectType, ObjectType::SecretData),
          Item::enumeration(Tag::CryptographicAlgorithm, CryptographicAlgorithm::TripleDES),
          Item::integer(Tag::CryptographicLength, 256)}) {
        const std::vector<Id> none = locate(s, named(name).add_item(other)).unique_identifiers;
        ensure(none.empty(), [&] {
            return std::format(
                "Locate with {} still found {}", kit::item_line(other), ids_line(none));
        });
    }
}

/// The Application Specific Information that marks the keys of `locate_pages`.
Item paging_mark(const std::string& mark) {
    return Item::structure(
        Tag::ApplicationSpecificInformation,
        {Item::text(Tag::ApplicationNamespace, mark), Item::text(Tag::ApplicationData, "paging")});
}

void locate_pages(Session& s) {
    // What marks the three keys is an attribute a client makes up and
    // every version has. An Object Group, which this used, is on some
    // servers a group somebody has to create first.
    const std::string mark = s.name();
    std::vector<Id> ids;
    for (std::int32_t i = 0; i < 3; i++) {
        ids.push_back(Id::of(create_aes(s, 128, {}, paging_mark(mark))));
    }
    const auto by_group = Attributes{}.add_item(paging_mark(mark));
    const std::vector<Id> all = locate(s, by_group).unique_identifiers;
    ensure(same_ids(all, ids), [&] {
        return std::format(
            "Locate (the attribute) found {}, expected {}", ids_line(all), ids_line(ids));
    });
    const LocateResponse page = locate(s, by_group, 2);
    const std::vector<Id>& first = page.unique_identifiers;
    ensure(first.size() == 2, [&] {
        return std::format("Maximum Items 2 returned {}", first.size());
    });
    s.note(
        page.located_items ? std::format("Located Items: Some({})", *page.located_items)
                           : "Located Items: None");
    const std::vector<Id> rest = locate(s, by_group, 2, 2).unique_identifiers;
    ensure(
        rest.size() == 1, [&] { return std::format("Offset Items 2 returned {}", rest.size()); });
    const std::vector<Id> pages = {first[0], first[1], rest[0]};
    ensure(same_ids(pages, ids), [&] {
        return std::format("the two pages are {}, expected {}", ids_line(pages), ids_line(ids));
    });
}

void locate_server_limit(Session& s) {
    const LocateResponse all = locate(s, {});
    const std::size_t returned = all.unique_identifiers.size();
    if (!all.located_items) {
        s.note(
            std::format(
                "{} identifiers, without Located Items: a limit of the server cannot be seen",
                returned));
        return;
    }
    ensure(*all.located_items >= 0, [&] {
        return std::format("Located Items is {}", *all.located_items);
    });
    const auto located = static_cast<std::size_t>(*all.located_items);
    ensure(located >= returned, [&] {
        return std::format("Located Items is {}, and {} identifiers came back", located, returned);
    });
    if (located == returned) {
        s.note(std::format("every object came back: {}", returned));
        return;
    }
    s.note(
        std::format(
            "without Maximum Items the server returns {} of {} (Located Items)", returned,
            located));
    const LocateResponse next = locate(s, {}, {}, static_cast<std::int32_t>(returned));
    ensure(!next.unique_identifiers.empty(), [&] {
        return std::format("Offset Items {} returned nothing, of {}", returned, located);
    });
    for (const Id& id : next.unique_identifiers) {
        ensure(
            std::ranges::find(all.unique_identifiers, id.text, &Id::text) ==
                all.unique_identifiers.end(),
            "Offset Items returned identifiers of the first answer");
    }
}

void locate_by_state(Session& s) {
    const std::string name = s.name();
    const std::string id = create_aes(s, 128, name);
    kit::activate(s, id);
    const std::vector<Id> active = locate(s, named(name).state(State::Active)).unique_identifiers;
    ensure(only_id(active, id), [&] {
        return std::format("Locate (Active) found {}", ids_line(active));
    });
    const std::vector<Id> pre = locate(s, named(name).state(State::PreActive)).unique_identifiers;
    ensure(pre.empty(), [&] { return std::format("Locate (Pre-Active) found {}", ids_line(pre)); });
}

void check_usage_mask(Session& s) {
    const std::string id = kit::active_aes(s, 256, kit::cipher_usage);
    const CheckResponse allowed = s.go(
        "Check",
        CheckRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_usage_mask = CryptographicUsageMask::Encrypt});
    const std::string answered = allowed.unique_identifier.value_or(Id{}).text;
    ensure(id == answered, [&] { return "Check answered for " + answered; });
    // KMIP 2.1 section 6.1.8: if the client may not use the object so, the server does not return
    // the Unique Identifier, and returns the attribute that caused the denial.
    CheckResponse answer{};
    try {
        answer = s.go(
            "Check",
            CheckRequest{
                .unique_identifier = Id::of(id),
                .cryptographic_usage_mask = CryptographicUsageMask::Sign});
    } catch (const Fail& f) {
        s.note(std::format("Check (Sign) refused with {}", f.refusal()));
        return;
    }
    const auto mask = answer.cryptographic_usage_mask;
    if (mask) {
        const std::string bits = mask_describe(Tag::CryptographicUsageMask, to_raw(*mask));
        s.note(
            std::format(
                "Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask Some({})", bits));
    } else {
        s.note("Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask None");
    }
    ensure(
        !answer.unique_identifier && mask.has_value(),
        "Check allows Sign on a key that cannot sign");
}

void life_cycle(Session& s) {
    // [operations/create/aes-256-symmetric-key]
    // The server makes an AES key: Get gives 32 bytes, and its State is Pre-Active because no
    // Activation Date was asked for.
    // KMIP: Create (6.1.8); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP, "Create", "AES-256 symmetric key",
        "Create (Symmetric Key, AES, 256, Encrypt|Decrypt, Name); Get; Get Attributes (State)",
        create_aes256);

    // [operations/get/a-deactivated-key]
    // The server still gives a key that is Deactivated: somebody may have to decrypt what it
    // encrypted.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in
    // 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP, "Get", "a Deactivated key", "Create; Activate; Revoke (Cessation of Operation), or Deactivate in KMIP 3.0; Get",
        [&](Session& x) {
            get_revoked(x, RevocationReasonCode::CessationOfOperation, State::Deactivated);
        });
    // [operations/get/a-compromised-key]
    // The server still gives a key that is Compromised: somebody may have to decrypt what it
    // encrypted.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in
    // 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP, "Get", "a Compromised key", "Create; Activate; Revoke (Key Compromise); Get",
        [&](Session& x) {
            get_revoked(x, RevocationReasonCode::KeyCompromise, State::Compromised);
        });

    // [operations/activate/a-pre-active-key]
    // A key that is Pre-Active is Active after it.
    // KMIP: Activate (6.1.1); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Activate"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP, "Activate", "a Pre-Active key", "Create; Activate; Get Attributes (State)",
        activate_pre_active);

    // [operations/revoke/cessation-of-operation]
    // An Active key that is revoked because it is no longer used stops being Active: it is
    // Deactivated in KMIP 2.x, and Compromised in 3.0, which has Deactivate for the other.
    // KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Revocation Reason (4.47 in 2.0
    // and 2.1, 4.53 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Revoke"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <RevocationReason>
    //       <RevocationReasonCode type="Enumeration" value="CessationOfOperation"/>
    //       <RevocationMessage type="TextString" value="kmipkit interoperability test"/>
    //     </RevocationReason>
    //   </RequestPayload>
    s.check(
        OP, "Revoke", "Cessation of Operation",
        "Create; Activate; Revoke (Cessation of Operation); Get Attributes (State)",
        revoke_cessation);
    // [operations/revoke/key-compromise-with-a-compromise]
    // An Active key that is revoked because somebody else may have it is Compromised, and the
    // server takes the date since when.
    // KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Compromise Occurrence Date
    // (4.11); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Revoke"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <RevocationReason>
    //       <RevocationReasonCode type="Enumeration" value="KeyCompromise"/>
    //     </RevocationReason>
    //     <CompromiseOccurrenceDate type="DateTime" value="2023-11-14T22:13:20+00:00"/>
    //   </RequestPayload>
    s.check(
        OP, "Revoke", "Key Compromise with a Compromise Occurrence Date",
        "Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes "
        "(State)",
        revoke_compromise_date);

    // [operations/destroy/a-pre-active-key]
    // After it, Get of the key fails; if the server still has its record, the State is Destroyed.
    // KMIP: Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Destroy"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP, "Destroy", "a Pre-Active key",
        "Create; Get; Destroy; Get (must fail); Get Attributes (State)", destroy_pre_active);
    // [operations/destroy/an-active-key-is-refused]
    // An Active key cannot be destroyed: the server refuses. That is what passes.
    // KMIP: Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Destroy"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP, "Destroy", "an Active key is refused", "Create; Activate; Destroy (must fail)",
        destroy_active);

    // [operations/locate/by-name]
    // Locate by a Name gives the one object that has it.
    // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //   </RequestPayload>
    s.check(OP, "Locate", "by Name", "Create with a Name; Locate (Name)", locate_by_name);
    // [operations/locate/by-several-attributes]
    // Every attribute has to match: Locate finds the key by four of them, and nothing when any of
    // the last three has another value.
    // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <ObjectType type="Enumeration" value="SymmetricKey"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="192"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP, "Locate", "by several attributes",
        "Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length); Locate "
        "(Name and another value of each of the other three in turn, which must find nothing)",
        locate_by_several);
    // [operations/locate/maximum-items-and-offset-items]
    // Of three keys, Maximum Items 2 gives two, and Offset Items 2 the one that is left: together,
    // the three.
    // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <MaximumItems type="Integer" value="2"/>
    //     <Attributes>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="$NAME_0"/>
    //         <ApplicationData type="TextString" value="paging"/>
    //       </ApplicationSpecificInformation>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP, "Locate", "Maximum Items and Offset Items",
        "Create three keys with one Application Specific Information; Locate (the attribute) with "
        "Maximum Items 2, then Offset Items 2",
        locate_pages);
    // [operations/locate/without-maximum-items-the-server-s]
    // A server that gives fewer objects than it says it found gives others from the Offset Items
    // on. Located Items is never less than what it gave.
    // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes/>
    //   </RequestPayload>
    s.check(
        OP, "Locate", "without Maximum Items: the server's own limit, and Offset Items past it",
        "Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate "
        "again with Offset Items",
        locate_server_limit);
    // [operations/locate/by-state]
    // An Active key is found by its Name and the State Active, and not by the State Pre-Active.
    // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0); State (4.50 in 2.0, 4.57 in 2.1,
    // 4.67 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <State type="Enumeration" value="Active"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP, "Locate", "by State",
        "Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active)",
        locate_by_state);

    // [operations/check/cryptographic-usage-mask]
    // A key that may encrypt passes a Check for Encrypt. For Sign the server refuses, or gives the
    // mask that is not met and no identifier.
    // KMIP: Check (6.1.7); Cryptographic Usage Mask (4.17 in 2.0 and 2.1, 4.19 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Check"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicUsageMask type="Integer" value="Encrypt"/>
    //   </RequestPayload>
    s.check(
        OP, "Check", "Cryptographic Usage Mask",
        "Create (Encrypt|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail, or return a "
        "mask and no Unique Identifier)",
        check_usage_mask);
}

// ---- Register, Get, Export, Import

void register_aes256(Session& s) {
    const auto material = kit::bytes(1, 32);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, material, kit::cipher_usage);
    const auto got = kit::get_bytes(s, id);
    ensure(kit::same(got, material), "Get returned other key material");
}

/// Export of a symmetric key with its attributes; `tolerant`: the response is read tolerantly.
void export_symmetric(Session& s, bool tolerant) {
    const auto material = kit::bytes(2, 32);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, material, kit::cipher_usage);
    const auto request = ExportRequest{.unique_identifier = Id::of(id)};
    Item object;
    std::vector<Item> attributes;
    if (tolerant) {
        const kit::Exported out = kit::export_object(s, request);
        object = out.object;
        attributes = out.attributes;
    } else {
        const ExportResponse answer = s.go("Export", request);
        object = answer.object;
        attributes = answer.attributes.items();
    }
    const auto key = kit::key_bytes(s, object);
    ensure(kit::same(key, material), [&] { return "Export returned " + kit::describe(object); });
    const std::vector<Tag> expected = {
        Tag::State, Tag::CryptographicAlgorithm, Tag::CryptographicLength,
        Tag::CryptographicUsageMask, Tag::Name};
    std::vector<std::string> missing;
    for (const Tag tag : expected) {
        if (kit::items_get(attributes, tag).empty()) {
            missing.push_back(to_string(tag));
        }
    }
    ensure(missing.empty(), [&] { return "the exported attributes lack " + kit::join(missing); });
}

/// Import: stores `object` under the identifier `id`.
std::string import_object(
    Session& s, const std::string& step, const std::string& id, const Item& object,
    const Attributes& attributes, std::optional<bool> replace_existing) {
    return s
        .go(step,
            ImportRequest{
                .unique_identifier = Id::of(id),
                .object_type = Structures::object_type_of(object).value_or(ObjectType{}),
                .replace_existing = replace_existing,
                .attributes = attributes,
                .object = object})
        .unique_identifier.text;
}

void import_exported(Session& s) {
    const auto material = kit::bytes(3, 32);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, material, kit::cipher_usage);
    const kit::Exported out = kit::export_object(s, ExportRequest{.unique_identifier = Id::of(id)});
    const std::string new_id = s.name();
    // The attributes that describe the object, not the ones that
    // identify the original.
    auto attributes = Attributes{};
    for (const Item& attribute : out.attributes) {
        switch (attribute.tag()) {
        case Tag::CryptographicAlgorithm:
        case Tag::CryptographicLength:
        case Tag::CryptographicUsageMask:
        case Tag::State:
        case Tag::ActivationDate:
            attributes.add_item(attribute);
            break;
        default:
            // Left out.
            break;
        }
    }
    const std::string stored = import_object(s, "Import", new_id, out.object, attributes, {});
    s.track(stored);
    ensure(stored == new_id, [&] {
        return std::format("Import stored the object as {} instead of {}", stored, new_id);
    });
    const auto got = kit::get_bytes(s, stored);
    ensure(kit::same(got, material), "Get returned other key material");
    kit::expect_state(s, stored, State::Active);
}

/// An AES-256 key whose bytes come from `seed`.
Item seeded_key(std::int32_t seed) {
    return kit::symmetric_key(kit::bytes(seed, 32), CryptographicAlgorithm::AES, 256);
}

Attributes aes256_attributes() {
    return kit::key_attributes(CryptographicAlgorithm::AES, 256, kit::cipher_usage);
}

/// What marks an object as that of another server (docs/transfer.md).
Item alternative_name(const std::string& value) {
    return Item::structure(
        Tag::AlternativeName,
        {Item::text(Tag::AlternativeNameValue, value),
         Item::enumeration(Tag::AlternativeNameType, AlternativeNameType::UninterpretedTextString)});
}

Attributes aes256_with(const std::vector<Item>& given) {
    auto attributes = aes256_attributes();
    for (const Item& item : given) {
        attributes.add_item(item);
    }
    return attributes;
}

/// Fails unless the object has these attributes as they were given.
void kept(
    Session& s, const std::string& step, const std::string& id, const std::vector<Item>& given) {
    std::vector<Tag> tags;
    for (const Item& item : given) {
        tags.push_back(item.tag());
    }
    const auto found = kit::attributes(s, id, tags);
    std::vector<std::string> lost;
    for (const Item& item : given) {
        if (!kit::items_contain(found, item)) {
            lost.push_back(to_string(item.tag()));
        }
    }
    ensure(lost.empty(), [&] { return step + " did not keep " + kit::join(lost); });
}

void import_of_another_server(Session& s) {
    const std::string new_id = s.name();
    const std::vector<Item> given = {
        Item::enumeration(Tag::State, State::Deactivated),
        Item::date_time(Tag::InitialDate, 1'500'000'000),
        Item::date_time(Tag::ActivationDate, 1'500'000'100),
        Item::date_time(Tag::DeactivationDate, 1'600'000'000),
        alternative_name(s.name())};
    const std::string stored =
        import_object(s, "Import", new_id, seeded_key(6), aes256_with(given), {});
    s.track(stored);
    kept(s, "Import", stored, given);
}

void register_of_another_server(Session& s) {
    const Item mark = alternative_name(s.name());
    const std::vector<Item> given = {
        Item::date_time(Tag::ActivationDate, 1'500'000'100),
        Item::date_time(Tag::OriginalCreationDate, 1'500'000'000), mark};
    const std::string id = kit::register_object(s, seeded_key(7), aes256_with(given));
    kept(s, "Register", id, given);
    const auto found = locate(s, Attributes{}.add_item(mark)).unique_identifiers;
    // Others found with it are the fault of Locate, whose own checks say so.
    ensure(std::ranges::any_of(found, [&](const Id& each) { return id == each.text; }),
           [&] { return std::format("Locate did not find [{}]", id); });
}

void import_replace_existing(Session& s) {
    const std::string new_id = s.name();
    const std::string first =
        import_object(s, "Import", new_id, seeded_key(4), aes256_attributes(), {});
    s.track(first);
    try {
        import_object(
            s, "Import again without Replace Existing", new_id, seeded_key(5), aes256_attributes(),
            {});
    } catch (const Fail& f) {
        s.note(std::format("a second Import without Replace Existing: {}", f.refusal()));
        import_object(
            s, "Import with Replace Existing", new_id, seeded_key(5), aes256_attributes(), true);
        const auto got = kit::get_bytes(s, first);
        ensure(kit::same(got, kit::bytes(5, 32)), "Get returned the material of the first Import");
        return;
    }
    throw Fail::wrong("Import over an existing identifier without Replace Existing succeeded");
}

void storing(Session& s) {
    // [operations/register/aes-256-symmetric-key]
    // Get gives the same bytes that were registered.
    // It makes 4 checks: Register | Get | Key Block | Key Value.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0).
    // It sends, in KMIP 2.1, for Register:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        OP, "Register", "AES-256 symmetric key", "Register (Symmetric Key, Raw key block); Get",
        register_aes256);
    s.also(OP, "Get");
    s.also(AREA_BASE_OBJECT, "Key Block");
    s.also(AREA_BASE_OBJECT, "Key Value");

    // Cosmian KMS sends Short Unique Identifier as a Text String, which the
    // library rejects; the second variant reads the response accepting it,
    // to check the rest.
    // [operations/export/attributes]
    // Export gives the bytes of the key and its attributes. The second check takes a Short Unique
    // Identifier that comes as text, which KMIP does not say, so that the rest can be read.
    // It makes 2 checks: a symmetric key with its attributes, as the library reads it | a symmetric
    // key with its attributes, accepting a Text String as Short Unique Identifier.
    // KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Short Unique Identifier (4.49 in 2.0,
    // 4.56 in 2.1, 4.62 in 3.0).
    // It sends, in KMIP 2.1, for a symmetric key with its attributes, as the library reads it:
    //   <Operation type="Enumeration" value="Export"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP, "Export", "a symmetric key with its attributes, as the library reads it",
        "Register (AES-256); Activate; Export", [&](Session& x) { export_symmetric(x, false); });
    // [operations/export/attributes]
    // Export gives the bytes of the key and its attributes. The second check takes a Short Unique
    // Identifier that comes as text, which KMIP does not say, so that the rest can be read.
    // It makes 2 checks: a symmetric key with its attributes, as the library reads it | a symmetric
    // key with its attributes, accepting a Text String as Short Unique Identifier.
    // KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Short Unique Identifier (4.49 in 2.0,
    // 4.56 in 2.1, 4.62 in 3.0).
    // It sends, in KMIP 2.1, for a symmetric key with its attributes, as the library reads it:
    //   <Operation type="Enumeration" value="Export"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP, "Export",
        "a symmetric key with its attributes, accepting a Text String as Short Unique Identifier",
        "Register (AES-256); Activate; Export", [&](Session& x) { export_symmetric(x, true); });

    // [operations/import/what-export-returned-under-a-new]
    // What Export gave can be imported under an identifier that the client chooses: the new object
    // has the same bytes, and is Active as the first.
    // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Export (6.1.18 in 2.0 and 2.1,
    // 6.1.24 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Import"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <State type="Enumeration" value="Active"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <ActivationDate type="DateTime" value="$NOW"/>
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        OP, "Import", "what Export returned, under a new identifier",
        "Register; Export (read accepting a Text String as Short Unique Identifier); Import (new "
        "Unique Identifier, the exported object and attributes); Get; Get Attributes",
        import_exported);
    // [operations/import/replace-existing]
    // A second Import over the same identifier is refused without Replace Existing, and with it the
    // object has the new bytes.
    // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Import"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <ReplaceExisting type="Boolean" value="true"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        OP, "Import", "Replace Existing",
        "Import (new identifier); Import again with Replace Existing and other material; Get",
        import_replace_existing);
    // What moving the keys of a server to another needs (docs/transfer.md).
    // [operations/import/a-deactivated-key-of-another-server]
    // The server keeps the State and the dates that the key had in the server it comes from, and
    // its Alternative Name.
    // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); State (4.50 in 2.0, 4.57 in 2.1,
    // 4.67 in 3.0); Alternative Name (4.2).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Import"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <State type="Enumeration" value="Deactivated"/>
    //       <InitialDate type="DateTime" value="2017-07-14T02:40:00+00:00"/>
    //       <ActivationDate type="DateTime" value="2017-07-14T02:41:40+00:00"/>
    //       <DeactivationDate type="DateTime" value="2020-09-13T12:26:40+00:00"/>
    //       <AlternativeName>
    //         <AlternativeNameValue type="TextString" value="$NAME_1"/>
    //         <AlternativeNameType type="Enumeration" value="UninterpretedTextString"/>
    //       </AlternativeName>
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        OP, "Import", "a Deactivated key of another server, with its dates",
        "Import (new Unique Identifier; State Deactivated; Initial, Activation and Deactivation "
        "Date; Alternative Name); Get Attributes",
        import_of_another_server);
    // [operations/register/a-key-of-another-server-with-its]
    // The server keeps an Activation Date in the past, the Original Creation Date and the
    // Alternative Name, and Locate finds the key by the last one.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Original Creation Date (4.38 in
    // 2.0 and 2.1, 4.43 in 3.0); Alternative Name (4.2).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <ActivationDate type="DateTime" value="2017-07-14T02:41:40+00:00"/>
    //       <OriginalCreationDate type="DateTime" value="2017-07-14T02:40:00+00:00"/>
    //       <AlternativeName>
    //         <AlternativeNameValue type="TextString" value="$NAME_0"/>
    //         <AlternativeNameType type="Enumeration" value="UninterpretedTextString"/>
    //       </AlternativeName>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_1"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        OP, "Register", "a key of another server, with its dates and an Alternative Name",
        "Register (AES-256; Activation Date in the past, Original Creation Date, Alternative "
        "Name); Get Attributes; Locate (Alternative Name)",
        register_of_another_server);
}

// ---- Attribute operations

void get_named_attributes(Session& s) {
    const std::string name = s.name();
    const std::string id = create_aes(s, 256, name);
    const std::vector<Tag> wanted = {
        Tag::State,
        Tag::CryptographicAlgorithm,
        Tag::CryptographicLength,
        Tag::CryptographicUsageMask,
        Tag::Name,
        Tag::ObjectType};
    const std::vector<Item> found = kit::attributes(s, id, wanted);
    const std::vector<Item> expected = {
        Item::enumeration(Tag::State, State::PreActive),
        Item::enumeration(Tag::CryptographicAlgorithm, CryptographicAlgorithm::AES),
        Item::integer(Tag::CryptographicLength, 256),
        Item::mask(Tag::CryptographicUsageMask, kit::cipher_usage),
        Structures::name(name),
        Item::enumeration(Tag::ObjectType, ObjectType::SymmetricKey)};
    for (const Item& item : expected) {
        ensure(kit::items_contain(found, item), [&] {
            return std::format("{} is not among {}", kit::item_line(item), kit::items_line(found));
        });
    }
    ensure(found.size() == wanted.size(), [&] {
        return std::format(
            "asked for {} attributes, received {}: {}", wanted.size(), found.size(),
            kit::items_line(found));
    });
}

void get_all_attributes(Session& s, bool tolerant) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    const std::vector<Item> found = tolerant ? kit::all_attributes(s, id) : kit::attributes(s, id);
    // What is not an attribute of KMIP is, here, what has no name in the
    // specification: the ABI gives every attribute as an item, the ones the
    // Rust library keeps as Attribute::Other included.
    std::vector<std::string> names;
    std::vector<std::string> others;
    for (const Item& item : found) {
        names.push_back(to_string(item.tag()));
        if (tag_name(item.tag()).empty()) {
            others.push_back(to_string(item.tag()));
        }
    }
    s.note("attributes: " + kit::join(names));
    if (!others.empty()) {
        s.note("not KMIP attributes: " + kit::join(others));
    }
    ensure(!kit::items_get(found, Tag::State).empty(), [&] {
        return "no State among " + kit::quoted(names);
    });
}

void get_attribute_list(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    const GetAttributeListResponse list =
        s.go("Get Attribute List", GetAttributeListRequest{.unique_identifier = Id::of(id)});
    const std::vector<Item>& references = list.attribute_references;
    // An Attribute Reference is the tag of a standard attribute, or a
    // structure naming a vendor's.
    std::vector<std::string> names;
    for (const Item& reference : references) {
        const auto tag = reference.as_enumeration();
        if (tag) {
            names.push_back(to_string(static_cast<Tag>(*tag)));
        } else {
            const auto vendor = kit::child_text(reference, Tag::VendorIdentification);
            const auto attribute = kit::child_text(reference, Tag::AttributeName);
            names.push_back(std::format("{}:{}", vendor.value_or(""), attribute.value_or("")));
        }
    }
    s.note("attributes: " + kit::join(names));
    for (const Tag expected : {Tag::State, Tag::CryptographicAlgorithm, Tag::Name}) {
        const bool listed = std::ranges::any_of(references, [&](const Item& reference) {
            return reference.as_enumeration() == to_raw(expected);
        });
        ensure(listed, [&] {
            return std::format("{} is not in the list {}", to_string(expected), kit::quoted(names));
        });
    }
}

void add_attribute(Session& s, const std::string& id, const Item& attribute) {
    s.go(
        "Add Attribute",
        AddAttributeRequest{.unique_identifier = Id::of(id), .new_attribute = attribute});
}

void set_attribute(Session& s, const std::string& id, const Item& attribute) {
    s.go(
        "Set Attribute",
        SetAttributeRequest{.unique_identifier = Id::of(id), .new_attribute = attribute});
}

/// Modify Attribute; `current` is nothing when the attribute has one value.
void modify_attribute(
    Session& s, const std::string& id, const std::optional<Item>& current, const Item& new_value) {
    s.go(
        "Modify Attribute",
        ModifyAttributeRequest{
            .unique_identifier = Id::of(id),
            .current_attribute = current,
            .new_attribute = new_value});
}

/// Delete Attribute, by one of the two ways of naming it.
void delete_attribute(
    Session& s, const std::string& id, const std::optional<Item>& current,
    const std::optional<Item>& reference) {
    s.go(
        "Delete Attribute",
        DeleteAttributeRequest{
            .unique_identifier = Id::of(id),
            .current_attribute = current,
            .attribute_reference = reference});
}

void add_single_valued(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    const Item comment = Item::text(Tag::Comment, "added by kmipkit");
    add_attribute(s, id, comment);
    const Item found = kit::attribute(s, id, Tag::Comment);
    ensure(comment == found, [&] {
        return std::format("Get Attributes returned {}", maybe_line(found));
    });
}

/// A key with two Names.
struct TwoNames {
    std::string id;
    Item first;
    Item second;
};

/// Create with a Name and Add Attribute of a second one, read back.
TwoNames with_two_names(Session& s) {
    const std::string name = s.name();
    const std::string id = create_aes(s, 256, name);
    const TwoNames made{id, Structures::name(name), Structures::name(s.name())};
    add_attribute(s, id, made.second);
    const std::vector<Item> found = kit::attributes(s, id, {Tag::Name});
    for (const Item& each : {made.first, made.second}) {
        ensure(kit::items_contain(found, each), [&] {
            return std::format("{} is not among {}", kit::item_line(each), kit::items_line(found));
        });
    }
    return made;
}

void set_attribute_twice(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    set_attribute(s, id, Item::text(Tag::Description, "first"));
    const Item second = Item::text(Tag::Description, "second");
    set_attribute(s, id, second);
    const std::vector<Item> found = kit::attributes(s, id, {Tag::Description});
    ensure(only_item(found, second), [&] {
        return "Get Attributes returned " + kit::items_line(found);
    });
}

void modify_single_valued(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    add_attribute(s, id, Item::text(Tag::Comment, "before"));
    const Item after = Item::text(Tag::Comment, "after");
    modify_attribute(s, id, {}, after);
    const std::vector<Item> found = kit::attributes(s, id, {Tag::Comment});
    ensure(only_item(found, after), [&] {
        return "Get Attributes returned " + kit::items_line(found);
    });
}

void modify_multi_valued(Session& s) {
    const TwoNames key = with_two_names(s);
    const Item third = Structures::name(s.name());
    modify_attribute(s, key.id, key.first, third);
    const std::vector<Item> found = kit::attributes(s, key.id, {Tag::Name});
    ensure(
        found.size() == 2 && kit::items_contain(found, key.second) &&
            kit::items_contain(found, third),
        [&] {
            return std::format(
                "Get Attributes returned {}, expected {} and {}", kit::items_line(found),
                kit::item_line(key.second), kit::item_line(third));
        });
}

void delete_by_reference(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    const Item comment = Item::text(Tag::Comment, "to delete");
    add_attribute(s, id, comment);
    const Item added = kit::attribute(s, id, Tag::Comment);
    ensure(comment == added, [&] {
        return std::format(
            "after Add Attribute, Get Attributes returned {}", maybe_line(added));
    });
    delete_attribute(s, id, {}, Structures::attribute_reference(Tag::Comment));
    const Item found = kit::attribute(s, id, Tag::Comment);
    ensure(found.empty(), [&] {
        return std::format("the Comment is still there: {}", maybe_line(found));
    });
}

void delete_by_current(Session& s) {
    const TwoNames key = with_two_names(s);
    delete_attribute(s, key.id, key.second, {});
    const std::vector<Item> found = kit::attributes(s, key.id, {Tag::Name});
    ensure(only_item(found, key.first), [&] {
        return "Get Attributes returned " + kit::items_line(found);
    });
}

void adjust_interval(Session& s) {
    const std::string id = create_aes(s, 256, {}, Item::interval(Tag::ProtectionPeriod, 100));
    s.go(
        "Adjust Attribute",
        AdjustAttributeRequest{
            .unique_identifier = Id::of(id),
            .attribute_reference = Structures::attribute_reference(Tag::ProtectionPeriod),
            .adjustment_type = AdjustmentType::Increment,
            .adjustment_value = Item::interval(Tag::AdjustmentValue, 5)});
    const Item found = kit::attribute(s, id, Tag::ProtectionPeriod);
    const Item expected = Item::interval(Tag::ProtectionPeriod, 105);
    ensure(expected == found, [&] {
        return std::format("Get Attributes returned {}", maybe_line(found));
    });
}

void attributes(Session& s) {
    // [operations/get-attributes/named-attributes]
    // The server gives the six attributes that were asked for, with the values of the Create, and
    // no other.
    // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="State"/>
    //     <AttributeReference type="Enumeration" value="CryptographicAlgorithm"/>
    //     <AttributeReference type="Enumeration" value="CryptographicLength"/>
    //     <AttributeReference type="Enumeration" value="CryptographicUsageMask"/>
    //     <AttributeReference type="Enumeration" value="Name"/>
    //     <AttributeReference type="Enumeration" value="ObjectType"/>
    //   </RequestPayload>
    s.check(
        OP, "Get Attributes", "named attributes",
        "Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, "
        "Cryptographic Usage Mask, Name, Object Type)",
        get_named_attributes);
    // [operations/get-attributes/all]
    // Asked for no attribute in particular, the server gives them all: the State at least. The
    // second check takes a Short Unique Identifier that comes as text, which KMIP does not say, so
    // that the rest can be read.
    // It makes 2 checks: all attributes, as the library reads them | all attributes, accepting a
    // Text String as Short Unique Identifier.
    // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0); Short Unique Identifier (4.49 in
    // 2.0, 4.56 in 2.1, 4.62 in 3.0).
    // It sends, in KMIP 2.1, for all attributes, as the library reads them:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP, "Get Attributes", "all attributes, as the library reads them",
        "Create; Get Attributes with no Attribute Reference",
        [&](Session& x) { get_all_attributes(x, false); });
    // [operations/get-attributes/all]
    // Asked for no attribute in particular, the server gives them all: the State at least. The
    // second check takes a Short Unique Identifier that comes as text, which KMIP does not say, so
    // that the rest can be read.
    // It makes 2 checks: all attributes, as the library reads them | all attributes, accepting a
    // Text String as Short Unique Identifier.
    // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0); Short Unique Identifier (4.49 in
    // 2.0, 4.56 in 2.1, 4.62 in 3.0).
    // It sends, in KMIP 2.1, for all attributes, as the library reads them:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP, "Get Attributes", "all attributes, accepting a Text String as Short Unique Identifier",
        "Create; Get Attributes with no Attribute Reference",
        [&](Session& x) { get_all_attributes(x, true); });

    // [operations/get-attribute-list/a-symmetric-key]
    // The server says which attributes the key has: those it always has are in the list.
    // KMIP: Get Attribute List (6.1.21 in 2.0 and 2.1, 6.1.27 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributeList"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP, "Get Attribute List", "a symmetric key", "Create; Get Attribute List",
        get_attribute_list);

    // [operations/add-attribute/a-single-valued-attribute-not-yet]
    // A Comment that the key did not have is there afterwards.
    // KMIP: Add Attribute (6.1.2); Comment (4.9).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="AddAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <NewAttribute>
    //       <Comment type="TextString" value="added by kmipkit"/>
    //     </NewAttribute>
    //   </RequestPayload>
    s.check(
        OP, "Add Attribute", "a single-valued attribute not yet set",
        "Create; Add Attribute (Comment); Get Attributes (Comment)", add_single_valued);
    // [operations/add-attribute/another-instance-of-a-multi-valued]
    // A second Name is there afterwards, beside the first.
    // KMIP: Add Attribute (6.1.2); Name (4.32 in 2.0 and 2.1, 4.36 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="AddAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <NewAttribute>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </NewAttribute>
    //   </RequestPayload>
    s.check(
        OP, "Add Attribute", "another instance of a multi-valued attribute",
        "Create with a Name; Add Attribute (a second Name); Get Attributes (Name)",
        with_two_names);

    // [operations/set-attribute/replace-the-value-of-an-attribute]
    // The second value takes the place of the first: the key has one Description.
    // KMIP: Set Attribute (6.1.47 in 2.0, 6.1.51 in 2.1, 6.1.58 in 3.0); Description (4.19 in 2.0
    // and 2.1, 4.22 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="SetAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <NewAttribute>
    //       <Description type="TextString" value="first"/>
    //     </NewAttribute>
    //   </RequestPayload>
    s.check(
        OP, "Set Attribute", "replace the value of an attribute",
        "Create; Set Attribute (Description) twice; Get Attributes (Description)",
        set_attribute_twice);

    // [operations/modify-attribute/a-single-valued-attribute]
    // The new Comment takes the place of the one there was.
    // KMIP: Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in 3.0); Comment (4.9).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ModifyAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <NewAttribute>
    //       <Comment type="TextString" value="after"/>
    //     </NewAttribute>
    //   </RequestPayload>
    s.check(
        OP, "Modify Attribute", "a single-valued attribute",
        "Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get "
        "Attributes",
        modify_single_valued);
    // [operations/modify-attribute/one-instance-of-a-multi-valued]
    // Of two Names, the one given as Current Attribute changes, and the other stays.
    // KMIP: Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in 3.0); Name (4.32 in 2.0 and
    // 2.1, 4.36 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ModifyAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CurrentAttribute>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </CurrentAttribute>
    //     <NewAttribute>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_1"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </NewAttribute>
    //   </RequestPayload>
    s.check(
        OP, "Modify Attribute", "one instance of a multi-valued attribute",
        "Create with a Name; Add Attribute (a second Name); Get Attributes; Modify Attribute "
        "(Current Attribute: the first Name, New Attribute: a third Name); Get Attributes",
        modify_multi_valued);

    // [operations/delete-attribute/by-attribute-reference]
    // The Comment, named by its tag, is no longer there.
    // KMIP: Delete Attribute (6.1.13 in 2.0 and 2.1, 6.1.18 in 3.0); Comment (4.9).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DeleteAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="Comment"/>
    //   </RequestPayload>
    s.check(
        OP, "Delete Attribute", "by Attribute Reference",
        "Create; Add Attribute (Comment); Get Attributes; Delete Attribute (Attribute Reference: "
        "Comment); Get Attributes",
        delete_by_reference);
    // [operations/delete-attribute/by-current-attribute]
    // Of two Names, the one given with its value is no longer there, and the other stays.
    // KMIP: Delete Attribute (6.1.13 in 2.0 and 2.1, 6.1.18 in 3.0); Name (4.32 in 2.0 and 2.1,
    // 4.36 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DeleteAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CurrentAttribute>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </CurrentAttribute>
    //   </RequestPayload>
    s.check(
        OP, "Delete Attribute", "by Current Attribute",
        "Create with a Name; Add Attribute (a second Name); Get Attributes; Delete Attribute "
        "(Current Attribute: the second Name); Get Attributes",
        delete_by_current);

    // [operations/adjust-attribute/increment-an-interval]
    // A Protection Period of 100 seconds that is incremented by 5 is of 105.
    // KMIP: Adjust Attribute (6.1.3); Protection Period (4.43 in 2.0 and 2.1, 4.49 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="AdjustAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="ProtectionPeriod"/>
    //     <AdjustmentType type="Enumeration" value="Increment"/>
    //     <AdjustmentValue type="Interval" value="5"/>
    //   </RequestPayload>
    s.check(
        OP, "Adjust Attribute", "increment an Interval",
        "Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get "
        "Attributes",
        adjust_interval);
}

// ---- Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, RNG

void encrypt_gcm(Session& s) {
    const Bytes material = kit::bytes(6, 32);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, material, kit::cipher_usage);
    const Bytes plaintext = kit::text_bytes("a message for one reader");
    // Random IV is how a client asks the server for the IV (KMIP 2.1, section 4.16): without it a
    // server may refuse.
    const EncryptResponse encrypted = s.go(
        "Encrypt",
        EncryptRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = gcm_random_iv(),
            .data = OperationData::of(plaintext)});
    if (!encrypted.data) {
        throw Fail::wrong("no Data");
    }
    if (!encrypted.iv_counter_nonce) {
        throw Fail::wrong("no IV/Counter/Nonce in the response");
    }
    if (!encrypted.authenticated_encryption_tag) {
        throw Fail::wrong("no Authenticated Encryption Tag in the response");
    }
    kit::is_sealed(*encrypted.iv_counter_nonce, *encrypted.authenticated_encryption_tag);
    const auto plain = attempt(
        s, local_open, EVP_aes_256_gcm(), material, *encrypted.iv_counter_nonce, Bytes{},
        encrypted.data->span(), *encrypted.authenticated_encryption_tag);
    ensure(kit::same(plain, plaintext), "OpenSSL cannot decrypt what the server encrypted");
}

void decrypt_gcm(Session& s) {
    const auto material = kit::bytes(7, 32);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, material, kit::cipher_usage);
    const auto plaintext = kit::text_bytes("a message for one reader");
    const auto iv = kit::bytes(8, 12);
    const Sealed sealed = seal(s, EVP_aes_256_gcm(), material, iv, {}, plaintext);
    const DecryptResponse decrypted = s.go(
        "Decrypt",
        DecryptRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = gcm(),
            .data = OperationData::of(sealed.ciphertext),
            .iv_counter_nonce = iv,
            .authenticated_encryption_tag = sealed.tag});
    ensure(kit::same(decrypted.data, plaintext), "Decrypt returned other data");
}

/// The parameters of RSASSA-PSS with SHA-256.
Item pss_sha256() {
    return kit::padded(CryptographicAlgorithm::RSA, PaddingMethod::PSS, HashingAlgorithm::SHA256);
}

void sign_pss(Session& s) {
    const kit::Pair pair = kit::key_pair(
        s,
        {.algorithm = CryptographicAlgorithm::RSA,
         .bits = 2048,
         .private_usage = CryptographicUsageMask::Sign,
         .public_usage = CryptographicUsageMask::Verify});
    const auto data = kit::text_bytes("signed by the server");
    const SignResponse signed_ = s.go(
        "Sign",
        SignRequest{
            .unique_identifier = Id::of(pair.private_id),
            .cryptographic_parameters = pss_sha256(),
            .data = OperationData::of(data)});
    if (!signed_.signature_data) {
        throw Fail::wrong("no Signature Data");
    }
    const auto spki = kit::public_key_info(s, pair.public_id);
    EVP_PKEY* key = made(s, local_public_key_from_der(s.raw(), local_argument(spki)));
    bool valid = false;
    if (!local_ok(
            s.raw(),
            local_verify(
                s.raw(), key, to_raw(HashingAlgorithm::SHA256), LOCAL_RSA_PSS, local_argument(data),
                local_argument(*signed_.signature_data), &valid))) {
        throw Fail(s.raw());
    }
    ensure(valid, "OpenSSL does not accept the server's signature");
}

void signature_verify_pss(Session& s) {
    EVP_PKEY* key = local_rsa();
    const auto spki = local(s, local_public_key_to_der, key);
    const Item object = Item::structure(
        Tag::PublicKey,
        {kit::key_block(KeyFormatType::X509, spki, CryptographicAlgorithm::RSA, 2048)});
    const std::string public_id = kit::register_object(
        s, object,
        kit::key_attributes(CryptographicAlgorithm::RSA, 2048, CryptographicUsageMask::Verify));
    kit::activate(s, public_id);
    const auto data = kit::text_bytes("signed by the client");
    const auto signature = local(s, local_sign, key, HashingAlgorithm::SHA256, LOCAL_RSA_PSS, data);
    const SignatureVerifyResponse verified = s.go(
        "Signature Verify",
        SignatureVerifyRequest{
            .unique_identifier = Id::of(public_id),
            .cryptographic_parameters = pss_sha256(),
            .data = OperationData::of(data),
            .signature_data = signature});
    ensure(verified.validity_indicator == ValidityIndicator::Valid, [&] {
        return std::format("a valid signature gives {}", maybe_enum(verified.validity_indicator));
    });
    expect_invalid(s, "Signature Verify of altered data", [&] {
        return s
            .go("Signature Verify of altered data",
                SignatureVerifyRequest{
                    .unique_identifier = Id::of(public_id),
                    .cryptographic_parameters = pss_sha256(),
                    .data = OperationData::of(kit::text_bytes("signed by someone else")),
                    .signature_data = signature})
            .validity_indicator;
    });
}

/// The parameters that name HMAC-SHA256 and nothing else.
Item hmac_sha256() {
    return kit::padded(CryptographicAlgorithm::HMACSHA256, {});
}

void mac_hmac(Session& s) {
    const auto material = kit::bytes(9, 32);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::HMACSHA256, material, kit::mac_usage);
    const auto data = kit::text_bytes("authenticated by the server");
    const MACResponse mac = s.go(
        "MAC",
        MACRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = hmac_sha256(),
            .data = OperationData::of(data)});
    const auto expected = local(s, local_hmac, HashingAlgorithm::SHA256, material, data);
    const Bytes mac_data = mac.mac_data.value_or(Bytes{});
    ensure(kit::same(mac.mac_data, expected), [&] {
        return std::format(
            "MAC Data is {}, OpenSSL computes {}", kit::hex(mac_data), kit::hex(expected));
    });
}

void mac_verify_hmac(Session& s) {
    const auto material = kit::bytes(10, 32);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::HMACSHA256, material, kit::mac_usage);
    const auto data = kit::text_bytes("authenticated by the client");
    const auto mac = local(s, local_hmac, HashingAlgorithm::SHA256, material, data);
    const MACVerifyResponse verified = s.go(
        "MAC Verify",
        MACVerifyRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = hmac_sha256(),
            .data = OperationData::of(data),
            .mac_data = mac});
    ensure(verified.validity_indicator == ValidityIndicator::Valid, [&] {
        return std::format("a valid MAC gives {}", maybe_enum(verified.validity_indicator));
    });
    expect_invalid(s, "MAC Verify of altered data", [&] {
        return s
            .go("MAC Verify of altered data",
                MACVerifyRequest{
                    .unique_identifier = Id::of(id),
                    .cryptographic_parameters = hmac_sha256(),
                    .data = OperationData::of(kit::text_bytes("something else")),
                    .mac_data = mac})
            .validity_indicator;
    });
}

void hash_sha256(Session& s) {
    const auto data = kit::text_bytes("abc");
    const HashResponse hashed = s.go(
        "Hash",
        HashRequest{
            .cryptographic_parameters =
                CryptographicParameters{.hashing_algorithm = HashingAlgorithm::SHA256}.to_item(),
            .data = OperationData::of(data)});
    const auto expected = local(s, local_hashed, HashingAlgorithm::SHA256, data);
    ensure(kit::same(hashed.data, expected), "the digest is not SHA-256 of the data");
}

void rng_retrieve_twice(Session& s) {
    const auto request = RNGRetrieveRequest{.data_length = 32};
    const RNGRetrieveResponse first = s.go("RNG Retrieve", request);
    const RNGRetrieveResponse second = s.go("RNG Retrieve", request);
    ensure(first.data.size() == 32 && second.data.size() == 32, [&] {
        return std::format(
            "the server returned {} and {} bytes", first.data.size(), second.data.size());
    });
    ensure(!kit::same(first.data, second.data.span()), "two requests returned the same bytes");
}

void rng_seed32(Session& s) {
    const RNGSeedResponse seeded =
        s.go("RNG Seed", RNGSeedRequest{.data = Secret(kit::bytes(11, 32))});
    const auto used = seeded.data_length;
    s.note(std::format("Data Length in the response: {}", used));
    ensure(used >= 0 && used <= 32, [&] {
        return std::format("the server says it used {} of 32 bytes", used);
    });
}

void cryptography(Session& s) {
    // [operations/encrypt/aes-256-gcm-iv-from-the-server]
    // The server makes the IV, because it is asked for a Random IV, and gives it with the tag:
    // OpenSSL opens the result with the key that was registered.
    // It makes 3 checks: Encrypt | Data | Authenticated Encryption Tag.
    // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
    // and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1, for Encrypt:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <RandomIV type="Boolean" value="true"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(24 bytes)"/>
    //   </RequestPayload>
    s.check(
        OP, "Encrypt", "AES-256-GCM, IV from the server",
        "Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL",
        encrypt_gcm);
    s.also(AREA_BASE_OBJECT, "Data");
    s.also(AREA_BASE_OBJECT, "Authenticated Encryption Tag");
    // [operations/decrypt/aes-256-gcm-encrypted-here]
    // What OpenSSL encrypted with the key that was registered, the server decrypts, with the IV and
    // the tag it is given.
    // KMIP: Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0
    // and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Decrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(24 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="0827466584A3C2E1001F3E5D"/>
    //     <AuthenticatedEncryptionTag type="ByteString" value="BD6AFF6A56C9BBC5008A06C45B9A0E86"/>
    //   </RequestPayload>
    s.check(
        OP, "Decrypt", "AES-256-GCM, encrypted here",
        "Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag)", decrypt_gcm);

    // [operations/sign/rsa-2048-rsassa-pss-with-sha-256]
    // OpenSSL verifies the signature with the public key of the pair that the server made.
    // It makes 2 checks: Sign | Signature Data.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Cryptographic Parameters (4.16 in
    // 2.0 and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1, for Sign:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PSS"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <SaltLength type="Integer" value="32"/>
    //       <MaskGenerator type="Enumeration" value="MGF1"/>
    //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(20 bytes)"/>
    //   </RequestPayload>
    s.check(
        OP, "Sign", "RSA-2048, RSASSA-PSS with SHA-256",
        "Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; "
        "verify here with OpenSSL",
        sign_pss);
    s.also(AREA_BASE_OBJECT, "Signature Data");
    // [operations/signature-verify/rsa-2048-rsassa-pss-with-sha-256]
    // A signature made by OpenSSL is Valid for its data, and is not for other data.
    // KMIP: Signature Verify (6.1.50 in 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="SignatureVerify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PSS"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <SaltLength type="Integer" value="32"/>
    //       <MaskGenerator type="Enumeration" value="MGF1"/>
    //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(20 bytes)"/>
    //     <SignatureData type="ByteString" value="(bytes)"/>
    //   </RequestPayload>
    s.check(
        OP, "Signature Verify", "RSA-2048, RSASSA-PSS with SHA-256, signed here",
        "Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature Verify "
        "(valid, then altered data)",
        signature_verify_pss);

    // [operations/mac/hmac-sha256]
    // The MAC is the one that OpenSSL computes with the same key.
    // It makes 2 checks: MAC | MAC Data.
    // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0).
    // It sends, in KMIP 2.1, for MAC:
    //   <Operation type="Enumeration" value="MAC"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(27 bytes)"/>
    //   </RequestPayload>
    s.check(
        OP, "MAC", "HMAC-SHA256", "Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL",
        mac_hmac);
    s.also(AREA_BASE_OBJECT, "MAC Data");
    // [operations/mac-verify/hmac-sha256-computed-here]
    // A MAC computed by OpenSSL is Valid for its data, and is not for other data.
    // KMIP: MAC Verify (6.1.32 in 2.0, 6.1.33 in 2.1, 6.1.39 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="MACVerify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(27 bytes)"/>
    //     <MACData type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(
        OP, "MAC Verify", "HMAC-SHA256, computed here",
        "Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data)",
        mac_verify_hmac);

    // [operations/hash/sha-256]
    // The hash is the one that OpenSSL computes.
    // KMIP: Hash (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Hash"/>
    //   <RequestPayload>
    //     <CryptographicParameters>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="616263"/>
    //   </RequestPayload>
    s.check(OP, "Hash", "SHA-256", "Hash (SHA-256); compare with OpenSSL", hash_sha256);

    // [operations/rng-retrieve/32-bytes]
    // The server gives 32 random bytes, and others the second time.
    // It makes 2 checks: RNG Retrieve | Data Length.
    // KMIP: RNG Retrieve (6.1.45 in 2.0, 6.1.49 in 2.1, 6.1.56 in 3.0).
    // It sends, in KMIP 2.1, for RNG Retrieve:
    //   <Operation type="Enumeration" value="RNGRetrieve"/>
    //   <RequestPayload>
    //     <DataLength type="Integer" value="32"/>
    //   </RequestPayload>
    s.check(
        OP, "RNG Retrieve", "32 bytes", "RNG Retrieve (Data Length 32), twice", rng_retrieve_twice);
    s.also(AREA_BASE_OBJECT, "Data Length");
    // [operations/rng-seed/32-bytes]
    // The server takes a seed, and says how many of its 32 bytes it used.
    // KMIP: RNG Seed (6.1.46 in 2.0, 6.1.50 in 2.1, 6.1.57 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="RNGSeed"/>
    //   <RequestPayload>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(OP, "RNG Seed", "32 bytes", "RNG Seed (Data: 32 bytes)", rng_seed32);
}

// ---- Derive Key, Re-key, Re-key Key Pair, Create Key Pair

void create_key_pair_rsa(Session& s) {
    const kit::Pair pair = kit::create_key_pair(
        s,
        {.algorithm = CryptographicAlgorithm::RSA,
         .bits = 2048,
         .private_usage = CryptographicUsageMask::Sign,
         .public_usage = CryptographicUsageMask::Verify});
    const Item private_object = kit::get(s, pair.private_id);
    ensure(
        Structures::object_type_of(private_object).value_or(ObjectType{}) == ObjectType::PrivateKey,
        [&] { return "the private key is a " + kit::describe(private_object); });
    const Item public_object = kit::get(s, pair.public_id);
    ensure(
        Structures::object_type_of(public_object).value_or(ObjectType{}) == ObjectType::PublicKey,
        [&] { return "the public key is a " + kit::describe(public_object); });
    expect_link(s, pair.private_id, LinkType::PublicKeyLink, pair.public_id);
    expect_link(s, pair.public_id, LinkType::PrivateKeyLink, pair.private_id);
}

void derive_key_pbkdf2(Session& s) {
    const auto password = kit::text_bytes("correct horse battery staple");
    const std::string base = register_password(s, password);
    const auto salt = kit::bytes(12, 16);
    const Item parameters = Item::structure(
        Tag::DerivationParameters,
        {CryptographicParameters{.hashing_algorithm = HashingAlgorithm::SHA256}.to_item(),
         Item::bytes(Tag::Salt, salt), Item::integer(Tag::IterationCount, 1000)});
    const Id derived = s.go("Derive Key",
                            DeriveKeyRequest{
                                .object_type = ObjectType::SymmetricKey,
                                .unique_identifiers = {Id::of(base)},
                                .derivation_method = DerivationMethod::PBKDF2,
                                .derivation_parameters = parameters,
                                .attributes = aes256_attributes()})
                           .unique_identifier;
    s.track(derived);
    const auto key = kit::get_bytes(s, derived.text);
    const auto expected =
        local(s, local_pbkdf2, HashingAlgorithm::SHA256, password, salt, 1000, 32);
    ensure(kit::same(key, expected), "the derived key is not PBKDF2-HMAC-SHA256 of the password");
}

} // namespace

std::string re_key(
    Session& s, const std::string& old, std::optional<std::uint32_t> offset,
    const std::optional<Attributes>& attributes) {
    const Id id = s.go("Re-key",
                       ReKeyRequest{
                           .unique_identifier = Id::of(old),
                           .offset = offset,
                           .attributes = attributes})
                      .unique_identifier;
    s.track(id);
    ensure(id.text != old, "Re-key returned the same Unique Identifier");
    return id.text;
}

namespace {

void re_key_active(Session& s) {
    const std::string old = kit::active_aes(s, 256, kit::cipher_usage);
    // The old key is read before Re-key: after it a server may have deactivated it, and not let
    // Get read it.
    const Bytes old_key = kit::get_bytes(s, old);
    const std::string new_id = re_key(s, old);
    const Bytes new_key = kit::get_bytes(s, new_id);
    const State state = kit::state(s, old);
    s.note("State of the old key: " + to_string(state));
    ensure(
        new_key.size() == 32 && new_key != old_key, "the new key is not a different 256-bit key");
    expect_link(s, new_id, LinkType::ReplacedObjectLink, old);
    expect_link(s, old, LinkType::ReplacementObjectLink, new_id);
}

void re_key_with_offset(Session& s) {
    const std::string old = kit::active_aes(s, 256, kit::cipher_usage);
    const std::string new_id = re_key(s, old, 3600);
    const State state = kit::state(s, new_id);
    const std::string state_name = to_string(state);
    s.note("State of the new key: " + state_name);
    // Activation Date = Initial Date + Offset, so the key is not
    // active yet (2.1 section 6.1.40).
    ensure(state == State::PreActive, [&] {
        return std::format(
            "the new key is {}; with an Offset in the future it must be Pre-Active", state_name);
    });
    const std::vector<Item> dates =
        kit::attributes(s, new_id, {Tag::InitialDate, Tag::ActivationDate});
    const auto initial = kit::items_get(dates, Tag::InitialDate).as_date_time();
    const auto activation = kit::items_get(dates, Tag::ActivationDate).as_date_time();
    const auto shown = [](std::optional<std::int64_t> date) {
        return date ? std::format("Some({})", *date) : "None";
    };
    // A few seconds: the server may read its clock twice.
    ensure(
        initial && activation && *activation >= *initial + 3595 && *activation <= *initial + 3605,
        [&] {
            return std::format(
                "Initial Date {} and Activation Date {} are not 3600 seconds apart",
                shown(initial), shown(activation));
        });
}

void re_key_key_pair_rsa(Session& s) {
    const kit::Pair pair = kit::key_pair(
        s,
        {.algorithm = CryptographicAlgorithm::RSA,
         .bits = 2048,
         .private_usage = CryptographicUsageMask::Sign,
         .public_usage = CryptographicUsageMask::Verify});
    const ReKeyKeyPairResponse answer = s.go(
        "Re-key Key Pair",
        ReKeyKeyPairRequest{.private_key_unique_identifier = Id::of(pair.private_id)});
    const std::string new_private = answer.private_key_unique_identifier.text;
    const std::string new_public = answer.public_key_unique_identifier.text;
    s.track(new_public);
    s.track(new_private);
    ensure(pair.private_id != new_private, "Re-key Key Pair returned the same private key");
    ensure(pair.public_id != new_public, "Re-key Key Pair returned the same public key");
    expect_link(s, new_private, LinkType::PublicKeyLink, new_public);
    expect_link(s, new_private, LinkType::ReplacedObjectLink, pair.private_id);
    expect_link(s, pair.private_id, LinkType::ReplacementObjectLink, new_private);
}

void key_derivation_and_rotation(Session& s) {
    // [operations/create-key-pair/rsa-2048]
    // Get gives a private and a public key, and each has a Link to the other.
    // KMIP: Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0); Link (4.31 in 2.0 and 2.1).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="CreateKeyPair"/>
    //   <RequestPayload>
    //     <CommonAttributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //     </CommonAttributes>
    //     <PrivateKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-private"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //     </PrivateKeyAttributes>
    //     <PublicKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-public"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Verify"/>
    //     </PublicKeyAttributes>
    //   </RequestPayload>
    s.check(
        OP, "Create Key Pair", "RSA-2048",
        "Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link)",
        create_key_pair_rsa);

    // [operations/derive-key/pbkdf2-with-hmac-sha256]
    // The key derived from a password is the one that OpenSSL derives with the same salt and
    // iterations.
    // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    // 7.12 in 2.1, 7.13 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DeriveKey"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <DerivationMethod type="Enumeration" value="PBKDF2"/>
    //     <DerivationParameters>
    //       <CryptographicParameters>
    //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       </CryptographicParameters>
    //       <Salt type="ByteString" value="0C2B4A6988A7C6E504234261809FBEDD"/>
    //       <IterationCount type="Integer" value="1000"/>
    //     </DerivationParameters>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP, "Derive Key", "PBKDF2 with HMAC-SHA256",
        "Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, "
        "salt, 1000 iterations, AES-256); Get; compare with OpenSSL",
        derive_key_pbkdf2);

    // [operations/re-key/an-active-aes-key]
    // The new key is another object with other bytes, and is linked to the old one, which stays.
    // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Link (4.31 in 2.0 and 2.1).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReKey"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP, "Re-key", "an Active AES key",
        "Create; Activate; Get; Re-key; Get the new key; Get Attributes (Link) of both",
        re_key_active);
    // [operations/re-key/with-an-offset]
    // With an Offset of an hour the new key is Pre-Active, and its Activation Date is an hour after
    // its Initial Date.
    // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Activation Date (4.1); Initial
    // Date (4.25 in 2.0 and 2.1, 4.28 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReKey"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <Offset type="Interval" value="3600"/>
    //   </RequestPayload>
    s.check(
        OP, "Re-key", "with an Offset",
        "Create; Activate; Re-key (Offset 3600); Get Attributes (State, Initial Date, Activation "
        "Date)",
        re_key_with_offset);

    // [operations/re-key-key-pair/an-active-rsa-2048-pair]
    // Both keys of the new pair are other objects, linked to the old ones.
    // KMIP: Re-key Key Pair (6.1.43 in 2.0, 6.1.47 in 2.1, 6.1.54 in 3.0); Link (4.31 in 2.0 and
    // 2.1).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReKeyKeyPair"/>
    //   <RequestPayload>
    //     <PrivateKeyUniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP, "Re-key Key Pair", "an Active RSA-2048 pair",
        "Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old "
        "private keys",
        re_key_key_pair_rsa);
}

} // namespace

std::string register_password(Session& s, const Bytes& password) {
    // A Raw key block with its length and no algorithm.
    const Item secret = Item::structure(
        Tag::SecretData,
        {Item::enumeration(Tag::SecretDataType, SecretDataType::Password),
         kit::key_block(
             KeyFormatType::Raw, password, {}, static_cast<std::int32_t>(password.size() * 8))});
    const std::string id =
        kit::register_object(s, secret, Attributes{}.usage(CryptographicUsageMask::DeriveKey));
    kit::activate(s, id);
    return id;
}

void expect_link(Session& s, const std::string& from, LinkType type, const std::string& to) {
    const std::vector<Item> links = kit::attributes(s, from, {kit::link_tag(s, type)});
    const Item wanted = Structures::link(type, to, s.version());
    ensure(kit::items_contain(links, wanted), [&] {
        return std::format(
            "{} has no {} to {}; its links: {}", from, to_string(type), to, kit::items_line(links));
    });
}

namespace {

// ---- Certify, Re-certify, Validate

/// Adds the attributes of a certificate subject, as KMIP 2.x defines them: one attribute each.
void add_subject_attributes(Attributes& attributes, const std::string& common_name) {
    attributes.add_text(Tag::CertificateSubjectCN, common_name)
        .add_text(Tag::CertificateSubjectO, "KMIPKit interoperability")
        .add_text(Tag::CertificateSubjectC, "ES");
}

/// An RSA-2048 pair that can sign certificates, both keys Active.
kit::Pair certifying_pair(Session& s) {
    return kit::key_pair(
        s,
        {.algorithm = CryptographicAlgorithm::RSA,
         .bits = 2048,
         .private_usage = CryptographicUsageMask::Sign | CryptographicUsageMask::CertificateSign,
         .public_usage = CryptographicUsageMask::Verify});
}

/// The result of Certify or Re-certify. If the server refused it as not allowed or not
/// supported, with a note of what that often means: the server signs with a certificate
/// authority of its own, and has none, or the user may not use it.
template <std::invocable Step>
auto certifying(Session& s, const Step& step) {
    try {
        return step();
    } catch (const Fail& f) {
        if (f.was_refused() &&
            (f.refusal() == "Permission Denied" || f.refusal().ends_with("Not Supported"))) {
            s.note(
                "Certify and Re-certify sign with a certificate authority of the server: a refusal "
                "can mean it has none, or this user may not use it");
        }
        throw;
    }
}

/// Certify: the certificate.
std::string certify(Session& s, const std::string& step, const CertifyRequest& request) {
    const Id certificate = certifying(s, [&] { return s.go(step, request).unique_identifier; });
    s.track(certificate);
    return certificate.text;
}

/// Certify of a PKCS#10 request made here: the server chooses who signs, unless `attributes`
/// say it. The certificate.
std::string certify_request(
    Session& s, const std::string& common_name, const std::optional<Attributes>& attributes = {}) {
    return certify(
        s, "Certify a certificate request",
        CertifyRequest{
            .certificate_request_type = CertificateRequestType::PKCS10,
            .certificate_request_value =
                local(s, local_certificate_request, local_rsa(), common_name.c_str()),
            .attributes = attributes});
}

/// The same subject inside the structure Cosmian KMS reads, Certificate Attributes.
Item cosmian_subject(const std::string& common_name) {
    return vendors::cosmian::CertificateAttributes{
        .subject_cn = common_name, .subject_o = "KMIPKit interoperability", .subject_c = "ES"}
        .to_item();
}

/// Certify of a new public key, with the subject in the structure of Cosmian KMS or in the
/// attributes of KMIP.
Certified certified_with(Session& s, bool cosmian, const std::string& common_name) {
    const kit::Pair pair = certifying_pair(s);
    auto attributes =
        Attributes{}.add_enumeration(Tag::CertificateType, to_raw(CertificateType::X509));
    if (cosmian) {
        attributes.add_item(cosmian_subject(common_name));
    } else {
        add_subject_attributes(attributes, common_name);
    }
    const std::string certificate = certify(
        s, "Certify",
        CertifyRequest{.unique_identifier = Id::of(pair.public_id), .attributes = attributes});
    return Certified{certificate, pair.private_id, pair.public_id};
}

} // namespace

Certified self_signed(Session& s, const std::string& common_name) {
    const bool cosmian = s.flexible() && s.server_is("cosmian");
    if (cosmian) {
        s.note("the subject is in the structure of the vendor");
    }
    return certified_with(s, cosmian, common_name);
}

std::string issued(Session& s, const std::string& common_name) {
    try {
        return self_signed(s, common_name).certificate;
    } catch (const Fail& f) {
        if (!f.was_refused()) {
            throw;
        }
    }
    const std::string certificate = certify_request(s, common_name);
    s.note(
        "the server did not certify a public key from attributes: the certificate is of a PKCS#10 "
        "request, signed by an authority of the server");
    return certificate;
}

StoredCertificate get_certificate(Session& s, const std::string& id) {
    const Item object = kit::get(s, id);
    ensure(!object.empty() && object.tag() == Tag::Certificate, [&] {
        return "Get returned a " + kit::describe(object);
    });
    Bytes der = kit::child_bytes(object, Tag::CertificateValue).value_or(Bytes{});
    X509* parsed = made(s, local_x509_from_der(s.raw(), local_argument(der)));
    return {parsed, std::move(der)};
}

namespace {

/// Get of a certificate, which must have the subject the checks ask for with this common name,
/// and this public key.
StoredCertificate expect_certificate(
    Session& s, const std::string& id, const std::string& common_name, EVP_PKEY* key) {
    StoredCertificate certificate = get_certificate(s, id);
    const std::string subject = local_subject(s.raw(), certificate.parsed);
    s.note("subject: " + subject);
    struct Field {
        int nid;
        std::string_view label;
        std::string expected;
    };
    for (const Field& field :
         {Field{NID_commonName, "CN", common_name},
          Field{NID_organizationName, "O", "KMIPKit interoperability"},
          Field{NID_countryName, "C", "ES"}}) {
        ensure(
            local_subject_has(certificate.parsed, field.nid, field.expected.c_str()), [&] {
                return std::format(
                    "the {} of the subject {} is not {}", field.label, subject, field.expected);
            });
    }
    made(s, X509_get0_pubkey(certificate.parsed));
    ensure(
        local_same_public_key(certificate.parsed, key), "the certificate has another public key");
    return certificate;
}

/// The same, with the key of a public key of the server.
void expect_certificate_of(
    Session& s, const std::string& id, const std::string& common_name,
    const std::string& public_id) {
    expect_certificate(s, id, common_name, public_of(s, kit::get_block(s, public_id)));
}

void certify_kmip_subject(Session& s) {
    const kit::Pair pair = certifying_pair(s);
    const std::string common_name = s.name();
    auto attributes =
        Attributes{}.add_enumeration(Tag::CertificateType, to_raw(CertificateType::X509));
    add_subject_attributes(attributes, common_name);
    const std::string certificate = certify(
        s, "Certify",
        CertifyRequest{.unique_identifier = Id::of(pair.public_id), .attributes = attributes});
    expect_certificate_of(s, certificate, common_name, pair.public_id);
    expect_link(s, certificate, LinkType::PublicKeyLink, pair.public_id);
    expect_link(s, pair.public_id, LinkType::CertificateLink, certificate);
}

void certify_cosmian_subject(Session& s) {
    const std::string common_name = s.name();
    const Certified made = certified_with(s, true, common_name);
    expect_certificate_of(s, made.certificate, common_name, made.public_id);
    expect_link(s, made.certificate, LinkType::PublicKeyLink, made.public_id);
    expect_link(s, made.public_id, LinkType::CertificateLink, made.certificate);
}

/// The certificate that Certify of a new public key makes with one of Cosmian's vendor
/// attributes.
StoredCertificate certified_by_vendor(
    Session& s, VendorAttributeName name, const VendorAttributeValue& value) {
    const kit::Pair pair = certifying_pair(s);
    const auto attributes =
        Attributes{}
            .add_enumeration(Tag::CertificateType, to_raw(CertificateType::X509))
            .add_item(cosmian_subject(s.name()))
            .vendor_attribute(name, value);
    return get_certificate(
        s,
        certify(
            s, "Certify",
            CertifyRequest{
                .unique_identifier = Id::of(pair.public_id), .attributes = attributes}));
}

void certify_for_days(Session& s) {
    const StoredCertificate made =
        certified_by_vendor(s, vendors::cosmian::Attribute::RequestedValidityDays, 7);
    int days = 0;
    int seconds = 0;
    const bool read = ASN1_TIME_diff(
                          &days, &seconds, X509_get0_notBefore(made.parsed),
                          X509_get0_notAfter(made.parsed)) == 1;
    ensure(read, "the dates of the certificate cannot be read");
    ensure(days == 7, [&] { return std::format("the certificate lasts {} days", days); });
}

void certify_with_extension(Session& s) {
    static constexpr std::string_view asked =
        "[v3_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n";
    // Basic Constraints in DER: critical, an authority, with a path length of 0.
    static constexpr std::array<std::uint8_t, 20> wanted{
        0x30, 0x12, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF,
        0x04, 0x08, 0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00};
    const StoredCertificate made = certified_by_vendor(
        s, vendors::cosmian::Attribute::X509Extension, Bytes(asked.begin(), asked.end()));
    ensure(
        !std::ranges::search(made.der, wanted).empty(),
        "the certificate does not have the Basic Constraints asked for");
}

void certify_pkcs10(Session& s) {
    const Certified issuer = self_signed(s, s.name());
    const std::string common_name = s.name();
    const std::string certificate = certify_request(
        s, common_name,
        Attributes{}.link(LinkType::PrivateKeyLink, issuer.private_id, s.version()));
    const StoredCertificate request =
        expect_certificate(s, certificate, common_name, local_rsa());
    EVP_PKEY* issuer_key =
        made(s, X509_get0_pubkey(get_certificate(s, issuer.certificate).parsed));
    // 1: the signature is the issuer's; 0: it is not; less: it could not be checked.
    const int verified = X509_verify(request.parsed, issuer_key);
    if (!local_ok(s.raw(), verified >= 0)) {
        throw Fail(s.raw());
    }
    ensure(verified == 1, "the certificate is not signed by the issuer");
}

void certify_request_alone(Session& s) {
    const std::string common_name = s.name();
    const std::string certificate = certify_request(s, common_name);
    const StoredCertificate made = expect_certificate(s, certificate, common_name, local_rsa());
    s.note(std::format("issuer: {}", local_issuer(s.raw(), made.parsed)));
}

/// Re-certify, and if the server refuses it, again with a PKCS#10 request made here, whose key
/// `key` is then.
Id re_certify(
    Session& s, const std::string& certificate, const std::string& common_name, EVP_PKEY*& key) {
    try {
        return s.go("Re-certify", ReCertifyRequest{.unique_identifier = Id::of(certificate)})
            .unique_identifier;
    } catch (const Fail& refusal) {
        if (!refusal.was_refused()) {
            throw;
        }
        // A server that does not keep the request a certificate came
        // from has nothing to renew it with: the request goes again.
        const auto request = local(s, local_certificate_request, local_rsa(), common_name.c_str());
        Id renewed{};
        try {
            renewed = s.go("Re-certify with a certificate request",
                           ReCertifyRequest{
                               .unique_identifier = Id::of(certificate),
                               .certificate_request_type = CertificateRequestType::PKCS10,
                               .certificate_request_value = request})
                          .unique_identifier;
        } catch (const Fail&) {
            // What counts is why it was refused the first time.
            throw Fail(refusal);
        }
        s.note("the server renews the certificate with its request sent again");
        key = local_rsa();
        return renewed;
    }
}

void re_certify_issued(Session& s) {
    const std::string common_name = s.name();
    const std::string certificate = issued(s, common_name);
    const StoredCertificate original = get_certificate(s, certificate);
    EVP_PKEY* key = made(s, X509_get0_pubkey(original.parsed));
    // Whether the server activates certificates or not does not matter.
    try {
        kit::activate(s, certificate);
    } catch (const Fail&) {
        // Forgiven.
    }
    const Id id = certifying(s, [&] { return re_certify(s, certificate, common_name, key); });
    s.track(id);
    const std::string renewed = id.text;
    ensure(certificate != renewed, "Re-certify returned the same Unique Identifier");
    const StoredCertificate new_one = expect_certificate(s, renewed, common_name, key);
    ensure(new_one.der != original.der, "Re-certify returned the same certificate");
    expect_link(s, renewed, LinkType::ReplacedObjectLink, certificate);
    expect_link(s, certificate, LinkType::ReplacementObjectLink, renewed);
}

/// Validate: what the server says.
ValidityIndicator validate(Session& s, const std::string& step, const ValidateRequest& request) {
    const ValidateResponse answer = s.go(step, request);
    s.note("Validity Indicator: " + to_string(answer.validity_indicator));
    return answer.validity_indicator;
}

/// Validate of one X.509 certificate sent in the request: what the server says of it.
ValidityIndicator validate_value(Session& s, const std::string& step, const Bytes& der) {
    return validate(s, step, ValidateRequest{.certificates = {certificate_object(der)}});
}

/// Validate of one certificate of the server: what the server says of it.
ValidityIndicator validate_stored(Session& s, const std::string& id) {
    return validate(s, "Validate", ValidateRequest{.unique_identifiers = {Id::of(id)}});
}

/// A certificate with the last byte of its signature changed.
Bytes altered(Bytes der) {
    der.back() ^= 1;
    return der;
}

/// Settles a validation that must not say Valid: the server may say anything else, or refuse the
/// certificate.
template <std::invocable Validation>
void expect_not_valid(Session& s, const Validation& validation) {
    // INTEROP 2026-12-16, Cosmian KMS 5.30.0: over HTTPS it closes the connection after it
    // answers Invalid, without saying so. HTTP allows it; what comes next is not what this looks
    // at.
    ValidityIndicator indicator{};
    try {
        indicator = validation();
    } catch (const Fail& f) {
        s.reconnect();
        s.note(std::format("the altered certificate: {} refused with {}", f.step(), f.refusal()));
        return;
    }
    s.reconnect();
    ensure(
        indicator != ValidityIndicator::Valid,
        "a certificate with its signature altered is Valid");
}

/// Validate of a certificate with its signature altered, in the request.
void altered_is_not_valid(Session& s, const Bytes& der) {
    expect_not_valid(s, [&] {
        return validate_value(s, "Validate of an altered certificate", altered(der));
    });
}

void validate_in_request(Session& s) {
    const auto der =
        local(s, local_certificate, local_ec(NID_X9_62_prime256v1), "kmipkit-interop-validate");
    if (validate_value(s, "Validate", der) == ValidityIndicator::Valid) {
        altered_is_not_valid(s, der);
        return;
    }
    // Whom a server trusts is its policy (6.1.57 of KMIP 2.1), and
    // nothing makes it trust a certificate no authority it knows signed:
    // one it issued, sent back by value, it has to.
    s.note(
        "the server does not hold valid a self-signed certificate it does not know, which KMIP "
        "leaves to its policy: the certificate sent is one the server issued, read with Get");
    const std::string certificate = issued(s, s.name());
    const Bytes read = get_certificate(s, certificate).der;
    const ValidityIndicator indicator =
        validate_value(s, "Validate a certificate the server issued", read);
    ensure(indicator == ValidityIndicator::Valid, [&] {
        return "a certificate the server issued, sent in the request, is " + to_string(indicator);
    });
    altered_is_not_valid(s, read);
}

void validate_on_server(Session& s) {
    const std::string certificate = issued(s, s.name());
    const ValidityIndicator indicator = validate_stored(s, certificate);
    ensure(indicator == ValidityIndicator::Valid, [&] {
        return "a certificate the server issued is " + to_string(indicator);
    });
    const Bytes read = get_certificate(s, certificate).der;
    expect_not_valid(s, [&] {
        return validate_stored(s, kit::register_object(s, certificate_object(altered(read))));
    });
}

void certificates(Session& s) {
    // [operations/certify/a-public-key-subject-as-kmip]
    // The certificate has the subject that was asked for in the Certificate Attributes and the
    // public key of the pair, and a Link to it.
    // KMIP: Certify (6.1.6); Certificate Attributes (4.6).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Certify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <Attributes>
    //       <CertificateType type="Enumeration" value="X_509"/>
    //       <CertificateSubjectCN type="TextString" value="$NAME_0"/>
    //       <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
    //       <CertificateSubjectC type="TextString" value="ES"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP, "Certify", "a public key, subject as KMIP attributes",
        "Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate "
        "Subject CN, O, C); Get of the certificate and of the public key; compare the subject and "
        "the key",
        certify_kmip_subject);
    // [vendor-cosmian/certify-the-subject-in-its-certificate]
    // Cosmian KMS takes the subject of a certificate in a structure of its own: the certificate has
    // that subject and the public key of the pair.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Certify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <Attributes>
    //       <CertificateType type="Enumeration" value="X_509"/>
    //       <TTLV tag="0x540001">
    //         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
    //         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
    //         <CertificateSubjectOU type="TextString" value=""/>
    //         <CertificateSubjectEmail type="TextString" value=""/>
    //         <CertificateSubjectC type="TextString" value="ES"/>
    //         <CertificateSubjectST type="TextString" value=""/>
    //         <CertificateSubjectL type="TextString" value=""/>
    //         <CertificateSubjectUID type="TextString" value=""/>
    //         <CertificateSubjectSerialNumber type="TextString" value=""/>
    //         <CertificateSubjectTitle type="TextString" value=""/>
    //         <CertificateSubjectDC type="TextString" value=""/>
    //         <CertificateSubjectDNQualifier type="TextString" value=""/>
    //         <CertificateIssuerCN type="TextString" value=""/>
    //         <CertificateIssuerO type="TextString" value=""/>
    //         <CertificateIssuerOU type="TextString" value=""/>
    //         <CertificateIssuerEmail type="TextString" value=""/>
    //         <CertificateIssuerC type="TextString" value=""/>
    //         <CertificateIssuerST type="TextString" value=""/>
    //         <CertificateIssuerL type="TextString" value=""/>
    //         <CertificateIssuerUID type="TextString" value=""/>
    //         <CertificateIssuerSerialNumber type="TextString" value=""/>
    //         <CertificateIssuerTitle type="TextString" value=""/>
    //         <CertificateIssuerDC type="TextString" value=""/>
    //         <CertificateIssuerDNQualifier type="TextString" value=""/>
    //       </TTLV>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA_VENDOR_COSMIAN, "Certify: the subject in its Certificate Attributes", "a public key",
        "Create Key Pair (RSA 2048); Certify (public key; subject inside a structure with "
        "Cosmian's extension tag); Get of the certificate and of the public key; compare the "
        "subject and the key",
        certify_cosmian_subject);
    // [vendor-cosmian/vendor-attribute-requested-validity-days]
    // A Vendor Attribute of Cosmian KMS says how many days a certificate lasts: it lasts seven.
    // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Certify (6.1.6).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Certify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <Attributes>
    //       <CertificateType type="Enumeration" value="X_509"/>
    //       <TTLV tag="0x540001">
    //         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
    //         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
    //         <CertificateSubjectOU type="TextString" value=""/>
    //         <CertificateSubjectEmail type="TextString" value=""/>
    //         <CertificateSubjectC type="TextString" value="ES"/>
    //         <CertificateSubjectST type="TextString" value=""/>
    //         <CertificateSubjectL type="TextString" value=""/>
    //         <CertificateSubjectUID type="TextString" value=""/>
    //         <CertificateSubjectSerialNumber type="TextString" value=""/>
    //         <CertificateSubjectTitle type="TextString" value=""/>
    //         <CertificateSubjectDC type="TextString" value=""/>
    //         <CertificateSubjectDNQualifier type="TextString" value=""/>
    //         <CertificateIssuerCN type="TextString" value=""/>
    //         <CertificateIssuerO type="TextString" value=""/>
    //         <CertificateIssuerOU type="TextString" value=""/>
    //         <CertificateIssuerEmail type="TextString" value=""/>
    //         <CertificateIssuerC type="TextString" value=""/>
    //         <CertificateIssuerST type="TextString" value=""/>
    //         <CertificateIssuerL type="TextString" value=""/>
    //         <CertificateIssuerUID type="TextString" value=""/>
    //         <CertificateIssuerSerialNumber type="TextString" value=""/>
    //         <CertificateIssuerTitle type="TextString" value=""/>
    //         <CertificateIssuerDC type="TextString" value=""/>
    //         <CertificateIssuerDNQualifier type="TextString" value=""/>
    //       </TTLV>
    //       <Attribute>
    //         <VendorIdentification type="TextString" value="cosmian"/>
    //         <AttributeName type="TextString" value="requested_validity_days"/>
    //         <AttributeValue type="Integer" value="7"/>
    //       </Attribute>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA_VENDOR_COSMIAN, "Vendor Attribute: requested_validity_days", "7 days",
        "Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute); Get of "
        "the certificate, which must last 7 days",
        certify_for_days);
    // [vendor-cosmian/vendor-attribute-x509-extension]
    // A Vendor Attribute of Cosmian KMS says the extensions of a certificate: it has the Basic
    // Constraints that were asked for.
    // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Certify (6.1.6).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Certify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <Attributes>
    //       <CertificateType type="Enumeration" value="X_509"/>
    //       <TTLV tag="0x540001">
    //         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
    //         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
    //         <CertificateSubjectOU type="TextString" value=""/>
    //         <CertificateSubjectEmail type="TextString" value=""/>
    //         <CertificateSubjectC type="TextString" value="ES"/>
    //         <CertificateSubjectST type="TextString" value=""/>
    //         <CertificateSubjectL type="TextString" value=""/>
    //         <CertificateSubjectUID type="TextString" value=""/>
    //         <CertificateSubjectSerialNumber type="TextString" value=""/>
    //         <CertificateSubjectTitle type="TextString" value=""/>
    //         <CertificateSubjectDC type="TextString" value=""/>
    //         <CertificateSubjectDNQualifier type="TextString" value=""/>
    //         <CertificateIssuerCN type="TextString" value=""/>
    //         <CertificateIssuerO type="TextString" value=""/>
    //         <CertificateIssuerOU type="TextString" value=""/>
    //         <CertificateIssuerEmail type="TextString" value=""/>
    //         <CertificateIssuerC type="TextString" value=""/>
    //         <CertificateIssuerST type="TextString" value=""/>
    //         <CertificateIssuerL type="TextString" value=""/>
    //         <CertificateIssuerUID type="TextString" value=""/>
    //         <CertificateIssuerSerialNumber type="TextString" value=""/>
    //         <CertificateIssuerTitle type="TextString" value=""/>
    //         <CertificateIssuerDC type="TextString" value=""/>
    //         <CertificateIssuerDNQualifier type="TextString" value=""/>
    //       </TTLV>
    //       <Attribute>
    //         <VendorIdentification type="TextString" value="cosmian"/>
    //         <AttributeName type="TextString" value="x509-extension"/>
    //         <AttributeValue type="ByteString" value="(52 bytes)"/>
    //       </Attribute>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA_VENDOR_COSMIAN, "Vendor Attribute: x509-extension", "Basic Constraints",
        "Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute, with a "
        "Basic Constraints that is critical and has a path length of 0); Get of the "
        "certificate, which must have it",
        certify_with_extension);
    // [operations/certify/a-pkcs-10-certificate-request-signed]
    // The certificate has the subject and the public key of a request made here, and the issuer
    // named by the Link signed it.
    // KMIP: Certify (6.1.6); Link (4.31 in 2.0 and 2.1).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Certify"/>
    //   <RequestPayload>
    //     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
    //     <CertificateRequestValue type="ByteString" value="(bytes)"/>
    //     <Attributes>
    //       <Link>
    //         <LinkType type="Enumeration" value="PrivateKeyLink"/>
    //         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //       </Link>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP, "Certify", "a PKCS#10 certificate request, signed by an issuer on the server",
        "Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate "
        "Request Value; Link to the issuer's private key); Get; the subject and the public key "
        "are those of the request; verify the signature with the issuer's certificate",
        certify_pkcs10);

    // [operations/certify/a-pkcs-10-certificate-request-signed-2]
    // The certificate has the subject and the public key of a request made here. The server chooses
    // the authority: one that has none refuses.
    // KMIP: Certify (6.1.6).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Certify"/>
    //   <RequestPayload>
    //     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
    //     <CertificateRequestValue type="ByteString" value="(bytes)"/>
    //   </RequestPayload>
    s.check(
        OP, "Certify", "a PKCS#10 certificate request, signed by an authority of the server",
        "Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; "
        "the subject and the public key are those of the request",
        certify_request_alone);

    // [operations/re-certify/a-certificate-the-server-issued]
    // The new certificate is another one, of the same subject and public key, and is linked to the
    // old one. A server that refuses is asked again with a certificate request.
    // KMIP: Re-certify (6.1.41 in 2.0, 6.1.45 in 2.1, 6.1.52 in 3.0); Link (4.31 in 2.0 and 2.1).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReCertify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP, "Re-certify", "a certificate the server issued",
        "Certify; Get; Activate; Re-certify, with a PKCS#10 request if the server refuses without "
        "one; Get (another certificate with the same subject and public key, or the request's); "
        "Get Attributes (Link)",
        re_certify_issued);

    // [operations/validate/a-certificate-in-the-request]
    // A good certificate is Valid. The same with its signature altered is not.
    // KMIP: Validate (6.1.51 in 2.0, 6.1.57 in 2.1, 6.1.64 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Validate"/>
    //   <RequestPayload>
    //     <Certificate>
    //       <CertificateType type="Enumeration" value="X_509"/>
    //       <CertificateValue type="ByteString" value="(bytes)"/>
    //     </Certificate>
    //   </RequestPayload>
    s.check(
        OP, "Validate", "a certificate in the request",
        "Validate (Certificate: self-signed, made here, or else one the server issued); Validate "
        "of the same with its signature altered (must not be Valid)",
        validate_in_request);
    // [operations/validate/a-certificate-on-the-server]
    // A certificate that the server issued is Valid by its identifier. The same with its signature
    // altered, registered, is not.
    // KMIP: Validate (6.1.51 in 2.0, 6.1.57 in 2.1, 6.1.64 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Validate"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP, "Validate", "a certificate on the server",
        "Certify; Validate (Unique Identifier); Get; Register the certificate with its signature "
        "altered; Validate (its Unique Identifier; must not be Valid)",
        validate_on_server);
}

// ---- Create Split Key, Join Split Key

/// A way of splitting a key, and into how many parts the checks split.
struct SplitMethod {
    SplitKeyMethod method;
    std::string label;
    std::int32_t parts;
    std::int32_t threshold;
};

/// XOR needs every part.
const std::vector<SplitMethod> SPLIT_METHODS = {
    {SplitKeyMethod::XOR, "XOR", 3, 3},
    {SplitKeyMethod::PolynomialSharingGF2_8, "Polynomial Sharing GF(2^8)", 5, 3},
    {SplitKeyMethod::PolynomialSharingGF2_16, "Polynomial Sharing GF(2^16)", 5, 3},
    {SplitKeyMethod::PolynomialSharingPrimeField, "Polynomial Sharing Prime Field", 5, 3}};

/// Create Split Key: AES-256 parts of a new key, or of the key `of`.
std::vector<Id> create_split_key(Session& s, const SplitMethod& how, const std::optional<Id>& of) {
    // No Name: it would be one Name on every part, which a server may
    // refuse as not unique.
    const std::vector<Id> ids = s.go("Create Split Key",
                                     CreateSplitKeyRequest{
                                         .object_type = ObjectType::SplitKey,
                                         .unique_identifier = of,
                                         .split_key_parts = how.parts,
                                         .split_key_threshold = how.threshold,
                                         .split_key_method = how.method,
                                         .attributes = aes256_attributes()})
                                    .unique_identifiers;
    for (const Id& id : ids) {
        s.track(id);
    }
    bool distinct = true;
    for (auto id = ids.begin(); id != ids.end(); ++id) {
        distinct = distinct && std::find(std::next(id), ids.end(), *id) == ids.end();
    }
    ensure(distinct && ids.size() == static_cast<std::size_t>(how.parts), [&] {
        return std::format("the server returned {} for {} parts", ids_line(ids), how.parts);
    });
    return ids;
}

/// Create Split Key of a new key, or, with `existing`, of a key created first.
void create_split_key_new(Session& s, const SplitMethod& how, bool existing) {
    std::optional<Id> of;
    if (existing) {
        of = Id::of(kit::create_aes(s, 256, kit::cipher_usage));
    }
    const std::vector<Id> ids = create_split_key(s, how, of);
    const Item split_key = Item::enumeration(Tag::ObjectType, ObjectType::SplitKey);
    for (std::size_t i = 0; i < ids.size(); i++) {
        const Item found = kit::attribute(s, ids[i].text, Tag::ObjectType);
        const auto part = i + 1;
        ensure(split_key == found, [&] {
            return std::format("the Object Type of part {} is {}", part, maybe_line(found));
        });
    }
}

void get_split_key_parts(Session& s, const SplitMethod& how) {
    const std::string original = kit::create_aes(s, 256, kit::cipher_usage);
    const std::vector<Id> ids = create_split_key(s, how, Id::of(original));
    std::vector<std::int32_t> numbers;
    for (std::size_t i = 0; i < ids.size(); i++) {
        const Item object = kit::get(s, ids[i].text);
        const auto part = i + 1;
        if (object.empty() || object.tag() != Tag::SplitKey) {
            throw Fail::wrong(std::format("part {} is a {}", part, kit::describe(object)));
        }
        const auto parts = integer_of(object, Tag::SplitKeyParts);
        const auto threshold = integer_of(object, Tag::SplitKeyThreshold);
        const auto method = kit::child_enumeration<SplitKeyMethod>(object, Tag::SplitKeyMethod);
        ensure(
            parts == how.parts && threshold == how.threshold && method == how.method, [&] {
                return std::format(
                    "part {} says {} parts, threshold {}, {}", part, parts, threshold,
                    to_string(method));
            });
        numbers.push_back(integer_of(object, Tag::KeyPartIdentifier));
    }
    std::ranges::sort(numbers);
    bool right = true;
    std::vector<std::string> shown;
    for (std::size_t i = 0; i < numbers.size(); i++) {
        right = right && numbers[i] == static_cast<std::int32_t>(i + 1);
        shown.push_back(std::to_string(numbers[i]));
    }
    ensure(right, [&] {
        return std::format("the Key Part Identifiers are [{}]", kit::join(shown));
    });
}

void join_split_key(Session& s, const SplitMethod& how) {
    const auto material = kit::bytes(13, 32);
    const std::string original =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, material, kit::cipher_usage);
    const std::vector<Id> ids = create_split_key(s, how, Id::of(original));
    // The last parts, the last one first: as many as the threshold.
    std::vector<Id> chosen(ids.rbegin(), ids.rend());
    if (chosen.size() > static_cast<std::size_t>(how.threshold)) {
        chosen.resize(static_cast<std::size_t>(how.threshold));
    }
    const Id joined = s.go("Join Split Key",
                           JoinSplitKeyRequest{
                               .object_type = ObjectType::SymmetricKey,
                               .unique_identifiers = chosen,
                               .attributes = aes256_attributes()})
                          .unique_identifier;
    s.track(joined);
    const auto key = kit::get_bytes(s, joined.text);
    ensure(kit::same(key, material), "the joined key is not the key that was split");
}

void split_keys(Session& s) {
    for (const SplitMethod& how : SPLIT_METHODS) {
        // [operations/create-split-key/new-key]
        // The server makes a key and gives an identifier for each part: every one is a Split Key.
        // It makes 4 checks: a new key, XOR | a new key, Polynomial Sharing GF(2^8) | a new key,
        // Polynomial Sharing GF(2^16) | a new key, Polynomial Sharing Prime Field.
        // KMIP: Create Split Key (6.1.10 in 2.0 and 2.1, 6.1.12 in 3.0); Split Key (2.8 in 2.0 and
        // 2.1, 2.2.8 in 3.0).
        // It sends, in KMIP 2.1, for a new key, XOR (in the others change SplitKeyMethod,
        // SplitKeyParts):
        //   <Operation type="Enumeration" value="CreateSplitKey"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SplitKey"/>
        //     <SplitKeyParts type="Integer" value="3"/>
        //     <SplitKeyThreshold type="Integer" value="3"/>
        //     <SplitKeyMethod type="Enumeration" value="XOR"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(
            OP, "Create Split Key", std::format("a new key, {}", how.label),
            std::format(
                "Create Split Key ({} parts, threshold {}, {}, AES-256); Get Attributes (Object "
                "Type) of each part",
                how.parts, how.threshold, how.label),
            [&](Session& x) { create_split_key_new(x, how, false); });
        if (how.method == SplitKeyMethod::XOR) {
            // [operations/create-split-key/an-existing-key-xor]
            // The server splits a key that it has, and gives an identifier for each part: every one
            // is a Split Key.
            // KMIP: Create Split Key (6.1.10 in 2.0 and 2.1, 6.1.12 in 3.0); Split Key (2.8 in 2.0
            // and 2.1, 2.2.8 in 3.0).
            // It sends, in KMIP 2.1:
            //   <Operation type="Enumeration" value="CreateSplitKey"/>
            //   <RequestPayload>
            //     <ObjectType type="Enumeration" value="SplitKey"/>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <SplitKeyParts type="Integer" value="3"/>
            //     <SplitKeyThreshold type="Integer" value="3"/>
            //     <SplitKeyMethod type="Enumeration" value="XOR"/>
            //     <Attributes>
            //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //       <CryptographicLength type="Integer" value="256"/>
            //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
            //     </Attributes>
            //   </RequestPayload>
            s.check(
                OP, "Create Split Key", "an existing key, XOR",
                "Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, "
                "XOR); Get Attributes of each part (Object Type)",
                [&](Session& x) { create_split_key_new(x, how, true); });
            // [managed-objects/split-key/get-a-part-that-create-split-key]
            // Get of each part gives a Split Key, and their Key Part Identifiers are 1, 2 and 3.
            // KMIP: Split Key (2.8 in 2.0 and 2.1, 2.2.8 in 3.0); Get (6.1.19 in 2.0 and 2.1,
            // 6.1.25 in 3.0).
            // It sends, in KMIP 2.1:
            //   <Operation type="Enumeration" value="Get"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //   </RequestPayload>
            s.check(
                AREA_OBJECT_TYPE, "Split Key", "Get a part that Create Split Key made",
                "Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part",
                [&](Session& x) { get_split_key_parts(x, how); });
        }
        // [operations/join-split-key/threshold]
        // As many parts as the threshold says make the key that was split, with the same bytes.
        // It makes 4 checks: the threshold of the parts of an existing key, XOR | the threshold of
        // the parts of an existing key, Polynomial Sharing GF(2^8) | the threshold of the parts of
        // an existing key, Polynomial Sharing GF(2^16) | the threshold of the parts of an existing
        // key, Polynomial Sharing Prime Field.
        // KMIP: Join Split Key (6.1.26 in 2.0, 6.1.27 in 2.1, 6.1.33 in 3.0).
        // It sends, in KMIP 2.1, for the threshold of the parts of an existing key, XOR:
        //   <Operation type="Enumeration" value="JoinSplitKey"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_2"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(
            OP, "Join Split Key",
            std::format("the threshold of the parts of an existing key, {}", how.label),
            std::format(
                "Register (AES-256); Create Split Key (of that key, {} parts, threshold {}, {}); "
                "Join Split Key ({} parts); Get; compare",
                how.parts, how.threshold, how.label, how.threshold),
            [&](Session& x) { join_split_key(x, how); });
    }
}

// ---- Login, Logout, constraints, defaults

/// The Credential that is a Ticket.
Item ticket_credential(const Item& ticket) {
    return Item::structure(
        Tag::Credential,
        {Item::enumeration(Tag::CredentialType, CredentialType::Ticket),
         Item::structure(Tag::CredentialValue, {ticket})});
}

void logout(Session& s, const Item& ticket) {
    s.go("Logout", LogoutRequest{.ticket = ticket});
}

/// Create on a new connection whose requests carry `ticket` (empty: nothing) and not the
/// credential of the run, if it has one.
void create_with_ticket(Session& s, const Item& ticket = {}) {
    struct reach how{};
    how.no_credential = true;
    s.reach(how);
    try {
        if (!ticket.empty()) {
            s.with_credential(ticket_credential(ticket));
        }
        kit::create_aes(s, 256, kit::cipher_usage);
    } catch (const Fail&) {
        s.reach({});
        throw;
    }
    s.reach({});
}

void login_ticket(Session& s) {
    try {
        create_with_ticket(s);
        s.note(
            "the server also does it without a Credential (it knows the client by its TLS "
            "certificate, or asks for none): that it reads the ticket is not proved");
    } catch (const Fail&) {
        // It needs one.
    }
    const Item ticket =
        s.go("Login",
             LoginRequest{.lease_time = Item::interval(Tag::LeaseTime, 60), .request_count = 5})
            .ticket;
    s.note(
        std::format(
            "ticket of {} bytes",
            kit::child_bytes(ticket, Tag::TicketValue).value_or(Bytes{}).size()));
    std::optional<Fail> created;
    try {
        create_with_ticket(s, ticket);
    } catch (const Fail& f) {
        created = f;
    }
    // Whether Logout works is another check's business.
    try {
        logout(s, ticket);
    } catch (const Fail&) {
        // Forgiven.
    }
    if (created) {
        throw *created;
    }
}

void logout_ticket(Session& s) {
    const Item ticket = s.go("Login", LoginRequest{}).ticket;
    create_with_ticket(s, ticket);
    logout(s, ticket);
    try {
        create_with_ticket(s, ticket);
    } catch (const Fail& f) {
        s.note("after Logout the ticket is refused with " + f.refusal());
        return;
    }
    throw Fail::wrong("the ticket still works after Logout");
}

void delegated_login(Session& s) {
    // Rights: one Right, over the operation Get.
    const Item rights = Item::structure(
        Tag::Rights,
        {Item::structure(
            Tag::Right,
            {Item::structure(
                Tag::Operations, {Item::enumeration(Tag::Operation, Operation::Get)})})});
    s.go("Delegated Login", DelegatedLoginRequest{.rights = rights});
}

} // namespace

void keeping(Session& s, setting what, const std::function<void()>& body) {
    const std::string name = SETTING_NAMES[what];
    // It is read and compared the standard way, always: the flexible one reads an answer without
    // what it does not understand, and that would be put back without it. What cannot be read
    // cannot be put back, and then nothing is changed. It is put back on a connection of its own,
    // since the one of the check may be what failed.
    const auto read = [&] {
        Client client = s.another_client(WAY_STANDARD);
        return read_setting(client, what);
    };
    std::optional<Item> had;
    try {
        had = read();
    } catch (const Error& error) {
        const Fail why("read the " + name, error);
        if (why.was_not_in_version()) {
            throw why;
        }
        throw Fail::not_run(std::format(
            "the {} of the server cannot be read, so they could not be put back ({})", name,
            why.what()));
    }
    std::exception_ptr failed;
    try {
        body();
    } catch (...) {
        failed = std::current_exception();
    }
    bool kept = false;
    std::string left;
    // The second time, in case the server takes only that.
    for (const way behaving : {WAY_STANDARD, WAY_FLEXIBLE}) {
        left.clear();
        try {
            Client client = s.another_client(behaving);
            write_setting(client, what, had);
        } catch (const Error& error) {
            left = error.message();
        }
        try {
            kept = read() == had;
        } catch (const Error& error) {
            left = left.empty() ? error.message() : left;
        }
        if (kept) {
            break;
        }
    }
    if (!kept) {
        left = left.empty() ? "the server says others" : left;
        // Said even if the body failed: somebody has to look at the server.
        s.left_behind(std::format("the {} of before, not put back ({})", name, left));
    }
    if (failed) {
        std::rethrow_exception(failed);
    }
    if (!kept) {
        throw Fail::wrong(std::format("the {} of before were not put back: {}", name, left));
    }
}

namespace {

Item get_constraints(Session& s) {
    return s.go("Get Constraints", GetConstraintsRequest{}).constraints.value_or(Item{});
}

void set_and_get_constraints(Session& s) {
    const std::vector<ObjectType> object_types = {
        ObjectType::Certificate,  ObjectType::SymmetricKey, ObjectType::PublicKey,
        ObjectType::PrivateKey,   ObjectType::SplitKey,     ObjectType::SecretData,
        ObjectType::OpaqueObject, ObjectType::PGPKey,       ObjectType::CertificateRequest};
    std::vector<Item> types;
    for (const ObjectType type : object_types) {
        types.push_back(Item::enumeration(Tag::ObjectType, type));
    }
    const Item constraints = Item::structure(
        Tag::Constraints,
        {Item::structure(Tag::Constraint, {Item::structure(Tag::ObjectTypes, types)})});

    Item set;
    keeping(s, SETTING_CONSTRAINTS, [&] {
        s.go("Set Constraints", SetConstraintsRequest{.constraints = constraints});
        set = get_constraints(s);
    });
    ensure(constraints == set, [&] {
        return std::format("Get Constraints returned {}", maybe_line(set));
    });
}

void get_no_constraints(Session& s) {
    // KMIP 3.0, 6.1.28: the constraints being applied, which may be the
    // server's own: any it says.
    const Item answer = get_constraints(s);
    if (!answer.empty()) {
        s.note(std::format("{} constraints of the server", answer.count()));
    }
}

} // namespace

Item length_defaults() {
    return Item::structure(
        Tag::DefaultsInformation,
        {Item::structure(
            Tag::ObjectDefaults,
            {Item::enumeration(Tag::ObjectType, ObjectType::SymmetricKey),
             Item::structure(Tag::Attributes, {Item::integer(Tag::CryptographicLength, 256)})})});
}

namespace {

void set_default_length(Session& s) {
    keeping(s, SETTING_DEFAULTS, [&] {
        s.go("Set Defaults", SetDefaultsRequest{.defaults_information = length_defaults()});
    });
}

void sessions(Session& s) {
    // [operations/login/a-ticket-that-authenticates-later]
    // A Create with the Ticket of the Login as its only Credential is done.
    // It makes 2 checks: Login | Credential.
    // KMIP: Login (6.1.29 in 2.0, 6.1.30 in 2.1, 6.1.36 in 3.0); Ticket (7.33 in 2.0, 7.39 in 2.1,
    // 7.40 in 3.0).
    // It sends, in KMIP 2.1, for Login:
    //   <Operation type="Enumeration" value="Login"/>
    //   <RequestPayload>
    //     <LeaseTime type="Interval" value="60"/>
    //     <RequestCount type="Integer" value="5"/>
    //   </RequestPayload>
    s.check(
        OP, "Login", "a ticket that authenticates later requests",
        "Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, "
        "Request Count 5); Create with the Ticket as the only Credential",
        login_ticket);
    s.also(AREA_BASE_OBJECT, "Credential");
    // [operations/logout/the-ticket-stops-working]
    // After the Logout, a Create with the same Ticket is refused.
    // KMIP: Logout (6.1.30 in 2.0, 6.1.31 in 2.1, 6.1.37 in 3.0); Ticket (7.33 in 2.0, 7.39 in 2.1,
    // 7.40 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Logout"/>
    //   <RequestPayload>
    //     <Ticket>
    //       <TicketType type="Enumeration" value="Login"/>
    //       <TicketValue type="ByteString" value="(32 bytes)"/>
    //     </Ticket>
    //   </RequestPayload>
    s.check(
        OP, "Logout", "the ticket stops working",
        "Login; Create with the Ticket as the only Credential; Logout (Ticket); the same Create "
        "(must fail)",
        logout_ticket);
    // [operations/delegated-login/rights-over-one-operation]
    // The server gives a Ticket for somebody else, with the right to one operation.
    // KMIP: Delegated Login (6.1.12 in 2.0 and 2.1, 6.1.17 in 3.0); Rights (7.29 in 2.0, 7.35 in
    // 2.1, 7.36 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DelegatedLogin"/>
    //   <RequestPayload>
    //     <Rights>
    //       <Right>
    //         <Operations>
    //           <Operation type="Enumeration" value="Get"/>
    //         </Operations>
    //       </Right>
    //     </Rights>
    //   </RequestPayload>
    s.check(
        OP, "Delegated Login", "rights over one operation",
        "Delegated Login (Rights: Operations [Get])", delegated_login);

    // [operations/set-constraints/a-constraint-every-object-of-this]
    // The server gives back the constraint that was set, and after the check has those of before.
    // Only with --server-settings: it changes what every client gets.
    // KMIP: Set Constraints (6.1.52 in 2.1, 6.1.59 in 3.0); Get Constraints (6.1.22 in 2.1, 6.1.28
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="SetConstraints"/>
    //   <RequestPayload>
    //     <Constraints>
    //       <Constraint>
    //         <ObjectTypes>
    //           <ObjectType type="Enumeration" value="Certificate"/>
    //           <ObjectType type="Enumeration" value="SymmetricKey"/>
    //           <ObjectType type="Enumeration" value="PublicKey"/>
    //           <ObjectType type="Enumeration" value="PrivateKey"/>
    //           <ObjectType type="Enumeration" value="SplitKey"/>
    //           <ObjectType type="Enumeration" value="SecretData"/>
    //           <ObjectType type="Enumeration" value="OpaqueObject"/>
    //           <ObjectType type="Enumeration" value="PGPKey"/>
    //           <ObjectType type="Enumeration" value="CertificateRequest"/>
    //         </ObjectTypes>
    //       </Constraint>
    //     </Constraints>
    //   </RequestPayload>
    s.check_if(
        OP, "Set Constraints",
        "a constraint every object of this suite satisfies, then those of before",
        "Get Constraints; Set Constraints (Object Types: the nine of KMIP 2.1); Get Constraints; "
        "Set Constraints (those of before, none or else empty); Get Constraints",
        OF_THE_SERVER,
        set_and_get_constraints);
    // [operations/get-constraints/with-no-constraints-set]
    // The server answers, with its constraints or with none.
    // KMIP: Get Constraints (6.1.22 in 2.1, 6.1.28 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetConstraints"/>
    //   <RequestPayload/>
    s.check(
        OP, "Get Constraints", "with no constraints set by the client", "Get Constraints",
        get_no_constraints);

    // [operations/set-defaults/a-default-cryptographic-length]
    // The server takes a default length for the symmetric keys, and after the check has the
    // defaults of before. Only with --server-settings: it changes what every client gets.
    // KMIP: Set Defaults (6.1.53 in 2.1, 6.1.60 in 3.0); Defaults Information (7.7 in 2.0, 7.11 in
    // 2.1, 7.12 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="SetDefaults"/>
    //   <RequestPayload>
    //     <DefaultsInformation>
    //       <ObjectDefaults>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicLength type="Integer" value="256"/>
    //         </Attributes>
    //       </ObjectDefaults>
    //     </DefaultsInformation>
    //   </RequestPayload>
    s.check_if(
        OP, "Set Defaults", "a default Cryptographic Length for symmetric keys",
        "Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, "
        "Cryptographic Length 256); Set Defaults (those of before, or none); Query (Query Defaults "
        "Information)",
        OF_THE_SERVER,
        set_default_length);
}

// ---- Operations the server is expected to refuse

void get_usage_allocation(Session& s) {
    // Usage Limits: 1000 objects in total, no count.
    const Item limits = Item::structure(
        Tag::UsageLimits,
        {Item::long_integer(Tag::UsageLimitsTotal, 1000),
         Item::enumeration(Tag::UsageLimitsUnit, UsageLimitsUnit::Object)});
    const std::string id = create_aes(s, 256, {}, limits);
    // An allocation is of the use of the key, and a key is used once it
    // is Active: a server may refuse it before.
    kit::activate(s, id);
    s.go(
        "Get Usage Allocation",
        GetUsageAllocationRequest{.unique_identifier = Id::of(id), .usage_limits_count = 10});
}

void set_endpoint_role(Session& s) {
    // If the server agreed, the connection is now the other way round.
    try {
        s.go("Set Endpoint Role", SetEndpointRoleRequest{.endpoint_role = EndpointRole::Server});
    } catch (const Fail&) {
        s.reconnect();
        throw;
    }
    s.reconnect();
}

/// The answer to a request about an asynchronous request nobody made. A server that has the
/// operation either answers or says the value is not one of its own (Invalid Asynchronous
/// Correlation Value, the reason KMIP gives the operation for that): both pass. Any other refusal
/// does not.
template <std::invocable Asking>
void unknown_value(Session& s, const Asking& asking) {
    try {
        asking();
    } catch (const Fail& f) {
        if (!f.was_refused() || f.refusal() != "Invalid Asynchronous Correlation Value") {
            throw;
        }
        s.note("the server says the value is not one of its own, as KMIP has it say");
    }
}

void unsupported(Session& s) {
    // [operations/archive/a-key]
    // The server takes a key to its archive.
    // KMIP: Archive (6.1.4).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Archive"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(OP, "Archive", "a key", "Create; Archive", [&](Session& x) {
        x.go(
            "Archive",
            ArchiveRequest{
                .unique_identifier = Id::of(kit::create_aes(x, 256, kit::cipher_usage))});
    });
    // Recover is for an object that is archived (KMIP 2.1, section 6.1.42): of one that is not, a
    // server may say it has nothing to recover.
    // [operations/recover/a-key]
    // A key that was archived can be read again after it.
    // KMIP: Recover (6.1.38 in 2.0, 6.1.42 in 2.1, 6.1.49 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Recover"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(OP, "Recover", "a key", "Create; Archive; Recover; Get", [&](Session& x) {
        const std::string id = kit::create_aes(x, 256, kit::cipher_usage);
        x.go("Archive", ArchiveRequest{.unique_identifier = Id::of(id)});
        x.go("Recover", RecoverRequest{.unique_identifier = Id::of(id)});
        kit::get(x, id);
    });
    // [operations/obtain-lease/a-key]
    // The server says for how long the client may keep the key.
    // KMIP: Obtain Lease (6.1.34 in 2.0, 6.1.35 in 2.1, 6.1.42 in 3.0); Lease Time (4.30 in 2.0 and
    // 2.1, 4.34 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ObtainLease"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(OP, "Obtain Lease", "a key", "Create; Obtain Lease", [&](Session& x) {
        x.go(
            "Obtain Lease",
            ObtainLeaseRequest{
                .unique_identifier = Id::of(kit::create_aes(x, 256, kit::cipher_usage))});
    });
    // [operations/get-usage-allocation/a-key-with-usage-limits]
    // The server lets the client use ten of the thousand objects that the key may protect.
    // KMIP: Get Usage Allocation (6.1.22 in 2.0, 6.1.23 in 2.1, 6.1.29 in 3.0); Usage Limits (4.52
    // in 2.0, 4.59 in 2.1, 4.69 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetUsageAllocation"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <UsageLimitsCount type="LongInteger" value="10"/>
    //   </RequestPayload>
    s.check(
        OP, "Get Usage Allocation", "a key with Usage Limits",
        "Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10)",
        get_usage_allocation);
    // [operations/cancel/an-unknown-asynchronous-correlation]
    // The server answers, or says that the value is not one of its own: both pass, because nobody
    // made that request.
    // KMIP: Cancel (6.1.5).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Cancel"/>
    //   <RequestPayload>
    //     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
    //   </RequestPayload>
    s.check(
        OP, "Cancel", "an unknown Asynchronous Correlation Value",
        "Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value "
        "is not one of its own",
        [&](Session& x) {
            unknown_value(x, [&] {
                return x.go(
                    "Cancel", CancelRequest{.asynchronous_correlation_value = kit::bytes(14, 8)});
            });
        });
    // [operations/poll/an-unknown-asynchronous-correlation]
    // The server answers, or says that the value is not one of its own: both pass, because nobody
    // made that request.
    // KMIP: Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Poll"/>
    //   <RequestPayload>
    //     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
    //   </RequestPayload>
    s.check(
        OP, "Poll", "an unknown Asynchronous Correlation Value",
        "Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is "
        "not one of its own",
        [&](Session& x) {
            unknown_value(x, [&] {
                return x.go(
                    "Poll", PollRequest{.asynchronous_correlation_value = kit::bytes(14, 8)});
            });
        });
    // [operations/process/an-unknown-asynchronous-correlation]
    // The server answers, or says that the value is not one of its own: both pass, because nobody
    // made that request.
    // KMIP: Process (6.1.39 in 2.1, 6.1.46 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Process"/>
    //   <RequestPayload>
    //     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
    //   </RequestPayload>
    s.check(
        OP, "Process", "an unknown Asynchronous Correlation Value",
        "Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value "
        "is not one of its own",
        [&](Session& x) {
            unknown_value(x, [&] {
                return x.go(
                    "Process", ProcessRequest{.asynchronous_correlation_value = kit::bytes(14, 8)});
            });
        });
    // [operations/query-asynchronous-requests/all-requests]
    // The server says which asynchronous requests it has, or that it has none.
    // KMIP: Query Asynchronous Requests (6.1.41 in 2.1, 6.1.48 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="QueryAsynchronousRequests"/>
    //   <RequestPayload/>
    s.check(
        OP, "Query Asynchronous Requests", "all requests",
        "Query Asynchronous Requests with no filter", [&](Session& x) {
            x.go("Query Asynchronous Requests", QueryAsynchronousRequestsRequest{});
        });
    // [operations/notify/sent-by-the-client]
    // Notify is a request of a server. The check says what this one does when a client sends it.
    // KMIP: Notify (6.2.2).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Notify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="kmipkit-interop-notify"/>
    //     <Attributes>
    //       <State type="Enumeration" value="Active"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP, "Notify", "sent by the client",
        "Notify (Unique Identifier, Attributes: State) as a client request", [&](Session& x) {
            x.go(
                "Notify",
                NotifyRequest{
                    .unique_identifier = Id::of("kmipkit-interop-notify"),
                    .attributes = Attributes{}.state(State::Active)});
        });
    // [operations/put/sent-by-the-client]
    // Put is a request of a server. The check says what this one does when a client sends it.
    // KMIP: Put (6.2.3).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Put"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="kmipkit-interop-put"/>
    //     <PutFunction type="Enumeration" value="New"/>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="0F2E4D6C8BAAC9E80726456483A2C1E0"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="128"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        OP, "Put", "sent by the client",
        "Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request",
        [&](Session& x) {
            x.go(
                "Put",
                PutRequest{
                    .unique_identifier = Id::of("kmipkit-interop-put"),
                    .put_function = PutFunction::New,
                    .object =
                        kit::symmetric_key(kit::bytes(15, 16), CryptographicAlgorithm::AES, 128)});
        });
    // [operations/set-endpoint-role/the-client-asks-to-be-the-server]
    // The server agrees to change places with the client in this connection, so that it can send
    // requests.
    // KMIP: Set Endpoint Role (6.1.48 in 2.0, 6.1.54 in 2.1, 6.1.61 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="SetEndpointRole"/>
    //   <RequestPayload>
    //     <EndpointRole type="Enumeration" value="Server"/>
    //   </RequestPayload>
    s.check(
        OP, "Set Endpoint Role", "the client asks to be the server", "Set Endpoint Role (Server)",
        set_endpoint_role);
    // C_Initialize is 1: its place in CK_FUNCTION_LIST_3_0 (KMIP 2.1
    // section 11.38). The input is the version of the interface: what the profile
    // sends (PKCS11-M-1).
    // [operations/pkcs-11/c-initialize]
    // The server does a function of PKCS#11 that it is sent, C_Initialize, and gives its return
    // code.
    // KMIP: PKCS#11 (6.1.35 in 2.0, 6.1.37 in 2.1, 6.1.44 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="PKCS_11"/>
    //   <RequestPayload>
    //     <PKCS_11Function type="Enumeration" value="0x00000001"/>
    //     <PKCS_11InputParameters type="ByteString" value="01"/>
    //   </RequestPayload>
    s.check(OP, "PKCS#11", "C_Initialize", "PKCS#11 (Function 1, C_Initialize)", [&](Session& x) {
        x.go(
            "PKCS#11",
            PKCS11Request{
                .function = to_raw(PKCS11Function::CInitialize), .input_parameters = Secret{1}});
    });
    // [operations/interop/begin]
    // The server takes the mark of the beginning of an interoperability test.
    // KMIP: Interop (6.1.25 in 2.0, 6.1.26 in 2.1, 6.1.32 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Interop"/>
    //   <RequestPayload>
    //     <InteropFunction type="Enumeration" value="Begin"/>
    //     <InteropIdentifier type="TextString" value="kmipkit-interop"/>
    //   </RequestPayload>
    s.check(OP, "Interop", "Begin", "Interop (Begin, an identifier)", [&](Session& x) {
        x.go(
            "Interop",
            InteropRequest{
                .interop_function = InteropFunction::Begin,
                .interop_identifier = "kmipkit-interop"});
    });
    // Never sent, whatever the options: the server that does it makes invalid the credential of
    // whoever asks (KMIP 2.1, section 6.1.48; 3.0 the same).
    // [operations/re-provision/never-sent]
    // Never sent, with any option: a server that does it takes away the credential of whoever asks.
    // KMIP: Re-Provision (6.1.44 in 2.0, 6.1.48 in 2.1, 6.1.55 in 3.0).
    // No message here: it is not sent.
    s.not_run(
        OP, "Re-Provision", "never sent", "nothing",
        "it would make the credential of this run invalid");
}

} // namespace

} // namespace kmipkit::verify

void checks_operations(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    discovery(s);
    life_cycle(s);
    storing(s);
    attributes(s);
    cryptography(s);
    key_derivation_and_rotation(s);
    certificates(s);
    split_keys(s);
    sessions(s);
    unsupported(s);
}
