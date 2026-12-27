/*
 * What each version of KMIP has that the one before did not, and what every
 * server must answer in the terms of the version it was asked in.
 *
 *   - Every version: Query lists only what the version has, the attributes
 *     of an object are those it defines, its links, its groups.
 *   - Since 2.1: the requests a client leaves pending, the defaults read
 *     back and what a rotation does to the key it replaces. The other
 *     additions of 2.1 (Ping, Set Constraints, the Rotate attributes) are
 *     with their operation or attribute.
 *   - 3.0: the seven operations it adds, users, groups and credentials, its
 *     attributes, references by name and key encapsulation.
 *
 * In a version that does not have a thing the check sends nothing, and its
 * outcome is "not in this version".
 *
 * The counterpart of ../c/checks_versions.c: the same checks, in the same
 * order.
 */

#include "checks.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <memory>
#include <thread>

namespace kmipkit::verify {

void since(Session& s, Version first, const std::string& what) {
    if (s.version() < first) {
        throw Fail::not_in_version(
            std::format("{} does not exist in KMIP {}", what, version_name(s.version())));
    }
}

namespace {

constexpr area AREA = AREA_VERSION;
constexpr auto SIGN = CryptographicUsageMask::Sign;
constexpr auto VERIFY = CryptographicUsageMask::Verify;

// ---- Every version

/// Fails if one of the values `listed` is in `later`, which the version does not have. `what` is
/// what they are: "operations".
template <typename Enum>
void expect_none_later(
    Session& s, const std::vector<Enum>& listed, const std::vector<Enum>& later,
    const std::string& what) {
    std::vector<std::string> wrong;
    for (const Enum value : listed) {
        if (std::ranges::count(later, value) > 0) {
            wrong.push_back(to_string(value));
        }
    }
    s.note(std::format("{} {} listed", listed.size(), what));
    ensure(!listed.empty(), "no " + what);
    ensure(wrong.empty(), [&] {
        return std::format(
            "lists {} KMIP {} does not have: {}", what, version_name(s.version()),
            kit::join(wrong));
    });
}

void query_operations(Session& s) {
    std::vector<Operation> later;
    if (s.version() < Version::V2_1) {
        later = {Operation::Ping,
                 Operation::Process,
                 Operation::QueryAsynchronousRequests,
                 Operation::SetConstraints,
                 Operation::GetConstraints,
                 Operation::SetDefaults};
    }
    if (s.version() < Version::V3_0) {
        later.insert(
            later.end(),
            {Operation::CreateCredential, Operation::CreateGroup, Operation::CreateUser,
             Operation::Deactivate, Operation::Decapsulate, Operation::Encapsulate,
             Operation::Obliterate});
    }
    expect_none_later(
        s, query(s, "Query", {QueryFunction::QueryOperations}).operations, later, "operations");
}

void query_objects(Session& s) {
    std::vector<ObjectType> later;
    if (s.version() < Version::V3_0) {
        later = {
            ObjectType::User,
            ObjectType::Group,
            ObjectType::PasswordCredential,
            ObjectType::DeviceCredential,
            ObjectType::OneTimePasswordCredential,
            ObjectType::HashedPasswordCredential};
    }
    expect_none_later(
        s, query(s, "Query", {QueryFunction::QueryObjects}).object_types, later, "object types");
}

/// The standard way, the library refuses an answer with an attribute the
/// version does not have, or has otherwise; the flexible way, it keeps
/// those apart and the check says which they are.
void every_attribute(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    const GetAttributesResponse answer =
        s.go("Get Attributes", GetAttributesRequest{.unique_identifier = Id::of(id)});
    if (!answer.info.unread_attributes.empty()) {
        std::vector<std::string> unread;
        for (const Item& attribute : answer.info.unread_attributes) {
            unread.push_back(to_string(attribute.tag()));
        }
        s.note("could not be read: " + kit::join(unread));
    }
    const std::size_t read = answer.attributes.items().size();
    s.note(std::format("{} attributes read", read));
    ensure(read > 0, "Get Attributes returns no attribute");
}

void links_of_a_pair(Session& s) {
    const kit::Pair pair = kit::create_key_pair(
        s,
        {.algorithm = CryptographicAlgorithm::RSA,
         .bits = 2048,
         .private_usage = SIGN,
         .public_usage = VERIFY});
    expect_link(s, pair.private_id, LinkType::PublicKeyLink, pair.public_id);
    expect_link(s, pair.public_id, LinkType::PrivateKeyLink, pair.private_id);
}

/// Create Group, with a name.
std::string create_group(Session& s) {
    const std::string id =
        s.go("Create Group", CreateGroupRequest{.attributes = Attributes{}.name(s.name())})
            .unique_identifier.text;
    s.track_system(id);
    return id;
}

void objects_of_a_group(Session& s) {
    const Item group = s.version() >= Version::V3_0
        ? Item::reference(Tag::GroupLink, create_group(s))
        : Item::text(Tag::ObjectGroup, s.name());
    const std::string first = create_aes(s, 256, {}, group);
    const std::string second = create_aes(s, 256, {}, group);
    const std::string outside = kit::create_aes(s, 256, kit::cipher_usage);
    const std::vector<Id> found = locate(s, Attributes{}.add_item(group)).unique_identifiers;
    const auto finds = [&](const std::string& id) {
        return std::ranges::count(found, id, &Id::text) > 0;
    };
    ensure(found.size() == 2 && finds(first) && finds(second) && !finds(outside), [&] {
        return std::format("Locate (the group) found {} objects, not the 2 in it", found.size());
    });
}

void get_by_name(Session& s) {
    since(s, Version::V3_0, "Name Reference");
    const std::string name = s.name();
    const std::string id = create_aes(s, 256, name);
    const GetResponse got = s.go("Get", GetRequest{.unique_identifier = Id::by_name(name)});
    const std::string returned = got.unique_identifier.text;
    ensure(id == returned, [&] {
        return std::format("Get returned {} for the Name of {}", returned, id);
    });
}

void every_version(Session& s) {
    s.check(
        AREA, "Query Operations: only operations of the version", "the answer in this version",
        "Query (Query Operations)", query_operations);
    s.check(
        AREA, "Query Objects: only object types of the version", "the answer in this version",
        "Query (Query Objects)", query_objects);
    s.check(
        AREA, "Get Attributes: every attribute as the version defines it",
        "all those of a symmetric key",
        "Create (AES-256); Get Attributes with no Attribute Reference", every_attribute);
    s.check(
        AREA, "Links: Link (2.0, 2.1), an attribute for each type (3.0)",
        "between the keys of a pair",
        "Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other)",
        links_of_a_pair);
    s.check(
        AREA, "Groups: Object Group (2.0, 2.1), Group Link (3.0)",
        "Locate finds the objects of a group",
        "Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the "
        "group)",
        objects_of_a_group);
    s.check(
        AREA, "Unique Identifier: a Name Reference (3.0)", "Get of an object by its Name",
        "Create (AES-256, Name); Get (Unique Identifier: a Name Reference)", get_by_name);
}

// ---- Since KMIP 2.1

/// Create with the Asynchronous Indicator Mandatory.
Pending pending_create(Session& s) {
    const std::string name = s.name();
    const auto attributes = Attributes{}
                                .cryptographic_algorithm(CryptographicAlgorithm::AES)
                                .cryptographic_length(256)
                                .name(name)
                                .usage(kit::cipher_usage);
    const auto request =
        CreateRequest{.object_type = ObjectType::SymmetricKey, .attributes = attributes};
    Client& client = s.client();
    CreateResponse created;
    try {
        created =
            client.send(request, CallOptions{.asynchronous = AsynchronousIndicator::Mandatory});
    } catch (const Error& e) {
        if (e.kind() == ErrorKind::Pending) {
            return Pending{name, e.correlation_value()};
        }
        throw s.failed("Create (asynchronous)", e);
    }
    s.track(created.unique_identifier);
    throw Fail::wrong(
        "the server performed the request synchronously, with no Asynchronous Correlation Value");
}

} // namespace

int finish(Session& s, const Pending& create) {
    int pending = 0;
    bool unfinished = false;
    std::optional<Fail> failure;
    std::optional<ObjectType> created_type;
    std::optional<std::string> created_id;
    for (;; pending++) {
        try {
            const PollResponse polled = s.client().send(
                PollRequest{.asynchronous_correlation_value = create.correlation});
            for (const Item& field : polled.fields) {
                if (field.tag() == Tag::ObjectType && field.as_enumeration()) {
                    created_type = static_cast<ObjectType>(*field.as_enumeration());
                } else if (field.tag() == Tag::UniqueIdentifier) {
                    created_id = field.as_text();
                }
            }
            if (!created_type || !created_id) {
                failure = Fail::unreadable(
                    "Poll",
                    "the response is not that of the Create: it has no Object Type or no Unique "
                    "Identifier");
            }
            break;
        } catch (const Error& e) {
            if (e.kind() != ErrorKind::Pending || pending >= 20) {
                unfinished = e.kind() == ErrorKind::Pending;
                failure = s.failed("Poll", e);
                break;
            }
        } catch (const Fail& f) {
            failure = f;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
    std::vector<Id> found;
    try {
        found = locate(s, Attributes{}.name(create.name)).unique_identifiers;
    } catch (const Fail& f) {
        unfinished = true;
        if (!failure) {
            failure = f;
        }
    }
    if (unfinished) {
        // The key may be there, or be made later: it is reported as left
        // behind, by its name.
        s.track_system(create.name);
    }
    for (const Id& id : found) {
        s.track(id);
    }
    if (failure) {
        throw Fail(*failure);
    }
    ensure(found.size() == 1, [&] {
        return std::format("Poll ended, and Locate finds {} keys with the Name", found.size());
    });
    ensure(created_type == ObjectType::SymmetricKey && created_id == found[0].text, [&] {
        return std::format(
            "Poll answers with the {} {}, and the key created is {}", to_string(*created_type),
            *created_id, found[0].text);
    });
    return pending;
}

namespace {

void pending_create_is_listed(Session& s) {
    since(s, Version::V2_1, "Query Asynchronous Requests");
    const Pending create = pending_create(s);
    const Item wanted = Item::structure(
        Tag::AsynchronousCorrelationValues,
        {Item::bytes(Tag::AsynchronousCorrelationValue, create.correlation)});
    QueryAsynchronousRequestsResponse listed;
    std::optional<Fail> failure;
    try {
        listed = s.go(
            "Query Asynchronous Requests",
            QueryAsynchronousRequestsRequest{.asynchronous_correlation_values = wanted});
    } catch (const Fail& f) {
        failure = f;
    }
    // Whatever the answer, the key must not be left behind.
    finish(s, create);
    if (failure) {
        throw Fail(*failure);
    }
    const std::vector<Item>& requests = listed.asynchronous_requests;
    Item found;
    for (const Item& request : requests) {
        if (found.empty() &&
            kit::same(
                kit::child_bytes(request, Tag::AsynchronousCorrelationValue), create.correlation)) {
            found = request;
        }
    }
    ensure(kit::child_enumeration<Operation>(found, Tag::Operation) == Operation::Create, [&] {
        return std::format(
            "{} requests are listed, none of them the pending Create", requests.size());
    });
}

void process_pending_create(Session& s) {
    since(s, Version::V2_1, "Process");
    const Pending create = pending_create(s);
    std::optional<Fail> failure;
    try {
        s.go("Process", ProcessRequest{.asynchronous_correlation_value = create.correlation});
    } catch (const Fail& f) {
        failure = f;
    }
    const auto pending = finish(s, create);
    if (failure) {
        throw Fail(*failure);
    }
    ensure(pending == 0, "Poll answers Operation Pending after Process");
}

/// Whether the Defaults Information has the Cryptographic Length 256 for symmetric keys.
bool has_default_length(const Item& information) {
    for (std::size_t i = 0; i < information.count(); i++) {
        const Item& defaults = information.at(i);
        const Item& attributes = kit::child(defaults, Tag::Attributes);
        const Item& types = kit::child(defaults, Tag::ObjectTypes);
        const auto is_symmetric = [](const Item& type) {
            return type.as_enumeration() == to_raw(ObjectType::SymmetricKey);
        };
        bool symmetric = is_symmetric(kit::child(defaults, Tag::ObjectType));
        for (std::size_t j = 0; j < types.count(); j++) {
            symmetric = symmetric || is_symmetric(types.at(j));
        }
        if (symmetric && kit::child(attributes, Tag::CryptographicLength).as_integer() == 256) {
            return true;
        }
    }
    return false;
}

void defaults_are_returned(Session& s) {
    std::optional<QueryResponse> answer;
    keeping(s, SETTING_DEFAULTS, [&] {
        s.go("Set Defaults", SetDefaultsRequest{.defaults_information = length_defaults()});
        answer = query(s, "Query", {QueryFunction::QueryDefaultsInformation});
    });
    ensure(
        answer->defaults_information && has_default_length(*answer->defaults_information),
        "Query Defaults Information does not return the default that was set");
}

void rotate_latest_of_the_replaced(Session& s) {
    since(s, Version::V2_1, "Rotate Latest");
    const std::string id = kit::active_aes(s, 256, kit::cipher_usage);
    const std::string replacement = re_key(s, id);
    const Item found = kit::attribute(s, id, Tag::RotateLatest);
    s.note(
        !found.empty() ? "the replaced key has the attribute"
                       : "the replaced key has no Rotate Latest");
    ensure(found.as_boolean() != true, "Rotate Latest is true on a key that has a replacement");
    // A server without the attribute does not say which is the latest.
    ensure(
        kit::attribute(s, replacement, Tag::RotateLatest).as_boolean() == true,
        "Rotate Latest is not true on the replacement either");
}

void since_2_1(Session& s) {
    s.check(
        AREA_OPERATION, "Query Asynchronous Requests", "a pending Create is listed",
        "Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous "
        "Correlation Value); Poll, whose answer must be that of the Create",
        pending_create_is_listed);
    s.check(
        AREA_OPERATION, "Process", "a pending Create",
        "Create (Asynchronous Indicator Mandatory); Process; Poll, whose answer must be that of "
        "the Create, and not Operation Pending",
        process_pending_create);
    s.check_if(
        AREA_OPERATION, "Set Defaults", "Query Defaults Information returns them",
        "Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, "
        "Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (those of "
        "before, or none); Query (Query Defaults Information)",
        OF_THE_SERVER,
        defaults_are_returned);
    s.check(
        AREA_ATTRIBUTE, "Rotate Latest", "not true on the key that was replaced",
        "Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of each key",
        rotate_latest_of_the_replaced);
}

// ---- KMIP 3.0: Deactivate, Obliterate

void query_credential_information(Session& s) {
    since(s, Version::V3_0, "Query Credential Information");
    query(s, "Query", {QueryFunction::QueryCredentialInformation});
}

void deactivate_active(Session& s) {
    since(s, Version::V3_0, "Deactivate");
    const std::string id = kit::active_aes(s, 256, kit::cipher_usage);
    s.go("Deactivate", DeactivateRequest{.unique_identifier = Id::of(id)});
    kit::expect_state(s, id, State::Deactivated);
}

void deactivation_reason(Session& s) {
    since(s, Version::V3_0, "Deactivation Reason");
    const std::string id = kit::active_aes(s, 256, kit::cipher_usage);
    const Item reason = Item::structure(
        Tag::DeactivationReason,
        {Item::enumeration(Tag::DeactivationReasonCode, DeactivationReasonCode::UsageLimit),
         Item::text(Tag::DeactivationMessage, "kmipkit interoperability test")});
    s.go(
        "Deactivate",
        DeactivateRequest{.unique_identifier = Id::of(id), .deactivation_reason = reason});
    const Item found = kit::attribute(s, id, Tag::DeactivationReason);
    ensure(
        kit::child_enumeration<DeactivationReasonCode>(found, Tag::DeactivationReasonCode) ==
            DeactivationReasonCode::UsageLimit,
        "Get Attributes does not return the Deactivation Reason that was given");
}

void obliterate_pre_active(Session& s) {
    since(s, Version::V3_0, "Obliterate");
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    s.go("Obliterate", ObliterateRequest{.unique_identifier = Id::of(id)});
    std::optional<std::string> refused;
    try {
        kit::attribute(s, id, Tag::State);
    } catch (const Fail& f) {
        refused = f.refusal();
    }
    if (!refused) {
        throw Fail::wrong("Get Attributes still answers for the object after Obliterate");
    }
    const std::string& reason = *refused;
    s.note("Get Attributes after Obliterate: " + reason);
    ensure(
        reason == "Object Not Found" || reason == "Item Not Found",
        std::format("the object is refused with {}, not as one that is not there", reason));
}

void retirement(Session& s) {
    s.check(
        AREA_OPERATION, "Query", "Query Credential Information",
        "Query with Query Credential Information", query_credential_information);
    s.check(
        AREA_OPERATION, "Deactivate", "an Active key",
        "Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State)",
        deactivate_active);
    s.check(
        AREA_ATTRIBUTE, "Deactivation Reason", "set by the server: the one Deactivate gave",
        "Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes "
        "(Deactivation Reason)",
        deactivation_reason);
    s.check(
        AREA_OPERATION, "Obliterate", "a Pre-Active key",
        "Create; Obliterate; Get Attributes (State), which must not find the object",
        obliterate_pre_active);
}

// ---- KMIP 3.0: credentials, users, groups

Item password_credential(const std::string& password) {
    return Item::structure(Tag::PasswordCredential, {Item::text(Tag::Password, password)});
}

std::string create_credential(Session& s, CredentialType credential_type, const Item& credential) {
    const std::string id =
        s.go("Create Credential",
             CreateCredentialRequest{.credential_type = credential_type, .credential = credential})
            .unique_identifier.text;
    s.track_system(id);
    return id;
}

/// Create Credential: a password nobody else has, of no use after the check.
std::string create_password(Session& s) {
    return create_credential(s, CredentialType::Password, password_credential(s.name()));
}

/// Create User, with a name and this credential.
std::string create_user(Session& s, const std::string& credential) {
    const auto attributes =
        Attributes{}.name(s.name()).add_item(Item::reference(Tag::CredentialLink, credential));
    const std::string id =
        s.go("Create User", CreateUserRequest{.attributes = attributes}).unique_identifier.text;
    s.track_system(id);
    return id;
}

/// Whether the attribute is there and has this enumeration value.
template <typename Enum>
bool is_value(const Item& attribute, Enum expected) {
    return attribute.as_enumeration() == to_raw(expected);
}

/// Whether the attribute is there and is a link to this object.
bool links_to(const Item& attribute, const std::string& id) {
    return attribute.as_text() == id;
}

/// Fails unless the Object Type of `id` is `expected`.
void expect_type(Session& s, const std::string& id, ObjectType expected) {
    const Item found = kit::attribute(s, id, Tag::ObjectType);
    ensure(
        is_value(found, expected), [&] { return "the Object Type is not " + to_string(expected); });
}

/// A credential Create Credential makes: `row` is its object type in the report.
struct Credential {
    std::string row;
    std::string variant;
    CredentialType credential_type;
    ObjectType object_type;
    Item (*item)();
};

const std::vector<Credential> CREDENTIALS = {
    {"Password Credential", "a password", CredentialType::Password, ObjectType::PasswordCredential,
     [] { return password_credential("kmipkit-interop-password"); }},
    {"Device Credential", "a device", CredentialType::Device, ObjectType::DeviceCredential,
     [] {
         return Item::structure(
             Tag::DeviceCredential,
             {Item::text(Tag::DeviceSerialNumber, "kmipkit-interop-serial"),
              Item::text(Tag::DeviceIdentifier, "kmipkit-interop-device"),
              Item::text(Tag::NetworkIdentifier, "kmipkit-interop-network"),
              Item::text(Tag::MachineIdentifier, "kmipkit-interop-machine"),
              Item::text(Tag::MediaIdentifier, "kmipkit-interop-media")});
     }},
    {"One Time Password Credential", "a one time password (TOTP)", CredentialType::OneTimePassword,
     ObjectType::OneTimePasswordCredential,
     [] {
         return Item::structure(
             Tag::OTPCredential,
             {Item::enumeration(Tag::OTPAlgorithm, OTPAlgorithm::TOTP),
              Item::enumeration(Tag::OTPDigest, CryptographicAlgorithm::HMACSHA1),
              Item::text(Tag::OTPSerial, "kmipkit-interop-otp"),
              Item::bytes(Tag::OTPSeed, kit::bytes(40, 20)), Item::interval(Tag::OTPInterval, 30),
              Item::integer(Tag::OTPDigits, 6)});
     }},
    {"Hashed Password Credential", "a hashed password", CredentialType::HashedPassword,
     ObjectType::HashedPasswordCredential, [] {
         return Item::structure(
             Tag::HashedPasswordCredential,
             {Item::enumeration(Tag::HashingAlgorithm, HashingAlgorithm::SHA256),
              Item::bytes(Tag::HashedUsernamePassword, kit::bytes(41, 32)),
              Item::bytes(Tag::HashedPasswordUsername, kit::bytes(42, 32))});
     }}};

void certificate_credential(Session& s) {
    since(s, Version::V3_0, "Create Credential");
    const std::string id = create_credential(
        s, CredentialType::Certificate,
        certificate_object(local(s, local_certificate, local_rsa(), "kmipkit-interop-user")));
    expect_type(s, id, ObjectType::Certificate);
}

void credentials(Session& s) {
    for (const Credential& credential : CREDENTIALS) {
        s.check(
            AREA_OPERATION, "Create Credential", credential.variant,
            std::format("Create Credential ({}); Get Attributes (Object Type)", credential.row),
            [&](Session& x) {
                since(x, Version::V3_0, "Create Credential");
                const std::string id =
                    create_credential(x, credential.credential_type, credential.item());
                expect_type(x, id, credential.object_type);
            });
        s.also(AREA_OBJECT_TYPE, credential.row);
    }
    s.check(
        AREA_OPERATION, "Create Credential", "a certificate",
        "Create Credential (Certificate: X.509); Get Attributes (Object Type)",
        certificate_credential);
}

void user_with_password(Session& s) {
    since(s, Version::V3_0, "Create User");
    const std::string credential = create_password(s);
    const std::string user = create_user(s, credential);
    expect_type(s, user, ObjectType::User);
}

void credential_link(Session& s) {
    since(s, Version::V3_0, "Credential Link");
    const std::string credential = create_password(s);
    const std::string user = create_user(s, credential);
    const Item found = kit::attribute(s, user, Tag::CredentialLink);
    ensure(
        links_to(found, credential), "Get Attributes does not return the link to the credential");
}

void group_with_name(Session& s) {
    since(s, Version::V3_0, "Create Group");
    expect_type(s, create_group(s), ObjectType::Group);
}

void group_link(Session& s) {
    since(s, Version::V3_0, "Group Link");
    const std::string group = create_group(s);
    const std::string key = create_aes(s, 256, {}, Item::reference(Tag::GroupLink, group));
    const Item found = kit::attribute(s, key, Tag::GroupLink);
    ensure(links_to(found, group), "Get Attributes does not return the link to the group");
}

void users_and_groups(Session& s) {
    s.check(
        AREA_OPERATION, "Create User", "with a password",
        "Create Credential (Password Credential); Create User (Name, Credential Link); Get "
        "Attributes (Object Type)",
        user_with_password);
    s.also(AREA_OBJECT_TYPE, "User");
    s.check(
        AREA_ATTRIBUTE, "Credential Link", "set by the client when a user is created",
        "Create Credential (Password Credential); Create User (Name, Credential Link); Get "
        "Attributes (Credential Link)",
        credential_link);
    s.check(
        AREA_OPERATION, "Create Group", "with a Name",
        "Create Group (Name); Get Attributes (Object Type)", group_with_name);
    s.also(AREA_OBJECT_TYPE, "Group");
    s.check(
        AREA_ATTRIBUTE, "Group Link", "set by the client when a key is created",
        "Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link)",
        group_link);
}

// ---- KMIP 3.0: attributes

/// Fails unless the counter `tag` of `id` is `expected`.
void expect_count(Session& s, const std::string& id, Tag tag, std::int64_t expected) {
    const Item found = kit::attribute(s, id, tag);
    if (!found.as_long_integer()) {
        throw Fail::wrong("Get Attributes does not return the attribute, which a key always has");
    }
    const std::int64_t count = *found.as_long_integer();
    ensure(count == expected, [&] {
        return std::format("the count is {}, expected {}", count, expected);
    });
}

Item pkcs1() {
    return kit::padded(
        CryptographicAlgorithm::RSA, PaddingMethod::PKCS1V1_5, HashingAlgorithm::SHA256);
}

kit::Pair rsa_pair(Session& s) {
    return kit::key_pair(
        s,
        {.algorithm = CryptographicAlgorithm::RSA,
         .bits = 2048,
         .private_usage = SIGN,
         .public_usage = VERIFY});
}

/// Sign: the signature.
Bytes sign(Session& s, const std::string& id, const Bytes& data, const Item& parameters) {
    const auto signature = s.go("Sign",
                                SignRequest{
                                    .unique_identifier = Id::of(id),
                                    .cryptographic_parameters = parameters,
                                    .data = OperationData::of(data)})
                               .signature_data;
    if (!signature) {
        throw Fail::wrong("no Signature Data");
    }
    return *signature;
}

void object_class(Session& s) {
    since(s, Version::V3_0, "Object Class");
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    ensure(
        is_value(kit::attribute(s, id, Tag::ObjectClass), ObjectClass::User),
        "the Object Class is not User");
}

void encrypt_counter(Session& s) {
    since(s, Version::V3_0, "Encrypt Counter");
    const std::string id = kit::active_aes(s, 256, kit::cipher_usage);
    expect_count(s, id, Tag::EncryptCounter, 0);
    for (const int nonce : {46, 47}) {
        s.go(
            "Encrypt",
            EncryptRequest{
                .unique_identifier = Id::of(id),
                .cryptographic_parameters = gcm(),
                .data = OperationData::of(kit::bytes(43, 16)),
                .iv_counter_nonce = kit::bytes(nonce, 12)});
        expect_count(s, id, Tag::EncryptCounter, nonce - 45);
    }
}

void decrypt_counter(Session& s) {
    since(s, Version::V3_0, "Decrypt Counter");
    expect_count(s, kit::create_aes(s, 256, kit::cipher_usage), Tag::DecryptCounter, 0);
}

void sign_counter(Session& s) {
    since(s, Version::V3_0, "Sign Counter");
    const std::string private_id = rsa_pair(s).private_id;
    expect_count(s, private_id, Tag::SignCounter, 0);
    s.go(
        "Sign",
        SignRequest{
            .unique_identifier = Id::of(private_id),
            .cryptographic_parameters = pkcs1(),
            .data = OperationData::of(kit::bytes(44, 32))});
    expect_count(s, private_id, Tag::SignCounter, 1);
}

void signature_verify_counter(Session& s) {
    since(s, Version::V3_0, "Signature Verify Counter");
    const kit::Pair pair = rsa_pair(s);
    const auto data = kit::bytes(44, 32);
    const auto signature = sign(s, pair.private_id, data, pkcs1());
    expect_count(s, pair.public_id, Tag::SignatureVerifyCounter, 0);
    const auto indicator = s.go("Signature Verify",
                                SignatureVerifyRequest{
                                    .unique_identifier = Id::of(pair.public_id),
                                    .cryptographic_parameters = pkcs1(),
                                    .data = OperationData::of(data),
                                    .signature_data = signature})
                               .validity_indicator;
    ensure(indicator == ValidityIndicator::Valid, [&] {
        return "the signature is " + maybe_enum(indicator);
    });
    expect_count(s, pair.public_id, Tag::SignatureVerifyCounter, 1);
}

void certify_counter(Session& s) {
    since(s, Version::V3_0, "Certify Counter");
    // KMIP 3.0, 4.13.1: of a Public Key or a Certificate Request.
    const kit::Pair pair = kit::create_key_pair(
        s,
        {.algorithm = CryptographicAlgorithm::RSA,
         .bits = 2048,
         .private_usage = SIGN,
         .public_usage = VERIFY});
    expect_count(s, pair.public_id, Tag::CertifyCounter, 0);
}

void nist_security_category(Session& s) {
    since(s, Version::V3_0, "NIST Security Category");
    // The client says it: KMIP 3.0, 4.39 lets a server that was not told have none.
    const CreateKeyPairResponse pair = s.go(
        "Create Key Pair",
        CreateKeyPairRequest{
            .common_attributes = Attributes{}.cryptographic_algorithm(CryptographicAlgorithm::MLDSA65),
            .private_key_attributes =
                Attributes{}.name(s.name()).usage(SIGN).nist_security_category(3),
            .public_key_attributes = Attributes{}.name(s.name()).usage(VERIFY)});
    s.track(pair.public_key_unique_identifier);
    s.track(pair.private_key_unique_identifier);
    const Item found =
        kit::attribute(s, pair.private_key_unique_identifier.text, Tag::NISTSecurityCategory);
    ensure(found.as_integer() == 3, [&] {
        return std::format("Get Attributes returns {}, not the category 3", maybe_line(found));
    });
}

void attributes(Session& s) {
    s.check(
        AREA_ATTRIBUTE, "Object Class", "User, for a key created without it",
        "Create (AES-256); Get Attributes (Object Class)", object_class);
    s.check(
        AREA_ATTRIBUTE, "Encrypt Counter", "goes up with each Encrypt",
        "Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get "
        "Attributes (Encrypt Counter) before and after each: 0, 1, 2",
        encrypt_counter);
    s.check(
        AREA_ATTRIBUTE, "Decrypt Counter", "0 for a key never used",
        "Create (AES-256); Get Attributes (Decrypt Counter)", decrypt_counter);
    s.check(
        AREA_ATTRIBUTE, "Sign Counter", "goes up with each Sign",
        "Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter) before and "
        "after: 0, 1",
        sign_counter);
    s.check(
        AREA_ATTRIBUTE, "Signature Verify Counter", "goes up with each Signature Verify",
        "Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once (Valid); Get Attributes "
        "(Signature Verify Counter) before and after: 0, 1",
        signature_verify_counter);
    s.check(
        AREA_ATTRIBUTE, "Certify Counter", "0 for a key never used",
        "Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the public key",
        certify_counter);
    s.check(
        AREA_ATTRIBUTE, "NIST Security Category", "3, for ML-DSA-65",
        "Create Key Pair (ML-DSA-65, NIST Security Category 3 for the private key); Get Attributes "
        "(NIST Security Category) of the private key",
        nist_security_category);
}

// ---- KMIP 3.0: key encapsulation and post-quantum keys

/// A way of encapsulating a key: `bits` 0 leaves Cryptographic Length out.
struct Mechanism {
    std::string variant;
    CryptographicAlgorithm algorithm;
    std::int32_t bits;
    KEMAlgorithm kem;
    /// The bytes sent to the peer: FIPS 203, table 3, and the RSA modulus (SP 800-56B, 7.2.1.2).
    std::size_t length;
};

const std::vector<Mechanism> MECHANISMS = {
    {"ML-KEM-768", CryptographicAlgorithm::MLKEM768, 0, KEMAlgorithm::MLKEM, 1088},
    {"RSA-2048, RSASVE", CryptographicAlgorithm::RSA, 2048, KEMAlgorithm::RSASVE, 256}};

/// Create Key Pair and Activate, for key encapsulation.
kit::Pair kem_pair(Session& s, CryptographicAlgorithm algorithm, std::int32_t bits) {
    return kit::key_pair(
        s,
        {.algorithm = algorithm,
         .bits = bits,
         .private_usage = kem_private_usage,
         .public_usage = kem_public_usage});
}

Item kem_parameters(KEMAlgorithm kem) {
    return CryptographicParameters{.kem_algorithm = kit::given(kem)}.to_item();
}

/// The new secret Encapsulate made and what is sent to the peer.
struct Encapsulated {
    std::string secret;
    Bytes data;
};

/// Encapsulate, with the public key `id`.
Encapsulated encapsulate(Session& s, const std::string& id, KEMAlgorithm kem) {
    const EncapsulateResponse answer = s.go(
        "Encapsulate",
        EncapsulateRequest{
            .unique_identifier = Id::of(id), .cryptographic_parameters = kem_parameters(kem)});
    s.track(answer.unique_identifier);
    return Encapsulated{
        answer.unique_identifier.text, Bytes(answer.data.span().begin(), answer.data.span().end())};
}

/// The secret an encapsulation made: 32 bytes for ML-KEM (FIPS 203); what RSASVE gives, KMIP does
/// not say how long.
Bytes shared_secret(Session& s, const std::string& id, KEMAlgorithm kem) {
    Bytes secret = kit::get_bytes_of(s, id, ObjectType::SecretData);
    ensure(kem == KEMAlgorithm::MLKEM ? secret.size() == 32 : !secret.empty(), [&] {
        return std::format("a secret of {} bytes", secret.size());
    });
    return secret;
}

void encapsulate_new(Session& s, const Mechanism& how) {
    since(s, Version::V3_0, "Encapsulate");
    const kit::Pair pair = kem_pair(s, how.algorithm, how.bits);
    const Encapsulated made = encapsulate(s, pair.public_id, how.kem);
    s.note(std::format("{} bytes encapsulated", made.data.size()));
    ensure(made.data.size() == how.length, [&] {
        return std::format("{} bytes of Data, expected {}", made.data.size(), how.length);
    });
    shared_secret(s, made.secret, how.kem);
}

/// Encapsulate and Decapsulate with the keys of a pair: the same secret.
void decapsulates(Session& s, const kit::Pair& pair, KEMAlgorithm kem) {
    const Encapsulated made = encapsulate(s, pair.public_id, kem);
    const std::string received = s.go("Decapsulate",
                                      DecapsulateRequest{
                                          .unique_identifier = Id::of(pair.private_id),
                                          .cryptographic_parameters = kem_parameters(kem),
                                          .data = Secret(made.data)})
                                     .unique_identifier.text;
    s.track(received);
    ensure(made.secret != received, "Decapsulate answers with the object Encapsulate made");
    const Bytes sent = shared_secret(s, made.secret, kem);
    ensure(
        kit::same(sent, shared_secret(s, received, kem)),
        "Decapsulate recovers another secret than Encapsulate made");
}

void decapsulate_same(Session& s, const Mechanism& how) {
    since(s, Version::V3_0, "Decapsulate");
    decapsulates(s, kem_pair(s, how.algorithm, how.bits), how.kem);
}

// ---- The keys of a post-quantum pair in the formats of KMIP 3.0: as the server gives those it
// ---- made, and one it is given.

struct PostQuantumFormat {
    const char* family;
    const char* name;
    CryptographicAlgorithm algorithm;
    /// How long FIPS 203 or 204 says that the seed is.
    std::size_t seed;
    bool is_private;
    KeyFormatType format;
    const char* title;

    [[nodiscard]] bool kem() const { return algorithm == CryptographicAlgorithm::MLKEM768; }
};

/// A key pair that everybody has, for Register (verifications/post-quantum/README.md).
struct Known {
    CryptographicAlgorithm algorithm;
    /// PKCS#8, with the seed and the key.
    Bytes private_key;
    /// SubjectPublicKeyInfo.
    Bytes public_key;
    std::size_t seed_length;

    [[nodiscard]] std::span<const std::uint8_t> seed() const {
        return std::span(private_key).subspan(30, seed_length);
    }
    [[nodiscard]] std::span<const std::uint8_t> key() const {
        return std::span(private_key).subspan(30 + seed_length + 4);
    }
    /// The public key without the 22 bytes of a SubjectPublicKeyInfo that go before it.
    [[nodiscard]] std::span<const std::uint8_t> raw_public() const {
        return std::span(public_key).subspan(22);
    }
};

Bytes known_file(const std::string& name) {
    std::size_t length = 0;
    const std::unique_ptr<std::uint8_t, void (*)(void*)> bytes(
        read_file((VERIFY_POST_QUANTUM + name).c_str(), &length), &std::free);
    return Bytes(bytes.get(), bytes.get() + length);
}

const Known& known_of(const PostQuantumFormat& of) {
    static const Known kem = {
        CryptographicAlgorithm::MLKEM768, known_file("ml-kem-768.key.der"),
        known_file("ml-kem-768.pub.der"), 64};
    static const Known dsa = {
        CryptographicAlgorithm::MLDSA65, known_file("ml-dsa-65.key.der"),
        known_file("ml-dsa-65.pub.der"), 32};
    return of.kem() ? kem : dsa;
}

/// Registers one key of a known pair, for what it is for.
std::string
register_known(Session& s, const Known& known, KeyFormatType format, bool is_private) {
    const bool kem = known.algorithm == CryptographicAlgorithm::MLKEM768;
    const CryptographicUsageMask usage =
        is_private ? (kem ? kem_private_usage : SIGN) : (kem ? kem_public_usage : VERIFY);
    // The sizes of FIPS 203 and 204, in bits.
    const auto bits = static_cast<std::int32_t>(
        8 * (is_private ? known.key().size() : known.raw_public().size()));
    // KMIP 3.0, 3.4: with both the Seed and the Key, more servers take it.
    const Item block = format == KeyFormatType::SeedPrivateKey
        ? kit::transparent_block(
              format,
              Item::structure(
                  Tag::KeyMaterial,
                  {Item::bytes(Tag::Seed, known.seed()), Item::bytes(Tag::Key, known.key())}),
              known.algorithm, bits)
        : kit::key_block(
              format,
              is_private                         ? std::span<const std::uint8_t>(known.private_key)
                  : format == KeyFormatType::Raw ? known.raw_public()
                                                 : std::span<const std::uint8_t>(known.public_key),
              known.algorithm, bits);
    return kit::register_object(
        s, Item::structure(is_private ? Tag::PrivateKey : Tag::PublicKey, {block}),
        kit::key_attributes(known.algorithm, bits, usage));
}

/// Whether what came back is this key: a server may write it in another of the ways its format has,
/// with the seed, the key or both.
bool is_known(const Known& known, const Item& block, bool is_private) {
    const Item& material = kit::key_material(block);
    if (material.type() == ItemType::Structure) {
        const auto seed = kit::child_bytes(material, Tag::Seed);
        const auto key = kit::child_bytes(material, Tag::Key);
        return (!seed || kit::same(*seed, known.seed())) && (!key || kit::same(*key, known.key()));
    }
    const Bytes der = kit::block_bytes(block);
    const auto has = [&](std::span<const std::uint8_t> part) {
        return !std::ranges::search(der, part).empty();
    };
    return is_private ? has(known.seed()) || has(known.key()) : kit::same(der, known.public_key);
}

/// Uses a registered private key of a known pair with its public key, which is registered apart:
/// only the right one fits.
void use_known(Session& s, const Known& known, const std::string& private_id) {
    std::string public_id;
    try {
        public_id = register_known(s, known, KeyFormatType::X509, false);
    } catch (const Fail& fail) {
        if (!fail.was_refused()) {
            throw;
        }
        public_id = register_known(s, known, KeyFormatType::Raw, false);
    }
    kit::activate(s, private_id);
    kit::activate(s, public_id);
    const kit::Pair pair{private_id, public_id};
    if (known.algorithm == CryptographicAlgorithm::MLKEM768) {
        decapsulates(s, pair, KEMAlgorithm::MLKEM);
    } else {
        server_signature(s, pair, {}, false);
    }
}

void expect_format(const Item& block, KeyFormatType expected) {
    const auto format = kit::child_enumeration<KeyFormatType>(block, Tag::KeyFormatType);
    ensure(format == expected, [&] { return "the key came as " + to_string(format); });
}

/// Fails unless a key block has a key of this kind: the Seed or the Key of a Seed Private Key, a
/// PrivateKeyInfo of the algorithm, or its SubjectPublicKeyInfo.
void is_that_key(const Item& block, const PostQuantumFormat& of) {
    if (of.format == KeyFormatType::SeedPrivateKey) {
        const Item& material = kit::key_material(block);
        const auto seed = kit::child_bytes(material, Tag::Seed);
        const auto key = kit::child_bytes(material, Tag::Key);
        ensure(seed ? seed->size() == of.seed : key && !key->empty(),
               "the Seed Private Key has neither a Seed as long as the standard says nor a Key");
        return;
    }
    const Spki& spki =
        of.kem() ? ml_kem_768_spki() : ml_dsa_65_spki();
    const Bytes der = kit::block_bytes(block);
    const std::span<const std::uint8_t> start(spki.start);
    if (!of.is_private) {
        ensure(der.size() == start.size() + spki.key_bytes &&
                   kit::same(std::span(der).first(start.size()), start),
               "it is not a SubjectPublicKeyInfo of the algorithm");
        return;
    }
    // SEQUENCE, its length, the version, and the same AlgorithmIdentifier as in the public key.
    const auto algorithm = start.subspan(4, 13);
    bool found = false;
    for (std::size_t at = 0; at < 16 && at + algorithm.size() <= der.size(); at++) {
        found = found || kit::same(std::span(der).subspan(at, algorithm.size()), algorithm);
    }
    ensure(found && der.front() == 0x30, "it is not a PrivateKeyInfo of the algorithm");
}

void post_quantum_generated(Session& s, const PostQuantumFormat& of) {
    since(s, Version::V3_0, of.name);
    const kit::Pair pair = of.kem()
        ? kem_pair(s, of.algorithm, 0)
        : kit::key_pair(
              s, {.algorithm = of.algorithm, .private_usage = SIGN, .public_usage = VERIFY});
    const Item block =
        kit::get_block(s, of.is_private ? pair.private_id : pair.public_id, of.format);
    expect_format(block, of.format);
    is_that_key(block, of);
}

void post_quantum_registered(Session& s, const PostQuantumFormat& of) {
    since(s, Version::V3_0, of.name);
    const Known& known = known_of(of);
    const std::string id = register_known(s, known, of.format, of.is_private);
    Item block;
    try {
        block = kit::get_block(s, id, of.format);
    } catch (const Fail& fail) {
        // What a server may do, and says nothing of the format: that it read the key is told by
        // using it.
        if (!of.is_private || !fail.was_refused() || fail.refusal() != "Not Extractable") {
            throw;
        }
        use_known(s, known, id);
        s.note("the key does not leave the server: proved by its use");
        return;
    }
    expect_format(block, of.format);
    ensure(is_known(known, block, of.is_private),
           "Get returned another key than the one registered");
}

void post_quantum_formats(Session& s) {
    const auto kem = CryptographicAlgorithm::MLKEM768;
    const auto dsa = CryptographicAlgorithm::MLDSA65;
    const auto seed = KeyFormatType::SeedPrivateKey;
    const PostQuantumFormat formats[] = {
        {"ML-KEM", "ML-KEM-768", kem, 64, true, seed, "Seed Private Key"},
        {"ML-KEM", "ML-KEM-768", kem, 64, true, KeyFormatType::PKCS8, "PKCS#8"},
        {"ML-KEM", "ML-KEM-768", kem, 64, false, KeyFormatType::X509, "X.509"},
        {"ML-DSA", "ML-DSA-65", dsa, 32, true, seed, "Seed Private Key"},
        {"ML-DSA", "ML-DSA-65", dsa, 32, true, KeyFormatType::PKCS8, "PKCS#8"},
        {"ML-DSA", "ML-DSA-65", dsa, 32, false, KeyFormatType::X509, "X.509"}};
    for (const PostQuantumFormat& of : formats) {
        const std::string row =
            std::format("{} {} Key: {}", of.family, of.is_private ? "Private" : "Public", of.title);
        const char* half = of.is_private ? "private" : "public";
        s.check(
            AREA_KEY_FORMAT, row, "generated by the server",
            std::format(
                "Create Key Pair ({}); Get the {} key (Key Format Type: {})", of.name, half,
                of.title),
            [&](Session& x) { post_quantum_generated(x, of); });
        const std::string otherwise = !of.is_private ? ""
            : of.kem() ? "; if it does not leave the server, Encapsulate with its public key and "
                         "Decapsulate with it"
                       : "; if it does not leave the server, Sign with it and Signature Verify "
                         "with its public key";
        s.check(
            AREA_KEY_FORMAT, row, "registered",
            std::format(
                "Register (a {} key of {}, {}); Get (the same){}", half, of.name, of.title,
                otherwise),
            [&](Session& x) { post_quantum_registered(x, of); });
    }
}

Item with_context(const std::string& context) {
    return CryptographicParameters{
        .cryptographic_algorithm = CryptographicAlgorithm::MLDSA65,
        .context_string = kit::text_bytes(context)}
        .to_item();
}

void context_string(Session& s) {
    since(s, Version::V3_0, "Context String");
    const kit::Pair pair = kit::key_pair(
        s,
        {.algorithm = CryptographicAlgorithm::MLDSA65,
         .private_usage = SIGN,
         .public_usage = VERIFY});
    const auto data = kit::bytes(45, 32);
    const auto signature = sign(s, pair.private_id, data, with_context("kmipkit"));
    const auto verify = [&](const std::string& step, const std::string& context) {
        return s
            .go(step,
                SignatureVerifyRequest{
                    .unique_identifier = Id::of(pair.public_id),
                    .cryptographic_parameters = with_context(context),
                    .data = OperationData::of(data),
                    .signature_data = signature})
            .validity_indicator;
    };
    const auto same = verify("Signature Verify", "kmipkit");
    ensure(
        same == ValidityIndicator::Valid, [&] { return "the signature is " + maybe_enum(same); });
    const std::string what = "Signature Verify (another Context String)";
    expect_invalid(s, what, [&] { return verify(what, "another"); });
}

void encapsulation(Session& s) {
    for (const Mechanism& how : MECHANISMS) {
        s.check(
            AREA_OPERATION, "Encapsulate", how.variant,
            std::format(
                "Create Key Pair ({}); Activate; Encapsulate with the public key ({} bytes of "
                "Data); Get the new Secret Data",
                how.variant, how.length),
            [&](Session& x) { encapsulate_new(x, how); });
        s.check(
            AREA_OPERATION, "Decapsulate", how.variant,
            std::format(
                "Create Key Pair ({}); Activate; Encapsulate; Decapsulate with the private key; "
                "Get both Secret Data, which must be two objects with the same secret",
                how.variant),
            [&](Session& x) { decapsulate_same(x, how); });
    }
    post_quantum_formats(s);
    s.check(
        AREA_SIGNATURE, "ML-DSA-65", "with a Context String",
        "Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the "
        "same Context String (valid), then with another",
        context_string);
}

} // namespace

} // namespace kmipkit::verify

void checks_versions(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    every_version(s);
    since_2_1(s);
    retirement(s);
    credentials(s);
    users_and_groups(s);
    attributes(s);
    encapsulation(s);
}
