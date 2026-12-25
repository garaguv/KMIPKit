#include "detail/read.hpp"

#include <array>
#include <string_view>
#include <utility>

#include "detail/call.hpp"

namespace kmipkit::agility {

namespace {

/// Each value with the word the library's JSON has for it, if it is from there, and its name.
template <typename Value>
struct Word {
    Value value;
    std::string_view json;
    std::string_view name;
};

constexpr std::array kCapabilities{
    Word<Capability>{Capability::Yes, "yes", "YES"},
    Word<Capability>{Capability::No, "no", "NO"},
    Word<Capability>{Capability::Unknown, "unknown", "UNKNOWN"},
};

using Outcome = CheckOutcome::State;
constexpr std::array kOutcomes{
    Word<Outcome>{Outcome::Checked, "checked", "CHECKED"},
    Word<Outcome>{Outcome::NoConnections, "no connections", "NO_CONNECTIONS"},
    Word<Outcome>{Outcome::Invalid, "invalid", "INVALID"},
    Word<Outcome>{Outcome::Unsupported, "unsupported", "UNSUPPORTED"},
    Word<Outcome>{Outcome::NotConnected, "not connected", "NOT_CONNECTED"},
    Word<Outcome>{Outcome::NoAnswer, "no answer", "NO_ANSWER"},
    Word<Outcome>{Outcome::Failed, "failed", "FAILED"},
};

using Problem = RotationProblem::Kind;
constexpr std::array kProblems{
    Word<Problem>{Problem::NameNotMoved, "name not moved", "NAME_NOT_MOVED"},
    Word<Problem>{Problem::NotActive, "not active", "NOT_ACTIVE"},
    Word<Problem>{Problem::Dates, "dates", "DATES"},
    Word<Problem>{Problem::ReplacedNotActive, "replaced not active", "REPLACED_NOT_ACTIVE"},
    Word<Problem>{Problem::NotMarked, "not marked", "NOT_MARKED"},
    Word<Problem>{Problem::Unread, "unread", "UNREAD"},
    Word<Problem>{Problem::NotAsRecipe, "not as recipe", "NOT_AS_RECIPE"},
    Word<Problem>{Problem::NotLinked, "not linked", "NOT_LINKED"},
    Word<Problem>{Problem::OtherNames, "other names", "OTHER_NAMES"},
    Word<Problem>{Problem::NotAsReplaced, "not as replaced", "NOT_AS_REPLACED"},
};

using MadeUnder = InventoryKey::MadeUnder;
constexpr std::array kMadeUnder{
    Word<MadeUnder>{MadeUnder::InForce, "in force", "IN_FORCE"},
    Word<MadeUnder>{MadeUnder::Other, "other", "OTHER"},
    Word<MadeUnder>{MadeUnder::Unmarked, "unmarked", "UNMARKED"},
    Word<MadeUnder>{MadeUnder::Unknown, "unknown", "UNKNOWN"},
    // No word says it: the key of the JSON is not there.
    Word<MadeUnder>{MadeUnder::NotAsked, "", "NOT_ASKED"},
};

using Answer = RulesToday::Answer;
constexpr std::array kAnswers{
    Word<Answer>{Answer::Allowed, "allowed", "ALLOWED"},
    Word<Answer>{Answer::Refused, "refused", "REFUSED"},
};

template <typename Words, typename Value>
Value value_of(const Words& words, const detail::Json& json, Value otherwise) {
    const std::string& word = json.text();
    for (const auto& known : words) {
        if (known.json == word) {
            return known.value;
        }
    }
    return otherwise;
}

template <typename Words, typename Value>
std::string_view name_of(const Words& words, Value value, std::string_view otherwise) noexcept {
    for (const auto& known : words) {
        if (known.value == value) {
            return known.name;
        }
    }
    return otherwise;
}

} // namespace

std::string_view to_string(Capability can) noexcept {
    return name_of(kCapabilities, can, "UNKNOWN");
}

std::string_view to_string(CheckOutcome::State state) noexcept {
    return name_of(kOutcomes, state, "OTHER");
}

std::string_view to_string(RotationProblem::Kind kind) noexcept {
    return name_of(kProblems, kind, "OTHER");
}

std::string_view to_string(InventoryKey::MadeUnder made_under) noexcept {
    return name_of(kMadeUnder, made_under, "UNKNOWN");
}

std::string_view to_string(SignatureCheck::State state) noexcept {
    switch (state) {
    case SignatureCheck::State::Valid: return "VALID";
    case SignatureCheck::State::Invalid: return "INVALID";
    case SignatureCheck::State::Denied: return "DENIED";
    case SignatureCheck::State::Unknown: break;
    }
    return "UNKNOWN";
}

namespace detail {

namespace {

Created created_of(const Json& json) {
    return Created{json["unique_identifier"].text(), json["public_key"].optional_text()};
}

RulesToday today_of(const Json& json) {
    if (json.is_null()) {
        return RulesToday{Answer::NotAsked};
    }
    return RulesToday{
        value_of(kAnswers, json["rules"], Answer::Unknown), json["policy"].optional_text(),
        json["rule"].optional_text(), json["why"].optional_text()};
}

InventoryKey key_of(const Json& json) {
    InventoryKey key{};
    key.unique_identifier = json["unique_identifier"].text();
    key.object_type = static_cast<spec::ObjectType>(json["object_type"].number());
    for (const Json& name : json["names"].array()) {
        key.names.push_back(name.text());
    }
    key.state = json["state"].optional_number<spec::State>();
    key.algorithm = json["algorithm"].optional_number<spec::CryptographicAlgorithm>();
    key.length = json["length"].optional_number<std::int32_t>();
    const Json& made_under = json["made_under"];
    key.made_under = made_under.is_null()
        ? MadeUnder::NotAsked
        : value_of(kMadeUnder, made_under, MadeUnder::Unknown);
    if (const Json& policies = json["policies"]; !policies.is_null()) {
        for (const Json& policy : policies.array()) {
            key.policies.push_back(
                {policy["name"].text(), policy["version"].text(), policy["serial"].number()});
        }
    }
    key.recipe = json["recipe"].optional_text();
    key.today = today_of(json["today"]);
    if (const Json& due = json["due"]; !due.is_null()) {
        key.due = due.boolean();
    }
    key.error = json["error"].optional_text();
    if (const Json& safe = json["quantum_safe"]; !safe.is_null()) {
        key.quantum_safe = safe.boolean();
    }
    return key;
}

CheckOutcome outcome_of(const Json& json) {
    CheckOutcome outcome{};
    outcome.state = value_of(kOutcomes, json["state"], Outcome::Other);
    if (const Json& connections = json["connections"]; !connections.is_null()) {
        for (const Json& checked : connections.array()) {
            KmsCheck kms{};
            kms.name = checked["name"].text();
            kms.error = checked["error"].optional_text();
            if (!kms.error) {
                kms.report = report_of(checked);
            }
            outcome.connections.push_back(std::move(kms));
        }
    }
    outcome.why = json["why"].optional_text();
    return outcome;
}

} // namespace

SignatureCheck signature_check_of(std::uint32_t number, const char* why) {
    SignatureCheck check{};
    switch (number) {
    case KMIP_AGILITY_CHECK_VALID: check.state = SignatureCheck::State::Valid; break;
    case KMIP_AGILITY_CHECK_INVALID: check.state = SignatureCheck::State::Invalid; break;
    case KMIP_AGILITY_CHECK_DENIED: check.state = SignatureCheck::State::Denied; break;
    default: break;
    }
    check.why = text(why);
    return check;
}

std::vector<RotationProblem> problems_of(const Json& json) {
    std::vector<RotationProblem> problems;
    for (const Json& problem : json.array()) {
        problems.push_back(
            {value_of(kProblems, problem["kind"], Problem::Other), problem["message"].text()});
    }
    return problems;
}

Rotated rotated_of(const Json& json) {
    const Json& created = json["created"];
    const Json& replaced = json["replaced"];
    Rotated rotated{};
    rotated.created = created_of(created);
    rotated.state = created["state"].optional_number<spec::State>();
    rotated.public_state = created["public_state"].optional_number<spec::State>();
    rotated.replaced = created_of(replaced);
    rotated.replaced_state = replaced["state"].optional_number<spec::State>();
    rotated.replaced_public_state = replaced["public_state"].optional_number<spec::State>();
    rotated.problems = problems_of(json["problems"]);
    return rotated;
}

Inventory inventory_of(const Json& json) {
    Inventory inventory{};
    for (const Json& key : json["keys"].array()) {
        inventory.keys.push_back(key_of(key));
    }
    inventory.complete = json["complete"].boolean();
    return inventory;
}

KmsReport report_of(const Json& json) {
    KmsReport report{};
    report.vendor_identification = json["vendor"].optional_text();
    report.server_name = json["server"].optional_text();
    report.product_name = json["product"].optional_text();
    report.server_version = json["server_version"].optional_text();
    for (const Version known : {Version::V2_0, Version::V2_1, Version::V3_0}) {
        if (kmipkit::to_string(known) == json["kmip"].text()) {
            report.version = known;
        }
    }
    if (const Json& measured = json["measured"]; !measured.is_null()) {
        report.measured = MeasuredOn{measured["product"].text(), measured["version"].text()};
    }
    for (const Json& recipe : json["recipes"].array()) {
        report.recipes.push_back(
            {recipe["recipe"].text(), value_of(kCapabilities, recipe["can"], Capability::Unknown),
             recipe["why"].text()});
    }
    return report;
}

std::vector<CheckAnswer> answers_of(const Json& json) {
    std::vector<CheckAnswer> answers;
    for (const Json& said : json.array()) {
        CheckAnswer answer{};
        answer.cn = said["cn"].text();
        if (const Json& connection = said["connection"]; !connection.is_null()) {
            answer.connection = connection.number();
        }
        answer.outcome = outcome_of(said["outcome"]);
        answer.has_trouble = said["trouble"].boolean();
        answers.push_back(std::move(answer));
    }
    return answers;
}

std::vector<ClientReport> clients_of(const Json& json) {
    std::vector<ClientReport> clients;
    for (const Json& said : json.array()) {
        ClientReport client{};
        client.number = said["number"].number();
        client.identity = said["identity"].text();
        client.address = said["address"].optional_text();
        client.connected = said["connected"].boolean();
        client.listening = said["listening"].boolean();
        if (const Json& policies = said["policies"]; !policies.is_null()) {
            client.policies.emplace();
            for (const Json& name : policies.array()) {
                client.policies->push_back(name.text());
            }
        }
        for (const Json& sent : said["deliveries"].array()) {
            using Said = Delivery::Answer; // MSVC: `Answer` would hide another
            const std::string& answer = sent["answer"].text();
            client.deliveries.push_back({
                .policy = sent["policy"].text(),
                .object = sent["object"].text(),
                .answer = answer == "applied" ? Said::Applied
                    : answer == "refused"     ? Said::Refused
                    : answer == "failed"      ? Said::Failed
                    : answer == "kept"        ? Said::Kept
                                              : Said::Other,
                .why = sent["why"].optional_text(),
            });
        }
        clients.push_back(std::move(client));
    }
    return clients;
}

} // namespace detail

} // namespace kmipkit::agility
