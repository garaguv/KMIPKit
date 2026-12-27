// Roll out a stricter policy without breaking a running program: first in warn mode, where every
// request still goes out and what the policy would refuse is reported; then enforced; then
// replaced while the program runs, as a refresh from outside would. The server is named as for
// every example (common.hpp).

#include "common.hpp"

using namespace kmipkit;

// The stricter policy: symmetric keys of 256 bits only.
static const char* const strict = R"(format: 1
name: strict
rules:
  - rule: aes-256
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {at_least: 256}
    reason: 128-bit keys are being retired
)";

// What it is replaced with: 128 bits allowed again, and reported.
static const char* const relaxed = R"(format: 1
name: relaxed
rules:
  - rule: aes-128-reported
    operations: [Create]
    field: Cryptographic Length
    warn: 128
)";

// [report]
// What the policy found: on the thread that sends the request.
static void report(const agility::Finding& finding) {
    using Kind = agility::Finding::Kind;
    const char* what = finding.kind == Kind::Refused  ? "refused"
                       : finding.kind == Kind::Warned ? "warned"
                       : finding.kind == Kind::Filled ? "filled in"
                                                      : "found";
    std::cout << "policy " << finding.policy << ", rule " << finding.rule << ": " << what
              << (finding.enforced ? "" : " (would be, once enforced)") << ": " << finding.message
              << '\n';
}
// [/report]

// An AES key of 128 bits: what the stricter policy retires.
static Id short_key(Client& client) {
    return client.send(examples::symmetric_key(spec::CryptographicAlgorithm::AES, 128))
        .unique_identifier;
}

static int example(Client& client, agility::Guard& guard) {
    // [rollout]
    // 1. Warn mode: the key is made, and the finding says what would be refused.
    guard.on_finding(report);
    const auto first = short_key(client);
    std::cout << "warn mode: made " << examples::escaped(first.text) << '\n';
    examples::retire(client, first);

    // 2. Enforced: the same request is refused, and nothing is sent.
    guard.set_mode(agility::Mode::Enforce);
    try {
        const auto made = short_key(client);
        std::cerr << "the enforced policy did not refuse a 128-bit key\n";
        examples::retire(client, made);
        return 1;
    } catch (const RefusedError& refused) {
        std::cout << "enforced: refused: " << refused.what() << '\n';
    }

    // 3. A new policy, put in force while the program runs: the requests sent from now on follow
    //    it.
    guard.set_policy(agility::Policy::from_yaml(relaxed));
    const auto last = short_key(client);
    std::cout << "policy relaxed: made " << examples::escaped(last.text) << '\n';
    examples::retire(client, last);
    return 0;
    // [/rollout]
}

int main() {
    return examples::run([&] {
        // Warn mode: nothing is refused yet, everything is reported.
        agility::Guard guard(agility::Policy::from_yaml(strict), agility::Mode::Warn);
        auto options = examples::options();
        options.request_hook = guard.hook();
        auto client = Client::connect(options);
        return example(client, guard);
    });
}
