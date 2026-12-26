#pragma once

#include <memory>
#include <utility>

#include "kmipkit/agility/guard.hpp"
#include "kmipkit/agility/policy.hpp"
#include "kmipkit/agility/store.hpp"

namespace kmipkit::agility::detail {

/// What the sources of the package see of its classes, and a program does not.
struct Access {
    static kmip_agility_trusted_key* get(const TrustedKey& key) noexcept { return key.key_.get(); }
    static kmip_agility_signing_key* get(const SigningKey& key) noexcept { return key.key_.get(); }
    static kmip_agility_policy* get(const Policy& policy) noexcept { return policy.policy_.get(); }
    static kmip_agility_source* take(Source& source) noexcept { return source.source_.release(); }
    static std::shared_ptr<Asking> asking(const Source& source) noexcept { return source.asking_; }

    /// Takes `policy`.
    static Policy policy(kmip_agility_policy* policy) { return Policy(policy); }
    static Guard guard(std::shared_ptr<GuardState> state) noexcept {
        return Guard(std::move(state));
    }
    static const std::shared_ptr<GuardState>& state(const Guard& guard) noexcept {
        return guard.state_;
    }
};

} // namespace kmipkit::agility::detail
