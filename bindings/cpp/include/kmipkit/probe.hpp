#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/options.hpp"

namespace kmipkit {

/// Cooperative cancellation handle for a running probe.
class ProbeStop {
public:
    ProbeStop();
    ProbeStop(const ProbeStop&) = delete;
    ProbeStop& operator=(const ProbeStop&) = delete;
    ProbeStop(ProbeStop&& other) noexcept;
    ProbeStop& operator=(ProbeStop&& other) noexcept;
    ~ProbeStop() noexcept;

    /// Signals any probe sharing this handle to stop cleanly.
    void stop() const noexcept;

private:
    friend class Probe;
    void* handle_{nullptr};
};

/// Single finding produced by a probe run for one compatibility setting.
struct ProbeFinding {
    std::string setting{};
    ProbeOutcome outcome{ProbeOutcome::NotProbed};
    std::string value{};
    std::string why{};
    std::string text{};
    std::vector<std::uint32_t> evidence{};
    std::vector<std::string> details{};
};

/// Single channel/version observation made during a probe run.
struct ProbeObservation {
    std::string subject{};
    ProbeTransport transport{ProbeTransport::TtlvTls};
    Version version{Version::V2_1};
    ProbeVerdict verdict{ProbeVerdict::Unclear};
    std::string text{};
    std::vector<std::uint32_t> evidence{};
};

/// Object created during probing and its post-cleanup state.
struct ProbeObject {
    std::string unique_identifier{};
    std::string name{};
    std::string kind{};
    std::string destroyed{};
    ProbeRemains remains{ProbeRemains::Nothing};
    std::string remains_text{};
};

/// Objects that could not be located/cleaned up during a probe run.
struct ProbeLost {
    std::vector<std::string> names{};
    std::string why{};
};

/// Full output of a `Probe::run` or `Probe::cleanup` execution.
struct ProbeReport {
    ProbeExit exit{ProbeExit::Done};
    std::string run_id{};
    std::string profile_yaml{};
    std::string report_markdown{};
    std::string transcript{};
    std::string vendor_identification{};
    std::string server_name{};
    std::string product_name{};
    std::string server_version{};
    std::string replay_mismatch{};
    bool stopped{false};
    std::vector<ProbeFinding> findings{};
    std::vector<ProbeObservation> observations{};
    std::vector<ProbeObject> objects{};
    std::vector<ProbeLost> lost{};
    std::vector<std::string> problems{};
};

/// Options for running or cleaning up a server compatibility probe.
struct ProbeOptions {
    /// Its `port` stays 0: the ports are the two below.
    ClientOptions connection{.port = 0};
    std::uint16_t tls_port{5696};
    std::uint16_t https_port{5696};
    std::vector<ProbeTransport> transports{};
    std::optional<std::string> vendor{};
    std::optional<std::string> product{};
    std::optional<std::string> product_version{};
    std::optional<std::string> product_vendor{};
    std::optional<std::string> run_id{};
    std::optional<std::string> date{};
    std::optional<std::string> ledger{};
    bool read_only{false};
    bool record{false};
    std::optional<std::string> replay{};
    std::function<void(std::uint64_t, std::string_view)> progress{};
    /// What stops `Probe::run`, which must not be moved or destroyed before it starts; `cleanup`
    /// runs to its end.
    const ProbeStop* stop{nullptr};
};

/// Entry points for probing a KMIP server's compatibility settings.
class Probe {
public:
    /// Measures a KMIP server setting by setting and returns the profile and report.
    [[nodiscard]] static ProbeReport run(const ProbeOptions& options);

    /// Destroys objects left behind by previous probe runs listed in the ledger/run ID.
    [[nodiscard]] static ProbeReport cleanup(const ProbeOptions& options);

    /// Runs the `kmipkit-probe` CLI entry point with `args`, returning its exit code.
    [[nodiscard]] static std::int32_t command(
        const std::vector<std::string>& args, const ProbeStop* stop = nullptr);
};

} // namespace kmipkit
