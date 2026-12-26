#include "kmipkit/probe.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include "kmipkit.h"

namespace kmipkit {

#ifndef KMIP_NO_PROBE

namespace {

extern "C" void probe_progress_trampoline(void* user, std::uint64_t step, const char* text) {
    if (user == nullptr) {
        return;
    }
    const auto* fn = static_cast<const std::function<void(std::uint64_t, std::string_view)>*>(user);
    if (!(*fn)) {
        return;
    }
    try {
        (*fn)(step, text != nullptr ? std::string_view(text) : std::string_view{});
    } catch (...) {
    }
}

ProbeReport report_from_c(const kmip_probe_result* r) {
    ProbeReport out{};
    if (r == nullptr) {
        return out;
    }
    out.exit = static_cast<ProbeExit>(kmip_probe_result_exit(r));
    out.run_id = detail::get_text(kmip_probe_result_run(r));
    out.profile_yaml = detail::get_text(kmip_probe_result_profile(r));
    out.report_markdown = detail::get_text(kmip_probe_result_report(r));
    out.transcript = detail::get_text(kmip_probe_result_transcript(r));
    out.vendor_identification = detail::get_text(kmip_probe_result_vendor_identification(r));
    out.server_name = detail::get_text(kmip_probe_result_server_name(r));
    out.product_name = detail::get_text(kmip_probe_result_product_name(r));
    out.server_version = detail::get_text(kmip_probe_result_server_version(r));
    out.replay_mismatch = detail::get_text(kmip_probe_result_replay_mismatch(r));
    out.stopped = kmip_probe_result_stopped(r);

    const std::size_t n_findings = kmip_probe_result_finding_count(r);
    out.findings.reserve(n_findings);
    for (std::size_t i = 0; i < n_findings; ++i) {
        if (const kmip_probe_finding* f = kmip_probe_result_finding_at(r, i); f != nullptr) {
            ProbeFinding pf{};
            pf.setting = detail::get_text(f->setting);
            pf.outcome = static_cast<ProbeOutcome>(f->outcome);
            pf.value = detail::get_text(f->value);
            pf.why = detail::get_text(f->why);
            pf.text = detail::get_text(f->text);
            pf.evidence = detail::get_u32_list<std::uint32_t>(f->evidence);
            pf.details = detail::get_texts(f->details);
            out.findings.push_back(std::move(pf));
        }
    }

    const std::size_t n_obs = kmip_probe_result_observation_count(r);
    out.observations.reserve(n_obs);
    for (std::size_t i = 0; i < n_obs; ++i) {
        if (const kmip_probe_observation* o = kmip_probe_result_observation_at(r, i);
            o != nullptr) {
            ProbeObservation po{};
            po.subject = detail::get_text(o->subject);
            po.transport = static_cast<ProbeTransport>(o->transport);
            po.version = static_cast<Version>(o->version);
            po.verdict = static_cast<ProbeVerdict>(o->verdict);
            po.text = detail::get_text(o->text);
            po.evidence = detail::get_u32_list<std::uint32_t>(o->evidence);
            out.observations.push_back(std::move(po));
        }
    }

    const std::size_t n_objs = kmip_probe_result_object_count(r);
    out.objects.reserve(n_objs);
    for (std::size_t i = 0; i < n_objs; ++i) {
        if (const kmip_probe_object* o = kmip_probe_result_object_at(r, i); o != nullptr) {
            ProbeObject po{};
            po.unique_identifier = detail::get_text(o->unique_identifier);
            po.name = detail::get_text(o->name);
            po.kind = detail::get_text(o->kind);
            po.destroyed = detail::get_text(o->destroyed);
            po.remains = static_cast<ProbeRemains>(o->remains);
            po.remains_text = detail::get_text(o->remains_text);
            out.objects.push_back(std::move(po));
        }
    }

    const std::size_t n_lost = kmip_probe_result_lost_count(r);
    out.lost.reserve(n_lost);
    for (std::size_t i = 0; i < n_lost; ++i) {
        if (const kmip_probe_lost* l = kmip_probe_result_lost_at(r, i); l != nullptr) {
            ProbeLost pl{};
            pl.names = detail::get_texts(l->names);
            pl.why = detail::get_text(l->why);
            out.lost.push_back(std::move(pl));
        }
    }

    const std::size_t n_prob = kmip_probe_result_problem_count(r);
    out.problems.reserve(n_prob);
    for (std::size_t i = 0; i < n_prob; ++i) {
        out.problems.push_back(detail::get_text(kmip_probe_result_problem_at(r, i)));
    }

    return out;
}

/// The functions of the options: copies, as one may change the options it is in.
struct Functions {
    explicit Functions(const ProbeOptions& options)
        : progress(options.progress),
          trace(options.connection.trace),
          hook(options.connection.request_hook) {}

    std::function<void(std::uint64_t, std::string_view)> progress;
    TraceCallback trace;
    RequestHook hook;
};

const kmip_probe_stop* c_stop(const void* handle) {
    if (handle == nullptr) {
        throw InvalidArgumentError("the ProbeStop was moved from");
    }
    return static_cast<const kmip_probe_stop*>(handle);
}

kmip_probe_options build_probe_options(
    const ProbeOptions& opts,
    detail::Arena& arena,
    kmip_options& conn_storage,
    const Functions& functions) {
    conn_storage = arena.build_options(opts.connection, functions.trace, functions.hook);
    kmip_probe_options c = {};
    c.size = sizeof(c);
    c.connection = &conn_storage;
    c.tls_port = opts.tls_port;
    c.https_port = opts.https_port;
    c.transports = arena.u32_list(opts.transports);
    c.vendor = arena.optional_text(opts.vendor);
    c.product = arena.optional_text(opts.product);
    c.product_version = arena.optional_text(opts.product_version);
    c.product_vendor = arena.optional_text(opts.product_vendor);
    c.run = arena.optional_text(opts.run_id);
    c.date = arena.optional_text(opts.date);
    c.ledger = arena.optional_text(opts.ledger);
    c.read_only = opts.read_only;
    c.record = opts.record;
    c.replay = arena.optional_text(opts.replay);
    if (functions.progress) {
        c.progress = &probe_progress_trampoline;
        c.progress_user = const_cast<void*>(static_cast<const void*>(&functions.progress));
    }
    return c;
}

} // namespace

#endif // KMIP_NO_PROBE

ProbeStop::ProbeStop() {
    check_abi();
#ifdef KMIP_NO_PROBE
    throw LibraryError(
        ErrorKind::Configuration, "kmipkit_c was built without probe support (KMIP_NO_PROBE)");
#else
    handle_ = kmip_probe_stop_new();
#endif
}

ProbeStop::ProbeStop(ProbeStop&& other) noexcept : handle_(other.handle_) {
    other.handle_ = nullptr;
}

ProbeStop& ProbeStop::operator=(ProbeStop&& other) noexcept {
    if (this != &other) {
#ifndef KMIP_NO_PROBE
        if (handle_ != nullptr) {
            kmip_probe_stop_free(static_cast<kmip_probe_stop*>(handle_));
        }
#endif
        handle_ = other.handle_;
        other.handle_ = nullptr;
    }
    return *this;
}

ProbeStop::~ProbeStop() noexcept {
#ifndef KMIP_NO_PROBE
    if (handle_ != nullptr) {
        kmip_probe_stop_free(static_cast<kmip_probe_stop*>(handle_));
        handle_ = nullptr;
    }
#endif
}

void ProbeStop::stop() const noexcept {
#ifndef KMIP_NO_PROBE
    if (handle_ != nullptr) {
        kmip_probe_stop_now(static_cast<const kmip_probe_stop*>(handle_));
    }
#endif
}

ProbeReport Probe::run(const ProbeOptions& options) {
    check_abi();
#ifdef KMIP_NO_PROBE
    (void)options;
    throw LibraryError(
        ErrorKind::Configuration, "kmipkit_c was built without probe support (KMIP_NO_PROBE)");
#else
    const Functions functions(options);
    detail::Arena arena;
    kmip_options conn = {};
    kmip_probe_options c_opts = build_probe_options(options, arena, conn, functions);
    if (options.stop != nullptr) {
        c_opts.stop = c_stop(options.stop->handle_);
    }
    kmip_probe_result* result = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_probe_run(&c_opts, &result, &err);
    const detail::Owned<kmip_probe_result, kmip_probe_result_free> owned(result);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return report_from_c(result);
#endif
}

ProbeReport Probe::cleanup(const ProbeOptions& options) {
    check_abi();
#ifdef KMIP_NO_PROBE
    (void)options;
    throw LibraryError(
        ErrorKind::Configuration, "kmipkit_c was built without probe support (KMIP_NO_PROBE)");
#else
    const Functions functions(options);
    detail::Arena arena;
    kmip_options conn = {};
    kmip_probe_options c_opts = build_probe_options(options, arena, conn, functions);
    kmip_probe_result* result = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_probe_cleanup(&c_opts, &result, &err);
    const detail::Owned<kmip_probe_result, kmip_probe_result_free> owned(result);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return report_from_c(result);
#endif
}

std::int32_t Probe::command(const std::vector<std::string>& args, const ProbeStop* stop) {
    check_abi();
#ifdef KMIP_NO_PROBE
    (void)args;
    (void)stop;
    throw LibraryError(
        ErrorKind::Configuration, "kmipkit_c was built without probe support (KMIP_NO_PROBE)");
#else
    detail::Arena arena;
    std::vector<const char*> argv;
    argv.reserve(args.size());
    for (const auto& a : args) {
        argv.push_back(arena.c_str(a));
    }
    std::int32_t code = 1;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_probe_command(
        argv.data(),
        argv.size(),
        stop != nullptr ? c_stop(stop->handle_) : nullptr,
        &code,
        &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return code;
#endif
}

} // namespace kmipkit
