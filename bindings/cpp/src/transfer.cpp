#include "kmipkit/transfer.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include <functional>
#include <memory>

#include "kmipkit.h"

#include "detail/look_up.hpp"

namespace kmipkit {

TransferReport Transfer::run(Client& source, Client& target, std::string_view source_name,
    std::string_view journal, const TransferOptions& options) {
    // All of them before anything is moved.
    auto function = KMIPKIT_C(kmip_transfer);
    auto free = KMIPKIT_C(kmip_transfer_report_free);
    auto complete = KMIPKIT_C(kmip_transfer_report_complete);
    auto stopped = KMIPKIT_C(kmip_transfer_report_stopped);
    auto dry_run = KMIPKIT_C(kmip_transfer_report_dry_run);
    auto name = KMIPKIT_C(kmip_transfer_report_source);
    auto note_count = KMIPKIT_C(kmip_transfer_report_note_count);
    auto note = KMIPKIT_C(kmip_transfer_report_note);
    auto object_count = KMIPKIT_C(kmip_transfer_report_object_count);
    auto object = KMIPKIT_C(kmip_transfer_report_object);
    auto text = KMIPKIT_C(kmip_transfer_report_text);
    auto json = KMIPKIT_C(kmip_transfer_report_json);
    auto csv = KMIPKIT_C(kmip_transfer_report_csv);
    if (&source == &target) {
        throw LibraryError(ErrorKind::InvalidArgument, "source and target are the same client");
    }

    detail::Arena arena;
    kmip_transfer_options given = KMIP_TRANSFER_OPTIONS_INIT;
    given.dry_run = options.dry_run;
    given.allow_clear_material = options.allow_clear_material;
    given.register_only = options.register_only;
    given.check_use = options.check_use;
    given.wrapping_key_in_source = arena.optional_text(options.wrapping_key_in_source);
    given.wrapping_key_in_target = arena.optional_text(options.wrapping_key_in_target);
    static const char* const kNone[] = {nullptr};
    if (options.only) {
        given.only = arena.texts(*options.only);
        if (given.only.count == 0) {
            given.only.items = kNone; // None of them, which is not all of them.
        }
    }
    // Before either is held: waiting for the other here could be waiting for a transfer that
    // waits for the call this one is in.
    for (const Client* client : {&source, &target}) {
        if (client->state_ && detail::Inside::of(client->state_.get())) {
            detail::throw_inside("Client");
        }
    }
    // Always in the same order, or two transfers in opposite directions would wait for each other.
    const bool source_first = std::less<>()(source.state_.get(), target.state_.get());
    const detail::Use first(source_first ? source.state_ : target.state_);
    const detail::Use second(source_first ? target.state_ : source.state_);
    const auto& from = source_first ? first : second;
    const auto& to = source_first ? second : first;
    kmip_transfer_report* report = nullptr;
    kmip_error* error = nullptr;
    detail::check(function(from.handle(), to.handle(), arena.c_str(source_name), arena.c_str(journal),
                      &given, &report, &error),
        &error);
    const std::unique_ptr<kmip_transfer_report, decltype(free)> owned(report, free);

    TransferReport out;
    out.complete = complete(report);
    out.stopped = detail::get_text(stopped(report));
    out.dry_run = dry_run(report);
    out.source = detail::get_text(name(report));
    const std::size_t notes = note_count(report);
    for (std::size_t i = 0; i < notes; i++) {
        out.notes.push_back(detail::get_text(note(report, i)));
    }
    const std::size_t objects = object_count(report);
    out.objects.reserve(objects);
    for (std::size_t i = 0; i < objects; i++) {
        const kmip_transferred_object& lent = *object(report, i);
        TransferredObject moved;
        moved.source_id = detail::get_text(lent.source_id);
        moved.target_id = detail::get_text(lent.target_id);
        moved.object_type = detail::get_text(lent.object_type);
        moved.name = detail::get_text(lent.name);
        moved.outcome = static_cast<TransferOutcome>(lent.outcome);
        moved.reason = detail::get_text(lent.reason);
        if (lent.way != 0) {
            moved.way = static_cast<TransferWay>(lent.way);
        }
        if (lent.material != 0) {
            moved.material = static_cast<TransferMaterial>(lent.material);
        }
        moved.lost = detail::get_texts(lent.lost);
        moved.compared = detail::get_texts(lent.compared);
        moved.not_compared = detail::get_texts(lent.not_compared);
        out.objects.push_back(std::move(moved));
    }
    out.text = detail::get_text(text(report));
    out.json = detail::get_text(json(report));
    out.csv = detail::get_text(csv(report));
    return out;
}

} // namespace kmipkit
