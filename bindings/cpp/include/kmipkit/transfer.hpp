#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/client.hpp"
#include "kmipkit/enums.hpp"

namespace kmipkit {

/// How a `Transfer` is done. It has to say what is moved, `everything` or `only`; and secret material
/// is not, by default: say how it may travel with the wrapping key or `allow_clear_material`.
struct TransferOptions {
    /// A rehearsal: asks both servers and says what would happen to each object. Nothing is written in
    /// either, nor is the journal written.
    bool dry_run{false};
    /// All that the client of the source can see. Either this or `only` has to be given, and not both.
    /// From 2.0.0 on.
    bool everything{false};
    /// Only these objects, by their *Unique Identifier* in the source; an empty list moves none.
    std::optional<std::vector<std::string>> only{};
    /// The key that wraps the others on the way: an AES key Active in both servers, by its *Unique
    /// Identifier* in the source. With `wrapping_key_in_target`.
    std::optional<std::string> wrapping_key_in_source{};
    /// The same key, by its *Unique Identifier* in the target.
    std::optional<std::string> wrapping_key_in_target{};
    /// Lets secret material pass in clear through the memory of this process, where it cannot go
    /// wrapped. Without it, such an object is not moved.
    bool allow_clear_material{false};
    /// Uses *Register* also if the target has *Import*.
    bool register_only{false};
    /// Uses each key: the target encrypts or signs, and the key of the source decrypts or verifies.
    bool check_use{false};
};

/// What became of an object of the source. A text that there is not is empty.
struct TransferredObject {
    /// Its *Unique Identifier* in the source; empty if it has a zero byte, and `reason` says so.
    std::string source_id{};
    /// That in the target; empty if it is not there, or if it has a zero byte, and `reason` says so.
    std::string target_id{};
    /// Its *Object Type*, by its name in KMIP; empty if the source did not say.
    std::string object_type{};
    /// Its first *Name*; empty if it has none.
    std::string name{};
    /// What happened to it.
    TransferOutcome outcome{TransferOutcome::NotMoved};
    /// Why it was not moved, or differs; empty otherwise.
    std::string reason{};
    /// How it is made in the target, if it got there.
    std::optional<TransferWay> way{};
    /// How its material travels, if it got there.
    std::optional<TransferMaterial> material{};
    /// What the target does not have of it, each with its reason.
    std::vector<std::string> lost{};
    /// What both servers say the same of. Only `Digest` and `Use` say that it is the same key.
    std::vector<std::string> compared{};
    /// What could not be compared, and why.
    std::vector<std::string> not_compared{};
};

/// What `Transfer::run` did.
struct TransferReport {
    /// Whether the run got to its end, every object is in the target (or would be, in a rehearsal)
    /// and the servers say nothing different of any. What was lost on the way, and what could not be
    /// compared, is in each object.
    bool complete{false};
    /// Why the run stopped before its end; empty if it did not. A connection that was lost or a
    /// journal that could not be written, and then run it again; a source that gave in clear a key
    /// it was asked for wrapped, or that does not list all of its objects.
    std::string stopped{};
    /// Whether it was a rehearsal.
    bool dry_run{false};
    /// The name the source was given.
    std::string source{};
    /// What there is to say of the run as a whole.
    std::vector<std::string> notes{};
    /// Each object, in the order they were moved.
    std::vector<TransferredObject> objects{};
    /// The report for people.
    std::string text{};
    /// The report as one JSON document.
    std::string json{};
    /// The table of identifiers, `source_id,target_id,object_type,name,outcome`, with a line for each
    /// object that is in the target, but for one with a zero byte in an identifier. What a spreadsheet
    /// would run as a formula has a `'` before it.
    std::string csv{};
};

/// Moves the keys and other objects of a KMIP server to another (`kmip_transfer` in C), with their
/// attributes, state and links: a rehearsal, a run that goes on after a stop, and a report with the
/// old and the new identifier of each.
///
/// docs/transfer.md has what is moved, what each way loses, how to put the wrapping key in both
/// servers and what does not work. It is not the migration of crypto-agility, which moves data to a
/// new key in one server. From 1.3.0 on.
class Transfer {
public:
    Transfer() = delete;

    /// Moves the objects of the server of `source` to that of `target`. Nothing is written in the
    /// source. Neither client answers another thread meanwhile.
    ///
    /// `source_name` is a name for the source, that you choose and keep: 1 to 64 letters, digits, `-`,
    /// `_` or `.`. Every object that is made has it in an *Alternative Name*, by which a later run
    /// knows it. `journal` is a file with what was done, by identifiers and with no key: the same one
    /// to run it again after a stop. It is made if it does not exist.
    ///
    /// An object that cannot be moved is in the report with its reason, and the others go on; so is a
    /// connection that is lost once it has begun (`TransferReport::stopped`). It throws if none can be
    /// moved: an error of `ErrorKind::Configuration` for a name, a journal or a wrapping key that
    /// cannot be used, and for a target that makes no objects; of `ErrorKind::InvalidArgument` if both
    /// clients are the same one, or if the options say neither `everything` nor `only`, or both; or the
    /// error of listing the source.
    [[nodiscard]] static TransferReport run(Client& source, Client& target,
        std::string_view source_name, std::string_view journal, const TransferOptions& options);
};

} // namespace kmipkit
