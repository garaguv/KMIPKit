#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iosfwd>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "kmipkit/client.hpp"
#include "kmipkit/secret.hpp"
#include "kmipkit/types.hpp"

namespace kmipkit {

namespace detail {
struct EnvelopeState;
struct BlindIndexState;
} // namespace detail

/// What sealed data of an `Envelope` says of itself, read without the KMS (`kmip_sealed_info`
/// in C). Nothing of it is authenticated until the data is opened.
struct SealedInfo {
    /// The *Unique Identifier* of the KMS key it names.
    std::string key;
    std::uint32_t segment_size = 0;
    std::uint64_t header_size = 0;
    /// Its size, header included.
    std::uint64_t sealed_size = 0;
    /// The size of the data once opened.
    std::uint64_t plaintext_size = 0;
};

/// What `Envelope::rewrap_files` did (`kmip_rewrap_report` in C).
struct RewrapReport {
    /// How many files this run rewrapped.
    std::uint64_t rewrapped = 0;
    /// How many were already under the envelope's key.
    std::uint64_t already = 0;
    /// Each file that failed, in order, with its error (an `Error`, to rethrow); it was left as
    /// it was, unless the error says that it was replaced.
    std::vector<std::pair<std::string, std::exception_ptr>> failed;
};

/// Envelope encryption (`kmip_envelope` in C): data sealed here with a key of its own, used
/// once, that a key of the KMS protects. The KMS sees 32 bytes per message, never the data, and
/// its key never leaves it.
///
/// The context is bytes of the caller's (any bytes, in a `std::string_view`), not stored, that
/// must be the same to open. Data that was changed, or a context or KMS key that is another,
/// throws `IntegrityError`. It opens only with its own key and those given to `accept`: the
/// identifier in the data is not trusted. Synchronous only. One envelope is used by many
/// threads at once, each with its own client (a `Pool` gives them); its settings wait for the
/// calls running. docs/envelope.md says what it is and what each setting costs.
class Envelope {
public:
    /// The size of the segments unless `segment_size` says another: 64 KiB.
    static constexpr std::uint32_t default_segment_size = 65'536;
    /// The smallest size `segment_size` takes: 16 bytes.
    static constexpr std::uint32_t min_segment_size = 16;
    /// The largest size `segment_size` takes: 16 MiB.
    static constexpr std::uint32_t max_segment_size = 16'777'216;
    /// How many bytes a reused data key seals unless `reuse_data_key_bytes` says another number:
    /// 1 GiB.
    static constexpr std::uint64_t default_reuse_bytes = 1'073'741'824;
    /// The most messages one data key seals, whatever `reuse_data_key` is told: 2^32.
    static constexpr std::uint64_t max_reuse_messages = 4'294'967'296;
    /// The most bytes one reused data key seals, whatever `reuse_data_key_bytes` is told: 1 TiB.
    static constexpr std::uint64_t max_reuse_bytes = 1'099'511'627'776;

    /// An envelope that seals with the KMS key `key` (an AES key, *Active*, that may *Encrypt*
    /// and *Decrypt*) and opens only what it sealed.
    explicit Envelope(const Id& key);
    explicit Envelope(std::string_view key) : Envelope(Id::of(std::string(key))) {}
    Envelope(const Envelope&) = delete;
    Envelope& operator=(const Envelope&) = delete;
    Envelope(Envelope&& other) noexcept;
    Envelope& operator=(Envelope&& other) noexcept;
    /// Frees the envelope and the data keys it kept.
    ~Envelope() noexcept;

    /// The *Unique Identifier* of the KMS key it seals with, as the constructor was given it.
    /// From 1.4.0 on.
    [[nodiscard]] Id key() const;
    /// Also opens (and rewraps) data sealed with the KMS key `key`: an older one.
    Envelope& accept(const Id& key);
    Envelope& accept(std::string_view key) { return accept(Id::of(std::string(key))); }
    /// Opens data sealed with any KMS key the client may use. Off by default: whoever can write
    /// sealed data then chooses the key it is opened with.
    Envelope& accept_any_key();
    /// The suite of what it seals: 1, the default, or 2, for a program that must use approved
    /// cryptography (docs/fips.md). A library before 1.5.0 does not open 2. Any other number makes
    /// sealing fail. Opening reads the suite from the data, and rewrapping keeps it
    /// (docs/envelope.md). From 1.5.0 on.
    Envelope& suite(std::uint32_t suite);
    /// The size of the segments it seals, 16 bytes to 16 MiB; 64 KiB by default.
    Envelope& segment_size(std::uint32_t bytes);
    /// Seals up to `messages` messages with one data key, within `time` and up to the bytes of
    /// `reuse_data_key_bytes`. Off by default; zero for either turns it off, and more than 2^32
    /// messages count as 2^32; a negative time is an `InvalidArgumentError` (from 1.4.0 on). A
    /// KMS key revoked still seals until the time passes, or `clear_data_keys`.
    Envelope& reuse_data_key(std::uint64_t messages, std::chrono::milliseconds time);
    /// How many bytes of data a data key reused by `reuse_data_key` seals: 1 GiB by default, and
    /// more than 1 TiB counts as 1 TiB. A message that would pass it gets a new data key; the
    /// size of a stream counts at its end. Zero turns the reuse off.
    Envelope& reuse_data_key_bytes(std::uint64_t bytes);
    /// Keeps up to `entries` data keys the KMS opened, each for at most `time`. Off by default;
    /// zero for either turns it off, and a negative time is an `InvalidArgumentError` (from 1.4.0
    /// on). A KMS key revoked, or a permission withdrawn, still opens until the time passes, or
    /// `clear_data_keys`; and the keys kept open for every client the envelope is used with.
    Envelope& cache_data_keys(std::size_t entries, std::chrono::milliseconds time);
    /// Erases the data keys kept to seal and to open with, without waiting for the calls running:
    /// the next message of each kind asks the KMS. For when the KMS key was revoked or a permission
    /// withdrawn.
    void clear_data_keys() const;

    /// Seals `data`, bound to `context`, with one *Encrypt* of `client`.
    [[nodiscard]] std::vector<std::uint8_t> seal(
        Client& client, std::span<const std::uint8_t> data, std::string_view context) const;
    /// Opens `sealed`, which must have been sealed with `context`, with one *Decrypt* (none if
    /// its data key is in the cache).
    [[nodiscard]] Secret open(
        Client& client, std::span<const std::uint8_t> sealed, std::string_view context) const;
    /// The same sealed data for the KMS key `new_key`: only its key part changes, the data is
    /// copied, and the context is not needed. Its key must be one this envelope accepts.
    [[nodiscard]] std::vector<std::uint8_t> rewrap(
        Client& client, std::span<const std::uint8_t> sealed, const Id& new_key) const;
    [[nodiscard]] std::vector<std::uint8_t> rewrap(
        Client& client, std::span<const std::uint8_t> sealed, std::string_view new_key) const {
        return rewrap(client, sealed, Id::of(std::string(new_key)));
    }

    /// Seals what `in` gives until its end to `out`, a segment at a time. What a stream
    /// throws, or a stream that fails (a file that did not open), makes this throw. An `Error` of
    /// a stream, which is of another call, is nested in the one this throws.
    void seal_stream(Client& client, std::istream& in, std::ostream& out,
        std::string_view context) const;
    /// Opens what `in` gives to `out`, a segment at a time. **Bytes are written to `out`
    /// before the end is verified**: if this throws, discard everything it wrote. `open_file`
    /// does that for files.
    void open_stream(Client& client, std::istream& in, std::ostream& out,
        std::string_view context) const;

    /// Seals the file `source` into the file `target`, written beside it and renamed at the
    /// end: whole or not at all. If all that fails is to write that rename to the disk (Unix),
    /// the error says that `target` was replaced.
    void seal_file(Client& client, std::string_view source,
        std::string_view target, std::string_view context) const;
    /// Opens the file `source` into the file `target`, written to a new file beside it that only
    /// its owner may read (on Unix) and renamed only once the last segment is verified: a
    /// failure leaves `target` as it was and removes what was written, but for the one after
    /// the rename, whose error says that `target` was replaced.
    void open_file(Client& client, std::string_view source,
        std::string_view target, std::string_view context) const;
    /// `rewrap` of the file `source` into the file `target`, which may be `source`. An error
    /// after the rename says that `target` was replaced. A `target` that is a link to another
    /// file is an error.
    void rewrap_file(Client& client, std::string_view source,
        std::string_view target, const Id& new_key) const;
    void rewrap_file(Client& client, std::string_view source,
        std::string_view target, std::string_view new_key) const {
        rewrap_file(client, source, target, Id::of(std::string(new_key)));
    }
    /// Moves the sealed `files` to this envelope's key, in place: what a rotation of the KMS key
    /// needs. A file already under it is left alone; any other is rewrapped, so its key must be
    /// one the envelope accepts. The header of each file is read, every time, so a run that was
    /// stopped goes on where it was when it is run again. A file that fails is in the report
    /// with its error, and the others go on. A path given twice is done, and counted, once.
    [[nodiscard]] RewrapReport rewrap_files(
        Client& client, const std::vector<std::string>& files) const;

    /// What `sealed` says of itself, without the KMS.
    [[nodiscard]] static SealedInfo info(std::span<const std::uint8_t> sealed);
    /// What the sealed file `path` says of itself, without the KMS.
    [[nodiscard]] static SealedInfo info_file(std::string_view path);

private:
    friend class BlindIndex;
    /// Shared with the calls running: one of their functions may destroy the envelope.
    std::shared_ptr<detail::EnvelopeState> state_;
};

/// Finds a row by the exact value of an encrypted column (`kmip_blind_index` in C): a second
/// column holds a keyed fingerprint of the value (HMAC-SHA-256), always the same for the same
/// value.
///
/// **Equal values are seen as equal** by whoever reads the table, and how often each appears: a
/// column of few possible values must not have one. docs/blind-index.md says what else it
/// reveals. One index is of one column, and used by many threads at once. The KMS is asked only
/// to make it, and less than each function says if the envelope reuses its data keys or keeps
/// them in its cache. From 1.3.0 on.
class BlindIndex {
public:
    /// The index of one column, with one *Decrypt* of `client`: `sealed_key` is what `new_key`
    /// gave, and `context` names the column, as `customers.iban`: equal values of columns with
    /// different contexts have different fingerprints, and the key of another column does not
    /// open. The envelope and the client are not needed after this. What is not such a key throws
    /// `IntegrityError`. A key of no column opens for any, and a line of the logs says so:
    /// `open_bound` takes none.
    BlindIndex(const Envelope& envelope, Client& client, std::span<const std::uint8_t> sealed_key,
        std::string_view context);
    BlindIndex(const BlindIndex&) = delete;
    BlindIndex& operator=(const BlindIndex&) = delete;
    BlindIndex(BlindIndex&& other) noexcept;
    BlindIndex& operator=(BlindIndex&& other) noexcept;
    /// Frees the index, erasing its key.
    ~BlindIndex() noexcept;

    /// The index with a key that is of the column `context` names, and no other: one of no column,
    /// as every key before 1.6.0, throws `IntegrityError` until `bind_key` binds it. From 1.6.0 on.
    [[nodiscard]] static BlindIndex open_bound(const Envelope& envelope, Client& client,
        std::span<const std::uint8_t> sealed_key, std::string_view context);

    /// A new random key for the fingerprints of the column that `context` names, sealed by
    /// `envelope` with one *Encrypt* of `client`: it opens for that column alone. The program keeps
    /// it, and every program that uses the column needs the same: if it is lost, every fingerprint
    /// must be computed again. `Envelope::rewrap` moves it to another KMS key, and the fingerprints
    /// do not change. From 1.6.0 on.
    [[nodiscard]] static std::vector<std::uint8_t> new_key(
        const Envelope& envelope, Client& client, std::string_view context);

    /// A new random key that opens for any column, as those of 1.5: for one that several columns
    /// share, or that a program older than 1.6.0 reads. From 2.0.0 on.
    [[nodiscard]] static std::vector<std::uint8_t> new_key_for_any_column(
        const Envelope& envelope, Client& client);

    /// The key `sealed_key`, of no column or already of the one `context` names, sealed again for
    /// that column alone, with one *Decrypt* and one *Encrypt* of `client`. The fingerprints do not
    /// change. One key that several columns share gives one for each. From 1.6.0 on.
    [[nodiscard]] static std::vector<std::uint8_t> bind_key(const Envelope& envelope, Client& client,
        std::span<const std::uint8_t> sealed_key, std::string_view context);

    /// The fingerprint of `value` (any bytes; a text in UTF-8): 64 hexadecimal digits in lower
    /// case. Upper case, accents and spaces count: write a value in one way before this, when it
    /// is stored and when it is looked for.
    [[nodiscard]] std::string fingerprint(std::string_view value) const;
    /// The same of bytes.
    [[nodiscard]] std::string fingerprint(std::span<const std::uint8_t> value) const;

private:
    explicit BlindIndex(std::unique_ptr<detail::BlindIndexState> state) noexcept;
    std::unique_ptr<detail::BlindIndexState> state_;
};

} // namespace kmipkit
