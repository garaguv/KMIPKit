package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Envelope encryption ({@code kmip_envelope} in C): data sealed here with a
 * key of its own, used once, that a key of the KMS protects. The KMS sees 32
 * bytes per message, never the data, and its key never leaves it.
 *
 * <pre>{@code
 * try (Envelope envelope = new Envelope(key)) {
 *     byte[] sealed = envelope.seal(client, data, "users.iban".getBytes(UTF_8));
 *     byte[] opened = envelope.open(client, sealed, "users.iban".getBytes(UTF_8));
 * }
 * }</pre>
 *
 * <p>The context is bytes of the caller's, not stored, that must be the same to
 * open. Data that was changed, or a context or KMS key that is another, fails
 * with {@link ErrorKind#INTEGRITY}. It opens only with its own key and those
 * given to {@link #accept}: the identifier in the data is not trusted.
 *
 * <p>Synchronous only. One envelope is used by many threads at once, each with
 * its own client (a {@link Pool} gives them); its settings change it in place
 * and wait for the calls running. What it is, when to use it and what each
 * setting costs: docs/envelope.md.
 */
@SuppressWarnings("restricted")
public final class Envelope implements AutoCloseable {
    /** The size of the segments unless {@link #segmentSize} says another: 64 KiB. */
    public static final int SEGMENT_SIZE = Abi.ENVELOPE_SEGMENT_SIZE;
    /** The smallest size {@link #segmentSize} takes: 16 bytes. */
    public static final int MIN_SEGMENT_SIZE = Abi.ENVELOPE_MIN_SEGMENT_SIZE;
    /** The largest size {@link #segmentSize} takes: 16 MiB. */
    public static final int MAX_SEGMENT_SIZE = Abi.ENVELOPE_MAX_SEGMENT_SIZE;
    /** How many bytes a reused data key seals unless {@link #reuseDataKeyBytes} says another number: 1 GiB. */
    public static final long REUSE_BYTES = Abi.ENVELOPE_REUSE_BYTES;
    /** The most messages one data key seals, whatever {@link #reuseDataKey} is told: 2^32. */
    public static final long MAX_REUSE_MESSAGES = Abi.ENVELOPE_MAX_REUSE_MESSAGES;
    /** The most bytes one reused data key seals, whatever {@link #reuseDataKeyBytes} is told: 1 TiB. */
    public static final long MAX_REUSE_BYTES = Abi.ENVELOPE_MAX_REUSE_BYTES;

    private final Handle handle;
    private final Id key;
    /** Calls share the envelope; settings and closing have it alone. */
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    /**
     * {@link #Envelope(Id)} with the text of the identifier.
     *
     * @param key the <em>Unique Identifier</em> of the KMS key
     * @throws KmipException if the identifier cannot be used
     */
    public Envelope(String key) {
        this(Id.of(key));
    }

    /**
     * An envelope that seals with the KMS key {@code key} and opens only what
     * that key sealed.
     *
     * @param key the <em>Unique Identifier</em> of the KMS key: an AES key,
     *     <em>Active</em>, that may <em>Encrypt</em> and <em>Decrypt</em>
     * @throws KmipException if the identifier cannot be used
     */
    public Envelope(Id key) {
        Objects.requireNonNull(key, "key");
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_envelope_new(marshal.cId(key, "key"), out, error), error);
            this.handle = new Handle(this, out.get(ADDRESS, 0), Native::kmip_envelope_free, null);
            this.key = key;
        }
    }

    /**
     * The KMS key it seals with, as the constructor was given it. Since 1.4.0.
     *
     * @return its <em>Unique Identifier</em>
     */
    public Id key() {
        return key;
    }

    /**
     * {@link #accept(Id)} with the text of the identifier.
     *
     * @param key its <em>Unique Identifier</em>
     * @return this envelope
     */
    public Envelope accept(String key) {
        return accept(Id.of(key));
    }

    /**
     * Also opens (and rewraps) data sealed with the KMS key {@code key}: an
     * older one, after a rotation.
     *
     * @param key its <em>Unique Identifier</em>
     * @return this envelope
     */
    public Envelope accept(Id key) {
        Objects.requireNonNull(key, "key");
        return setting((pointer, marshal, error) ->
            Native.kmip_envelope_accept(pointer, marshal.cId(key, "key"), error));
    }

    /**
     * Opens data sealed with any KMS key the client may use. Off by default:
     * whoever can write sealed data then chooses the key it is opened with.
     *
     * @return this envelope
     */
    public Envelope acceptAnyKey() {
        return setting((pointer, marshal, error) -> Native.kmip_envelope_accept_any_key(pointer, error));
    }

    /**
     * The suite of what it seals: 1, the default, or 2, for a program that
     * must use approved cryptography (docs/fips.md). A library before 1.5.0
     * does not open 2. Any other number makes sealing fail. Opening reads the
     * suite from the data, and rewrapping keeps it (docs/envelope.md). From 1.5.0 on.
     *
     * @param suite 1 or 2
     * @return this envelope
     */
    public Envelope suite(int suite) {
        return setting((pointer, marshal, error) -> Native.kmip_envelope_set_suite(pointer, suite, error));
    }

    /**
     * The size of the segments it seals, 16 bytes to 16 MiB; 64 KiB by
     * default. Out of those bounds, sealing fails.
     *
     * @param bytes the size
     * @return this envelope
     * @throws IllegalArgumentException if it is negative
     */
    public Envelope segmentSize(int bytes) {
        Marshal.size(bytes, "bytes");
        return setting((pointer, marshal, error) -> Native.kmip_envelope_set_segment_size(pointer, bytes, error));
    }

    /**
     * Seals up to {@code messages} messages with one data key, within
     * {@code time} and up to the bytes of {@link #reuseDataKeyBytes}. Off by
     * default; zero for either turns it off, and more than 2^32 messages
     * count as 2^32. A KMS key revoked still seals until the time passes, or
     * {@link #clearDataKeys}. What it costs in safety: docs/envelope.md.
     *
     * @param messages how many messages
     * @param time for how long; under a millisecond counts as one
     * @return this envelope
     * @throws IllegalArgumentException if either is negative
     */
    public Envelope reuseDataKey(long messages, Duration time) {
        long ms = millis(time);
        long count = Marshal.size(messages, "messages");
        return setting((pointer, marshal, error) ->
            Native.kmip_envelope_set_reuse_data_key(pointer, count, ms, error));
    }

    /**
     * How many bytes of data a data key reused by {@link #reuseDataKey}
     * seals: 1 GiB by default, and more than 1 TiB counts as 1 TiB. A message
     * that would pass it gets a new data key; the size of a stream counts at
     * its end. Zero turns the reuse off.
     *
     * @param bytes how many bytes
     * @return this envelope
     */
    public Envelope reuseDataKeyBytes(long bytes) {
        long count = Marshal.size(bytes, "bytes");
        return setting((pointer, marshal, error) ->
            Native.kmip_envelope_set_reuse_data_key_bytes(pointer, count, error));
    }

    /**
     * Keeps up to {@code entries} data keys the KMS opened, each for at most
     * {@code time}. Off by default; zero for either turns it off. A KMS key
     * revoked, or a permission withdrawn, still opens until the time passes,
     * or {@link #clearDataKeys}; and the keys kept open for every client the
     * envelope is used with. What it costs in safety: docs/envelope.md.
     *
     * @param entries how many keys
     * @param time for how long each; under a millisecond counts as one
     * @return this envelope
     * @throws IllegalArgumentException if either is negative
     */
    public Envelope cacheDataKeys(long entries, Duration time) {
        long ms = millis(time);
        long count = Marshal.size(entries, "entries");
        return setting((pointer, marshal, error) ->
            Native.kmip_envelope_set_cache_data_keys(pointer, count, ms, error));
    }

    /**
     * Erases the data keys kept to seal and to open with, without waiting for
     * the calls running: the next message of each kind asks the KMS. For when
     * the KMS key was revoked or a permission withdrawn.
     */
    public void clearDataKeys() {
        change((pointer, marshal, error) -> Native.kmip_envelope_clear_data_keys(pointer, error));
    }

    /** A time of the settings in milliseconds: zero, which is off, only if it is zero. */
    static long millis(Duration time) {
        if (time.isNegative()) {
            throw new IllegalArgumentException("time is negative: " + time);
        }
        return time.isZero() ? 0 : ClientOptions.millis(time);
    }

    @FunctionalInterface
    private interface Setting {
        int apply(MemorySegment envelope, Marshal marshal, MemorySegment error);
    }

    private Envelope setting(Setting setting) {
        refuseInCall();
        lock.writeLock().lock();
        try {
            return change(setting);
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** Fails in a function that a call of this envelope on this thread is calling: it would wait for that call. */
    private void refuseInCall() {
        if (lock.getReadHoldCount() > 0) {
            throw new IllegalStateException("the envelope is in a call on this thread: a function the library "
                + "calls (a stream, trace, request hook, transport) cannot close it or change its settings");
        }
    }

    /**
     * One change at a time, and none while the envelope is freed. A setting
     * has the lock by then: clearing the data keys, which does not take it,
     * waits for neither the calls running nor what waits for them.
     */
    private Envelope change(Setting setting) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            synchronized (handle) {
                KmipException.check(setting.apply(handle.get("envelope"), marshal, error), error);
            }
            return this;
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    @FunctionalInterface
    interface Body<T> {
        T run(MemorySegment envelope, MemorySegment client, Marshal marshal, MemorySegment error);
    }

    /** A call with the envelope shared and the client held. */
    <T> T call(Client client, Body<T> body) {
        Objects.requireNonNull(client, "client");
        lock.readLock().lock();
        try {
            return client.with(() -> {
                try (Marshal marshal = new Marshal()) {
                    return body.run(handle.get("envelope"), client.pointer(), marshal, marshal.pointer());
                }
            });
        } finally {
            lock.readLock().unlock();
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Seals {@code data}, bound to {@code context}, with one <em>Encrypt</em> of
     * the client.
     *
     * @param client the client, its own or one of a pool
     * @param data the data
     * @param context bytes of the caller's, not stored, needed to open
     * @return the sealed data
     * @throws KmipException if it cannot be sealed
     */
    public byte[] seal(Client client, byte[] data, byte[] context) {
        Objects.requireNonNull(data, "data");
        return call(client, (envelope, pointer, marshal, error) -> {
            MemorySegment buffer = marshal.sized(Structs.KMIP_BUFFER);
            try {
                KmipException.check(Native.kmip_envelope_seal(envelope, pointer, marshal.cBytes(data), data.length,
                    bytes(marshal, context), length(context), buffer, error), error);
                byte[] sealed = Read.buffer(buffer);
                return sealed == null ? new byte[0] : sealed;
            } finally {
                Native.kmip_buffer_free(buffer);
            }
        });
    }

    /**
     * Opens {@code sealed}, which must have been sealed with {@code context},
     * with one <em>Decrypt</em> of the client (none if its data key is in the
     * cache). The array returned is the caller's to erase.
     *
     * @param client the client, its own or one of a pool
     * @param sealed the sealed data
     * @param context the context it was sealed with
     * @return the data
     * @throws KmipException {@link ErrorKind#INTEGRITY} if the data was changed,
     *     or the context or the key is another
     */
    public byte[] open(Client client, byte[] sealed, byte[] context) {
        Objects.requireNonNull(sealed, "sealed");
        return call(client, (envelope, pointer, marshal, error) -> {
            MemorySegment buffer = marshal.sized(Structs.KMIP_BUFFER);
            try {
                KmipException.check(Native.kmip_envelope_open(envelope, pointer, marshal.cBytes(sealed),
                    sealed.length, bytes(marshal, context), length(context), buffer, error), error);
                byte[] opened = Read.buffer(buffer);
                return opened == null ? new byte[0] : opened;
            } finally {
                Read.wipeBuffer(buffer);
                Native.kmip_buffer_free(buffer);
            }
        });
    }

    /**
     * {@link #rewrap(Client, byte[], Id)} with the text of the identifier.
     *
     * @param client the client
     * @param sealed the sealed data
     * @param newKey the <em>Unique Identifier</em> of the new KMS key
     * @return the sealed data for the new key
     * @throws KmipException if it cannot be rewrapped
     */
    public byte[] rewrap(Client client, byte[] sealed, String newKey) {
        return rewrap(client, sealed, Id.of(newKey));
    }

    /**
     * The same sealed data for the KMS key {@code newKey}: only its key part
     * changes, the data is copied, and the context is not needed. Its key must
     * be one this envelope accepts.
     *
     * @param client the client
     * @param sealed the sealed data
     * @param newKey the <em>Unique Identifier</em> of the new KMS key
     * @return the sealed data for the new key
     * @throws KmipException if it cannot be rewrapped
     */
    public byte[] rewrap(Client client, byte[] sealed, Id newKey) {
        Objects.requireNonNull(sealed, "sealed");
        Objects.requireNonNull(newKey, "newKey");
        return call(client, (envelope, pointer, marshal, error) -> {
            MemorySegment buffer = marshal.sized(Structs.KMIP_BUFFER);
            try {
                KmipException.check(Native.kmip_envelope_rewrap(envelope, pointer, marshal.cBytes(sealed),
                    sealed.length, marshal.cId(newKey, "newKey"), buffer, error), error);
                return Read.buffer(buffer);
            } finally {
                Native.kmip_buffer_free(buffer);
            }
        });
    }

    /**
     * Seals what {@code in} gives until its end to {@code out}, a segment at a
     * time. Neither is closed.
     *
     * @param client the client
     * @param in the data
     * @param out where the sealed data goes
     * @param context bytes of the caller's, not stored, needed to open
     * @throws IOException if {@code in} or {@code out} fails
     * @throws KmipException if it cannot be sealed
     */
    public void sealStream(Client client, InputStream in, OutputStream out, byte[] context) throws IOException {
        stream(client, in, out, context, true);
    }

    /**
     * Opens what {@code in} gives to {@code out}, a segment at a time.
     * <strong>Bytes are written to {@code out} before the end is
     * verified</strong>: if this throws, discard everything it wrote.
     * {@link #openFile} does that for files.
     *
     * @param client the client
     * @param in the sealed data
     * @param out where the data goes
     * @param context the context it was sealed with
     * @throws IOException if {@code in} or {@code out} fails
     * @throws KmipException {@link ErrorKind#INTEGRITY} if the data was changed,
     *     or the context or the key is another
     */
    public void openStream(Client client, InputStream in, OutputStream out, byte[] context) throws IOException {
        stream(client, in, out, context, false);
    }

    private void stream(Client client, InputStream in, OutputStream out, byte[] context, boolean seal)
            throws IOException {
        Objects.requireNonNull(in, "in");
        Objects.requireNonNull(out, "out");
        Streams streams = new Streams(in, out);
        MemorySegment user = Upcalls.register(streams);
        try {
            call(client, (envelope, pointer, marshal, error) -> {
                int status = seal
                    ? Native.kmip_envelope_seal_stream(envelope, pointer, Streams.READ, user, Streams.WRITE, user,
                        bytes(marshal, context), length(context), error)
                    : Native.kmip_envelope_open_stream(envelope, pointer, Streams.READ, user, Streams.WRITE, user,
                        bytes(marshal, context), length(context), error);
                if (status != 0 && streams.failure != null) {
                    if (streams.failure instanceof KmipException failure) {
                        // It is of another call: what was sent, the envelope says.
                        KmipException whole = KmipException.of(status, error.get(ADDRESS, 0));
                        whole.initCause(failure);
                        Native.kmip_error_free(error.get(ADDRESS, 0));
                        throw whole;
                    }
                    // The stream's own failure is what is thrown: the library's goes.
                    Native.kmip_error_free(error.get(ADDRESS, 0));
                    return null;
                }
                KmipException.check(status, error);
                return null;
            });
        } finally {
            Upcalls.unregister(user);
        }
        switch (streams.failure) {
            case null -> { }
            case IOException failure -> throw failure;
            case RuntimeException failure -> throw failure;
            case Error failure -> throw failure;
            default -> throw new IOException(streams.failure);
        }
    }

    /**
     * Seals the file {@code source} into the file {@code target}, written to a
     * new file beside it and renamed at the end: whole or not at all. If all
     * that fails is to write that rename to the disk (Unix), the error says
     * that {@code target} was replaced.
     *
     * @param client the client
     * @param source the data
     * @param target where the sealed data goes
     * @param context bytes of the caller's, not stored, needed to open
     * @throws KmipException if it cannot be sealed, or a file cannot be read or
     *     written ({@link ErrorKind#CONFIGURATION})
     */
    public void sealFile(Client client, Path source, Path target, byte[] context) {
        file(client, source, target, context, true);
    }

    /**
     * Opens the file {@code source} into the file {@code target}. The data is
     * written to a new file beside {@code target} that only its owner may read
     * (on Unix), renamed to {@code target} only once the last segment is
     * verified: a failure leaves {@code target} as it was and removes what was
     * written, but for the one after the rename, whose error says that
     * {@code target} was replaced.
     *
     * @param client the client
     * @param source the sealed data
     * @param target where the data goes
     * @param context the context it was sealed with
     * @throws KmipException {@link ErrorKind#INTEGRITY} if the data was changed,
     *     or the context or the key is another
     */
    public void openFile(Client client, Path source, Path target, byte[] context) {
        file(client, source, target, context, false);
    }

    private void file(Client client, Path source, Path target, byte[] context, boolean seal) {
        String from = source.toString();
        String to = target.toString();
        call(client, (envelope, pointer, marshal, error) -> {
            MemorySegment s = marshal.cText(from, "source");
            MemorySegment t = marshal.cText(to, "target");
            KmipException.check(seal
                ? Native.kmip_envelope_seal_file(envelope, pointer, s, t, bytes(marshal, context), length(context), error)
                : Native.kmip_envelope_open_file(envelope, pointer, s, t, bytes(marshal, context), length(context), error),
                error);
            return null;
        });
    }

    /**
     * {@link #rewrapFile(Client, Path, Path, Id)} with the text of the identifier.
     *
     * @param client the client
     * @param source the sealed data
     * @param target where the rewrapped data goes
     * @param newKey the <em>Unique Identifier</em> of the new KMS key
     * @throws KmipException if it cannot be rewrapped
     */
    public void rewrapFile(Client client, Path source, Path target, String newKey) {
        rewrapFile(client, source, target, Id.of(newKey));
    }

    /**
     * {@link #rewrap(Client, byte[], Id)} of the file {@code source} into the file {@code target},
     * which may be {@code source}: whole or not at all. An error after the
     * rename says that {@code target} was replaced. A target that is a link to
     * another file is an error.
     *
     * @param client the client
     * @param source the sealed data
     * @param target where the rewrapped data goes
     * @param newKey the <em>Unique Identifier</em> of the new KMS key
     * @throws KmipException if it cannot be rewrapped
     */
    public void rewrapFile(Client client, Path source, Path target, Id newKey) {
        Objects.requireNonNull(newKey, "newKey");
        String from = source.toString();
        String to = target.toString();
        call(client, (envelope, pointer, marshal, error) -> {
            KmipException.check(Native.kmip_envelope_rewrap_file(envelope, pointer, marshal.cText(from, "source"),
                marshal.cText(to, "target"), marshal.cId(newKey, "newKey"), error), error);
            return null;
        });
    }

    /**
     * Moves sealed files to this envelope's key, in place: what a rotation of
     * the KMS key needs. A file already under it is left alone; any other is
     * rewrapped, so its key must be one the envelope accepts ({@link #accept}).
     * The header of each file is read, every time, so a run that was stopped
     * goes on where it was when it is run again. A file that fails is in the
     * report with its error, and the others go on. A path given twice is done,
     * and counted, once.
     *
     * @param client the client
     * @param files the sealed files
     * @return how many were rewrapped or already done, and each that failed
     */
    public RewrapReport rewrapFiles(Client client, List<Path> files) {
        // A copy: another thread may change the list, and its size is told to C.
        List<Path> paths = List.copyOf(files);
        return call(client, (envelope, pointer, marshal, error) -> {
            MemorySegment texts = marshal.arena().allocate(ADDRESS, Math.max(paths.size(), 1));
            for (int index = 0; index < paths.size(); index++) {
                texts.setAtIndex(ADDRESS, index, marshal.cText(paths.get(index).toString(), "files"));
            }
            MemorySegment out = marshal.pointer();
            KmipException.check(Native.kmip_envelope_rewrap_files(envelope, pointer, texts, paths.size(),
                out, error), error);
            MemorySegment report = out.get(ADDRESS, 0);
            try {
                Map<Path, KmipException> failed = new LinkedHashMap<>();
                long count = Native.kmip_rewrap_report_failed_count(report);
                for (long index = 0; index < count; index++) {
                    failed.put(Path.of(Read.cText(Native.kmip_rewrap_report_failed_path(report, index))),
                        KmipException.lent(Native.kmip_rewrap_report_failed_error(report, index)));
                }
                return new RewrapReport(Native.kmip_rewrap_report_rewrapped(report),
                    Native.kmip_rewrap_report_already(report), Collections.unmodifiableMap(failed));
            } finally {
                Native.kmip_rewrap_report_free(report);
            }
        });
    }

    /**
     * What {@code sealed} says of itself: the KMS key it names and its sizes,
     * without the KMS.
     *
     * @param sealed the sealed data
     * @return what it says
     * @throws KmipException {@link ErrorKind#INTEGRITY} if it is not sealed data
     */
    public static SealedInfo info(byte[] sealed) {
        Objects.requireNonNull(sealed, "sealed");
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_envelope_info(marshal.cBytes(sealed), sealed.length, out, error), error);
            return info(out.get(ADDRESS, 0));
        }
    }

    /**
     * {@link #info(byte[])} of a file.
     *
     * @param file the sealed file
     * @return what it says
     * @throws KmipException {@link ErrorKind#INTEGRITY} if it is not sealed data
     */
    public static SealedInfo info(Path file) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_envelope_info_file(marshal.cText(file.toString(), "file"), out, error),
                error);
            return info(out.get(ADDRESS, 0));
        }
    }

    private static final long INFO_KEY = Layouts.offset(Structs.KMIP_SEALED_INFO, "key");
    private static final long INFO_SEGMENT = Layouts.offset(Structs.KMIP_SEALED_INFO, "segment_size");
    private static final long INFO_HEADER = Layouts.offset(Structs.KMIP_SEALED_INFO, "header_size");
    private static final long INFO_SEALED = Layouts.offset(Structs.KMIP_SEALED_INFO, "sealed_size");
    private static final long INFO_PLAINTEXT = Layouts.offset(Structs.KMIP_SEALED_INFO, "plaintext_size");

    private static SealedInfo info(MemorySegment pointer) {
        try {
            MemorySegment info = pointer.reinterpret(Structs.KMIP_SEALED_INFO.byteSize());
            return new SealedInfo(Read.cText(info.get(ADDRESS, INFO_KEY)),
                Integer.toUnsignedLong(info.get(JAVA_INT, INFO_SEGMENT)), info.get(JAVA_LONG, INFO_HEADER),
                info.get(JAVA_LONG, INFO_SEALED), info.get(JAVA_LONG, INFO_PLAINTEXT));
        } finally {
            Native.kmip_sealed_info_free(pointer);
        }
    }

    private static MemorySegment bytes(Marshal marshal, byte[] bytes) {
        return bytes == null ? MemorySegment.NULL : marshal.cBytes(bytes);
    }

    private static long length(byte[] bytes) {
        return bytes == null ? 0 : bytes.length;
    }

    /**
     * Whether it is closed. From 1.3.0 on.
     *
     * @return whether it is closed
     */
    public boolean isClosed() {
        return handle.isClosed();
    }

    /**
     * Frees the envelope and the data keys it kept. Waits for the calls running.
     *
     * @throws IllegalStateException if called from a function the library
     *     called during a call of this envelope (a stream, a trace)
     */
    @Override
    public void close() {
        refuseInCall();
        lock.writeLock().lock();
        try {
            synchronized (handle) {
                handle.close();
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** The streams of a call, reached by the library's callbacks on the calling thread. */
    private static final class Streams {
        static final MemorySegment READ = stub("read", Native.KMIP_READ_FUNCTION);
        static final MemorySegment WRITE = stub("write", Native.KMIP_WRITE_FUNCTION);

        final InputStream in;
        final OutputStream out;
        Throwable failure;
        byte[] chunk = new byte[0];

        Streams(InputStream in, OutputStream out) {
            this.in = in;
            this.out = out;
        }

        private static MemorySegment stub(String name, java.lang.foreign.FunctionDescriptor descriptor) {
            try {
                return Library.upcall(java.lang.invoke.MethodHandles.lookup()
                    .findStatic(Streams.class, name, descriptor.toMethodType()), descriptor);
            } catch (ReflectiveOperationException missing) {
                throw new IllegalStateException(missing);
            }
        }

        static int read(MemorySegment user, MemorySegment buffer, long capacity, MemorySegment read) {
            try {
                Streams streams = (Streams) Upcalls.target(user);
                int wanted = (int) Math.min(capacity, 1 << 20);
                if (streams.chunk.length < wanted) {
                    streams.chunk = new byte[wanted];
                }
                int got;
                try {
                    got = streams.in.read(streams.chunk, 0, wanted);
                } catch (Throwable failure) { // the caller's, thrown again once the call returns
                    // It may have given a part before it failed.
                    Arrays.fill(streams.chunk, (byte) 0);
                    streams.failure = failure;
                    return 1;
                }
                got = Math.max(got, 0);
                MemorySegment.copy(streams.chunk, 0, buffer.reinterpret(capacity), JAVA_BYTE, 0, got);
                Arrays.fill(streams.chunk, 0, got, (byte) 0);
                read.reinterpret(Long.BYTES).set(JAVA_LONG, 0, got);
                return 0;
            } catch (Throwable failure) {
                return 2;
            }
        }

        static int write(MemorySegment user, MemorySegment bytes, long length) {
            try {
                Streams streams = (Streams) Upcalls.target(user);
                byte[] copy = bytes.reinterpret(length).toArray(JAVA_BYTE);
                try {
                    streams.out.write(copy);
                } catch (Throwable failure) { // the caller's, thrown again once the call returns
                    streams.failure = failure;
                    return 1;
                } finally {
                    Arrays.fill(copy, (byte) 0);
                }
                return 0;
            } catch (Throwable failure) {
                return 2;
            }
        }
    }
}
