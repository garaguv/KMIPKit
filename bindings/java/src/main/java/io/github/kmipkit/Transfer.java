package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.MemorySegment;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Moves the keys and other objects of a KMIP server to another ({@code
 * kmip_transfer} in C), with their attributes, state and links: a rehearsal, a
 * run that goes on after a stop, and a report with the old and the new
 * identifier of each.
 *
 * <pre>{@code
 * TransferOptions options = new TransferOptions().everything(true).wrappingKey("kek-in-old", "kek-in-new");
 * TransferReport rehearsal = Transfer.run(old, target, "old-kms", journal, options.dryRun(true));
 * TransferReport report = Transfer.run(old, target, "old-kms", journal, options.dryRun(false));
 * Files.writeString(Path.of("identifiers.csv"), report.csv());
 * }</pre>
 *
 * <p>docs/transfer.md has what is moved, what each way loses, how to put the
 * wrapping key in both servers and what does not work. It is not the migration
 * of crypto-agility, which moves data to a new key in one server.
 */
public final class Transfer {
    private Transfer() {}

    /**
     * Moves the objects of the server of {@code source} to that of {@code
     * target}. The source is only read. Neither client answers another thread
     * meanwhile.
     *
     * <p>An object that cannot be moved is in the report with its reason, and the
     * others go on; so is a connection that is lost once it has begun ({@link
     * TransferReport#stopped}).
     *
     * @param source the client of the server the objects are in
     * @param target the client of the one they go to
     * @param sourceName a name for the source, that you choose and keep: 1 to 64
     *     letters, digits, {@code -}, {@code _} or {@code .}; every object that is
     *     made has it in an <em>Alternative Name</em>, by which a later run knows it
     * @param journal a file with what was done, by identifiers and with no key:
     *     the same one to run it again after a stop; it is made if it does not exist
     * @param options what is moved, and how
     * @return what became of each object
     * @throws KmipException if none can be moved: {@link ErrorKind#CONFIGURATION}
     *     for a name, a journal or a wrapping key that cannot be used, and for a
     *     target that makes no objects; {@link ErrorKind#INVALID_ARGUMENT} if both
     *     clients are the same one, or if the options say neither {@link
     *     TransferOptions#everything} nor {@link TransferOptions#only}, or both; or
     *     the error of listing the source
     */
    public static TransferReport run(Client source, Client target, String sourceName, Path journal,
                                     TransferOptions options) {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(sourceName, "sourceName");
        Objects.requireNonNull(journal, "journal");
        TransferOptions said = options == null ? new TransferOptions() : options;
        if (source == target) {
            throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT, "source and target are the same client");
        }
        // Before either is held: waiting for the other here could be waiting for a
        // transfer that waits for the call this one is in.
        source.refuseReentry();
        target.refuseReentry();
        // Always in the same order, or two transfers in opposite directions would wait for each other.
        boolean sourceFirst = source.pointer().address() < target.pointer().address();
        Client first = sourceFirst ? source : target;
        Client second = sourceFirst ? target : source;
        return first.with(() -> second.with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment out = marshal.pointer();
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_transfer(source.pointer(), target.pointer(),
                    marshal.cText(sourceName, "sourceName"), marshal.cText(journal.toString(), "journal"),
                    said.write(marshal), out, error), error);
                MemorySegment report = out.get(ADDRESS, 0);
                try {
                    return TransferReport.read(report);
                } finally {
                    Native.kmip_transfer_report_free(report);
                }
            }
        }));
    }
}
