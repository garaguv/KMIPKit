package io.github.kmipkit.verify.checks;

import io.github.kmipkit.Client;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.RewrapReport;
import io.github.kmipkit.SealedInfo;
import io.github.kmipkit.Verdict;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Options;
import io.github.kmipkit.verify.Session;
import io.github.kmipkit.verify.Transport;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.SequenceInputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

/**
 * Envelope encryption ({@link Envelope}, docs/envelope.md) against the
 * server: data sealed here with a data key that a KMS key protects with
 * Encrypt and Decrypt in AES-GCM, opened again, refused when changed, and
 * moved to another KMS key, one message or a folder of files at once. The
 * library does the work: a check that does not pass says what a program that
 * seals data cannot do on this server.
 *
 * <p>The counterpart of verifications/runners/rust/src/checks/envelope.rs: the same
 * checks, in the same order, with the same rows, variants and texts.
 */
public final class Envelopes {
    private Envelopes() {}

    private static final Area AREA = Area.ENVELOPE;

    /** What the server has to have for any of it. */
    static final List<String> NEEDS = List.of("Encrypt", "Decrypt");

    /** The data the checks seal. */
    private static final byte[] PLAINTEXT = Kit.text("kmipkit envelope");
    /** The context the data is sealed with. */
    private static final byte[] CONTEXT = Kit.text("table=users;column=iban");

    public static void run(Session s) {
        // [data-envelope/seal-and-open]
        // What is sealed with a new data key, which a key of the KMS encrypts, is opened again.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //   </RequestPayload>
        s.checkIf(AREA, "Envelope: seal and open", "an Active AES-256 key",
            "Create; Activate; Encrypt (the data key, AES-GCM); Decrypt", NEEDS, s1 -> {
                try (Envelope envelope = new Envelope(kmsKey(s1))) {
                    byte[] sealed = seal(s1, envelope);
                    byte[] opened = step(s1, "Open", c -> envelope.open(c, sealed, CONTEXT));
                    Session.ensure(Arrays.equals(opened, PLAINTEXT), "the data opened is not the data sealed");
                }
            });
        // [data-envelope/a-changed-byte-or-another-context]
        // Sealed data are refused if one byte changes, or if they are opened for something else
        // than they were sealed for.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Decrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
        //   </RequestPayload>
        s.checkIf(AREA, "Envelope: a changed byte or another context is refused", "an Active AES-256 key",
            "Create; Activate; Encrypt; Decrypt (twice)", NEEDS, s1 -> {
                try (Envelope envelope = new Envelope(kmsKey(s1))) {
                    byte[] sealed = seal(s1, envelope);
                    refused(s1, "Open with another context", c -> envelope.open(c, sealed, Kit.text("another context")));
                    sealed[sealed.length - 1] ^= 1;
                    refused(s1, "Open of a changed byte", c -> envelope.open(c, sealed, CONTEXT));
                }
            });
        // [data-envelope/rewrap-to-another-key]
        // The data key goes to another key of the KMS, and the data are opened with it without
        // being encrypted again.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //   </RequestPayload>
        s.checkIf(AREA, "Envelope: rewrap to another key", "two Active AES-256 keys",
            "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt", NEEDS, s1 -> {
                String firstKey = kmsKey(s1);
                String secondKey = kmsKey(s1);
                try (Envelope first = new Envelope(firstKey); Envelope second = new Envelope(secondKey)) {
                    byte[] sealed = seal(s1, first);
                    byte[] rewrapped = step(s1, "Rewrap", c -> first.rewrap(c, sealed, secondKey));
                    byte[] opened = step(s1, "Open with the second key", c -> second.open(c, rewrapped, CONTEXT));
                    Session.ensure(Arrays.equals(opened, PLAINTEXT),
                        "the data opened after the rewrap is not the data sealed");
                }
            });
        // [data-envelope/rewrap-of-files-resumable]
        // Files that are moved to another key of the KMS, and a run that was stopped goes on where
        // it was.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Decrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
        //   </RequestPayload>
        s.checkIf(AREA, "Envelope: rewrap of files, resumable",
            "three files sealed with one Active AES-256 key, moved to another",
            "Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); Decrypt", NEEDS,
            s1 -> inAFolder(s1, Envelopes::rewrapFiles));
        // [data-envelope/the-two-suites]
        // Both formats of sealed data are opened, and each has the size that is documented.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //   </RequestPayload>
        s.checkIf(AREA, "Envelope: the two suites", "an Active AES-256 key",
            "Create; Activate; Encrypt and Decrypt (for each suite)", NEEDS, Envelopes::theTwoSuites);
        // [data-envelope/a-data-key-used-again]
        // Five messages with one data key ask the KMS to encrypt once, and the five are opened.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //   </RequestPayload>
        s.checkIf(AREA, "Envelope: a data key used again", "5 messages with one data key",
            "Create; Activate; Encrypt (one data key); Decrypt (5 times)", NEEDS, Envelopes::dataKeyUsedAgain);
        // [data-envelope/streams-read-in-pieces]
        // A stream of any size, read in pieces of any length, is opened as it was, and is refused
        // in another context.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000000010"/>
        //   </RequestPayload>
        s.checkIf(AREA, "Envelope: streams read in pieces", "the 11 sizes of the common test",
            "Create; Activate; Encrypt; Decrypt (for each size)", NEEDS, Envelopes::streamsInPieces);
        // An OutputStream takes all it is given, or fails (docs/languages.md, note 24).
        // [data-envelope/a-writer-that-takes-a-part-each-time]
        // A destination that takes a part of what it is given each time has it all at the end.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //   </RequestPayload>
        s.notRun(AREA, "Envelope: a writer that takes a part each time", "100000 bytes, 1000 at most each time",
            "Create; Activate; Encrypt; Decrypt", "Java has no such thing");
        // [data-envelope/a-writer-that-fails]
        // When the destination fails, the program has its error, and not one of the library.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //   </RequestPayload>
        s.checkIf(AREA, "Envelope: a writer that fails", "after 1000 bytes of 100000",
            "Create; Activate; Encrypt", NEEDS, Envelopes::writerThatFails);
        // [data-envelope/a-reader-that-fails]
        // When the source fails, the program has its error, and not one of the library.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //   </RequestPayload>
        s.checkIf(AREA, "Envelope: a reader that fails", "after 1000 bytes",
            "Create; Activate; Encrypt", NEEDS, Envelopes::readerThatFails);
        // [data-envelope/data-keys-forgotten-in-the-middle]
        // A stream that began goes on though the program tells the envelope to forget its data
        // keys.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //   </RequestPayload>
        s.checkIf(AREA, "Envelope: data keys forgotten in the middle of a stream",
            "a writer that forgets them each time", "Create; Activate; Encrypt; Decrypt", NEEDS,
            Envelopes::clearedFromAStream);
        // [data-envelope/a-large-file]
        // A file of --file-size bytes is sealed and opened in pieces, the same. In another context
        // it is refused, and nothing is left of it.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //   </RequestPayload>
        s.checkIf(AREA, "Envelope: a large file", "of --file-size bytes",
            "Create; Activate; Encrypt; Decrypt (twice)", NEEDS, s1 -> inAFolder(s1, Envelopes::largeFile));
        // [data-envelope/the-same-file-twice-in-a-rewrap]
        // A file that is named twice is moved once, and one that is no sealed data is told as a
        // failure each time.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Decrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
        //   </RequestPayload>
        s.checkIf(AREA, "Envelope: the same file twice in a rewrap", "with a file that is no sealed data, twice",
            "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key)", NEEDS,
            s1 -> inAFolder(s1, Envelopes::sameFileTwice));
    }

    /**
     * Seals three files with one key, rewraps them to another, and runs the
     * rewrap again.
     */
    private static void rewrapFiles(Session s, Path folder) throws Fail {
        String oldKey = kmsKey(s);
        String newKey = kmsKey(s);
        try (Envelope first = new Envelope(oldKey); Envelope moving = new Envelope(newKey).accept(oldKey)) {
            List<Path> files = new ArrayList<>();
            try {
                for (int index = 0; index < 3; index++) {
                    Path file = folder.resolve(index + ".sealed");
                    Files.write(file, seal(s, first));
                    files.add(file);
                }
            } catch (IOException e) {
                throw ofTheDisk(e);
            }
            RewrapReport report = step(s, "Rewrap the files", c -> moving.rewrapFiles(c, files));
            if (!report.failed().isEmpty()) {
                Map.Entry<Path, KmipException> one = report.failed().entrySet().iterator().next();
                throw Fail.wrong(report.failed().size() + " of the files failed, " + one.getKey() + ": "
                    + one.getValue().getMessage());
            }
            Session.ensure(report.rewrapped() == files.size(),
                () -> report.rewrapped() + " files rewrapped of " + files.size());
            RewrapReport again = step(s, "Rewrap the files again", c -> moving.rewrapFiles(c, files));
            Session.ensure(again.rewrapped() == 0 && again.failed().isEmpty(),
                () -> "the second run rewrapped " + again.rewrapped() + " files and failed " + again.failed().size());
            byte[] sealed;
            try {
                sealed = Files.readAllBytes(files.get(0));
            } catch (IOException e) {
                throw ofTheDisk(e);
            }
            try (Envelope onlyNew = new Envelope(newKey)) {
                byte[] opened = step(s, "Open with the new key", c -> onlyNew.open(c, sealed, CONTEXT));
                Session.ensure(Arrays.equals(opened, PLAINTEXT), "a file opened after the rewrap is not the data sealed");
            }
        }
    }

    /** A check with a folder for its files, removed when it ends. */
    @FunctionalInterface
    interface WithFolder {
        void run(Session s, Path folder) throws Fail, IOException;
    }

    static void inAFolder(Session s, WithFolder check) throws Fail {
        Path folder = null;
        try {
            folder = Files.createTempDirectory("kmipkit-interop-");
            check.run(s, folder);
        } catch (IOException e) {
            throw ofTheDisk(e);
        } finally {
            if (folder != null) {
                delete(folder);
            }
        }
    }

    /** A failure of the disk of this side. */
    static Fail ofTheDisk(IOException e) {
        return Fail.wrong("a file of this program: " + e.getMessage());
    }

    private static void theTwoSuites(Session s) throws Fail {
        String key = kmsKey(s);
        long[] takes = {16, 28};
        for (int index = 0; index < takes.length; index++) {
            int suite = index + 1;
            long expected = takes[index];
            // Who opens does not say which: the data does.
            try (Envelope envelope = new Envelope(key).suite(suite); Envelope opening = new Envelope(key)) {
                byte[] sealed = seal(s, envelope);
                SealedInfo info = s.step("Read the header", () -> Envelope.info(sealed));
                // The tag of its only segment and, in the suite 2, the nonce.
                long more = info.sealedSize() - info.headerSize() - info.plaintextSize();
                Session.ensure(more == expected,
                    () -> "the suite " + suite + " takes " + more + " bytes in a segment, not " + expected);
                byte[] opened = step(s, "Open", c -> opening.open(c, sealed, CONTEXT));
                Session.ensure(Arrays.equals(opened, PLAINTEXT),
                    () -> "what was sealed with the suite " + suite + " is not what was opened");
            }
        }
    }

    private static void dataKeyUsedAgain(Session s) throws Fail {
        try (Envelope envelope = new Envelope(kmsKey(s)).reuseDataKey(5, Duration.ofMinutes(1))) {
            AtomicInteger encrypts = new AtomicInteger();
            s.client().setRequestHook(message -> {
                for (Item item : message.childrenWith(Tag.BATCH_ITEM)) {
                    if (Kit.childEnumeration(item, Tag.OPERATION) == Operation.ENCRYPT) {
                        encrypts.incrementAndGet();
                    }
                }
                return Verdict.send();
            });
            List<byte[]> messages = new ArrayList<>();
            try {
                for (int i = 0; i < 5; i++) {
                    messages.add(seal(s, envelope));
                }
            } finally {
                // The connection has the hook: nothing else has to inherit it.
                s.reconnect();
            }
            Session.ensure(encrypts.get() == 1,
                () -> "5 messages asked the server to encrypt " + encrypts + " data keys, not 1");
            for (byte[] sealed : messages) {
                byte[] opened = step(s, "Open", c -> envelope.open(c, sealed, CONTEXT));
                Session.ensure(Arrays.equals(opened, PLAINTEXT), "a message is not what was sealed");
            }
        }
    }

    /** {@code size} bytes: 0, 1, 2... 255, 0... */
    private static byte[] data(int size) {
        byte[] data = new byte[size];
        for (int i = 0; i < size; i++) {
            data[i] = (byte) i;
        }
        return data;
    }

    /**
     * A line of the common case envelope_streams_in_pieces
     * (tests/common/cases.txt): the size of a segment and of the data, the most
     * bytes of a read, and the context.
     */
    private record StreamCase(int segment, int size, int most, byte[] context) {
        @Override
        public String toString() {
            return segment + " " + size + " " + most + " " + HexFormat.of().formatHex(context);
        }

        static List<StreamCase> all() throws Fail {
            List<StreamCase> all = new ArrayList<>();
            try (InputStream file = Envelopes.class.getResourceAsStream("/cases.txt")) {
                String list = new String(file.readAllBytes(), StandardCharsets.UTF_8);
                String own = list.split("\ncase envelope_streams_in_pieces\n", 2)[1].split("\ncase ", 2)[0];
                for (String line : own.lines().filter(one -> one.startsWith("data ")).toList()) {
                    String[] of = line.split(" ");
                    all.add(new StreamCase(Integer.parseInt(of[1]), Integer.parseInt(of[2]), Integer.parseInt(of[3]),
                        of[4].equals("-") ? new byte[0] : HexFormat.of().parseHex(of[4])));
                }
            } catch (IOException e) {
                throw ofTheDisk(e);
            }
            return all;
        }
    }

    /** Gives at most {@code most} bytes in each read. */
    private static InputStream pieces(byte[] data, int most) {
        return new FilterInputStream(new ByteArrayInputStream(data)) {
            @Override
            public int read(byte[] buffer, int offset, int length) throws IOException {
                return super.read(buffer, offset, Math.min(length, most));
            }
        };
    }

    private static void streamsInPieces(Session s) throws Fail {
        String key = kmsKey(s);
        List<StreamCase> cases = StreamCase.all();
        Session.ensure(cases.size() == 11, () -> cases.size() + " sizes in the common test, not 11");
        for (StreamCase one : cases) {
            try (Envelope envelope = new Envelope(key).segmentSize(one.segment)) {
                byte[] plain = data(one.size);
                byte[] sealed = stream(s, "Seal", envelope::sealStream, pieces(plain, one.most), one.context);
                byte[] opened = stream(s, "Open", envelope::openStream, pieces(sealed, one.most), one.context);
                Session.ensure(Arrays.equals(opened, plain), () -> one + ": what was opened is not what was sealed");
                SealedInfo info = s.step("Read the header", () -> Envelope.info(sealed));
                Session.ensure(info.segmentSize() == one.segment && info.plaintextSize() == one.size,
                    () -> one + ": the header says others");
                refused(s, "Open with a byte more of context",
                    c -> envelope.open(c, sealed, Arrays.copyOf(one.context, one.context.length + 1)));
            }
        }
    }

    /** {@link Envelope#sealStream} or {@link Envelope#openStream}. */
    @FunctionalInterface
    private interface Streaming {
        void run(Client client, InputStream in, OutputStream out, byte[] context) throws IOException;
    }

    /** Seals or opens a stream on the client of the session: what comes out. */
    private static byte[] stream(Session s, String step, Streaming call, InputStream in, byte[] context) throws Fail {
        return step(s, step, c -> {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try {
                call.run(c, in, out, context);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            return out.toByteArray();
        });
    }

    /** What is sealed has to fail with this failure, or with one it caused. */
    private static void fails(Session s, Envelope envelope, InputStream in, OutputStream out, IOException expected)
            throws Fail {
        Client client = s.client();
        try {
            envelope.sealStream(client, in, out, new byte[0]);
        } catch (IOException | KmipException e) {
            KmipException.from(e).ifPresent(s::keep);
            for (Throwable cause = e; cause != null; cause = cause.getCause()) {
                if (cause == expected) {
                    return;
                }
            }
            throw Fail.wrong("the error does not say \"" + expected.getMessage() + "\": " + e);
        }
        throw Fail.wrong("it did not fail with \"" + expected.getMessage() + "\"");
    }

    private static void writerThatFails(Session s) throws Fail {
        IOException full = new IOException("the disk is full");
        try (Envelope envelope = new Envelope(kmsKey(s))) {
            fails(s, envelope, new ByteArrayInputStream(data(100000)), new OutputStream() {
                private int left = 1000;

                @Override
                public void write(int one) throws IOException {
                    if (left-- == 0) {
                        throw full;
                    }
                }
            }, full);
        }
    }

    private static void readerThatFails(Session s) throws Fail {
        IOException cut = new IOException("the line was cut");
        InputStream failing = new InputStream() {
            @Override
            public int read() throws IOException {
                throw cut;
            }
        };
        try (Envelope envelope = new Envelope(kmsKey(s))) {
            fails(s, envelope, new SequenceInputStream(new ByteArrayInputStream(data(1000)), failing),
                OutputStream.nullOutputStream(), cut);
        }
    }

    private static void clearedFromAStream(Session s) throws Fail {
        try (Envelope envelope = new Envelope(kmsKey(s)).reuseDataKey(10, Duration.ofMinutes(1))) {
            byte[] plain = data(1000);
            byte[] sealed = stream(s, "Seal", (client, in, out, context) ->
                envelope.sealStream(client, in, new FilterOutputStream(out) {
                    @Override
                    public void write(byte[] bytes, int offset, int length) throws IOException {
                        envelope.clearDataKeys();
                        out.write(bytes, offset, length);
                    }
                }, context), new ByteArrayInputStream(plain), new byte[0]);
            byte[] opened = step(s, "Open", c -> envelope.open(c, sealed, new byte[0]));
            Session.ensure(Arrays.equals(opened, plain), "what was opened is not what was sealed");
        }
    }

    private static void largeFile(Session s, Path folder) throws Fail, IOException {
        Path plain = folder.resolve("plain");
        Path sealed = folder.resolve("sealed");
        Path opened = folder.resolve("opened");
        Path none = folder.resolve("none");
        // Up to 1 GiB, so not in memory.
        byte[] piece = data(1 << 16);
        try (OutputStream out = Files.newOutputStream(plain)) {
            for (long left = Transport.numberOption("file-size", 5 * 1024 * 1024 + 1, Options.MAX_FILE_SIZE,
                    "a number"); left > 0; left -= piece.length) {
                out.write(piece, 0, (int) Math.min(left, piece.length));
            }
        }
        byte[] context = Kit.text("a file");
        try (Envelope envelope = new Envelope(kmsKey(s))) {
            Client sealing = s.client();
            s.run("Seal", () -> envelope.sealFile(sealing, plain, sealed, context));
            Client opening = s.client();
            s.run("Open", () -> envelope.openFile(opening, sealed, opened, context));
            Session.ensure(Files.mismatch(plain, opened) == -1,
                "the file that was opened is not the one that was sealed");
            refused(s, "Open with another context", c -> {
                envelope.openFile(c, sealed, none, Kit.text("another"));
                return null;
            });
            Session.ensure(!Files.exists(none), "a file that does not open was left");
        }
    }

    private static void sameFileTwice(Session s, Path folder) throws Fail, IOException {
        String oldKey = kmsKey(s);
        Path sealed = folder.resolve("sealed");
        Path broken = folder.resolve("broken");
        try (Envelope old = new Envelope(oldKey); Envelope moving = new Envelope(kmsKey(s)).accept(oldKey)) {
            Files.write(sealed, seal(s, old));
            Files.writeString(broken, "no sealed data");
            RewrapReport report =
                step(s, "Rewrap the files", c -> moving.rewrapFiles(c, List.of(sealed, broken, sealed, broken)));
            Session.ensure(report.rewrapped() == 1 && report.already() == 0 && report.failed().size() == 1,
                () -> "rewrapped, already and failed are (" + report.rewrapped() + ", " + report.already() + ", "
                    + report.failed().size() + "), not (1, 0, 1)");
        }
    }

    private static void delete(Path folder) {
        try (Stream<Path> paths = Files.walk(folder)) {
            paths.sorted(Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
        } catch (IOException e) {
            // Only a temporary folder is left behind.
        }
    }

    /** An Active AES-256 key that may Encrypt and Decrypt, destroyed when the check ends. */
    static String kmsKey(Session s) throws Fail {
        return Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
    }

    private static byte[] seal(Session s, Envelope envelope) throws Fail {
        return step(s, "Seal", c -> envelope.seal(c, PLAINTEXT, CONTEXT));
    }

    @FunctionalInterface
    interface Step<T> {
        T run(Client client);
    }

    /** A step of the envelope on the session's client. */
    static <T> T step(Session s, String step, Step<T> call) throws Fail {
        Client client = s.client();
        try {
            return call.run(client);
        } catch (KmipException e) {
            throw Session.fail(step, s.keep(e));
        }
    }

    /** What must be refused as not authentic, and not for another reason. */
    static void refused(Session s, String step, Step<byte[]> call) throws Fail {
        Client client = s.client();
        try {
            call.run(client);
        } catch (KmipException e) {
            if (s.keep(e).kind() == ErrorKind.INTEGRITY) {
                return;
            }
            throw Session.fail(step, e);
        }
        throw Fail.wrong(step + " was not refused");
    }
}
