#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Verify.Checks;

/// <summary>
/// Envelope encryption (<see cref="Envelope"/>, docs/envelope.md) against the
/// server: data sealed here with a data key that a KMS key protects with
/// Encrypt and Decrypt in AES-GCM, opened again, refused when changed, and
/// moved to another KMS key, one message or a folder of files at once. The
/// library does the work: a check that does not pass says what a program
/// that seals data cannot do on this server.
///
/// The counterpart of verifications/runners/rust/src/checks/envelope.rs: the same
/// checks, in the same order, with the same rows, variants and texts.
/// </summary>
public static class Envelopes
{
    private const Area TableArea = Area.Envelope;

    /// <summary>What the server has to have for any of it.</summary>
    internal static readonly string[] Needs = ["Encrypt", "Decrypt"];

    /// <summary>The data the checks seal.</summary>
    private static readonly byte[] Plaintext = Kit.Text("kmipkit envelope");

    /// <summary>The context the data is sealed with.</summary>
    private static readonly byte[] Context = Kit.Text("table=users;column=iban");

    public static void Run(Session s)
    {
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
        s.CheckIf(TableArea, "Envelope: seal and open", "an Active AES-256 key",
            "Create; Activate; Encrypt (the data key, AES-GCM); Decrypt", Needs, s1 =>
            {
                using var envelope = new Envelope(KmsKey(s1));
                byte[] sealedData = Seal(s1, envelope);
                byte[] opened = Step(s1, "Open", c => envelope.Open(c, sealedData, Context));
                Session.Ensure(opened.AsSpan().SequenceEqual(Plaintext), "the data opened is not the data sealed");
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
        s.CheckIf(TableArea, "Envelope: a changed byte or another context is refused", "an Active AES-256 key",
            "Create; Activate; Encrypt; Decrypt (twice)", Needs, s1 =>
            {
                using var envelope = new Envelope(KmsKey(s1));
                byte[] sealedData = Seal(s1, envelope);
                Refused(s1, "Open with another context",
                    c => envelope.Open(c, sealedData, Kit.Text("another context")));
                sealedData[^1] ^= 1;
                Refused(s1, "Open of a changed byte", c => envelope.Open(c, sealedData, Context));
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
        s.CheckIf(TableArea, "Envelope: rewrap to another key", "two Active AES-256 keys",
            "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt", Needs, s1 =>
            {
                string firstKey = KmsKey(s1);
                string secondKey = KmsKey(s1);
                using var first = new Envelope(firstKey);
                using var second = new Envelope(secondKey);
                byte[] sealedData = Seal(s1, first);
                byte[] rewrapped = Step(s1, "Rewrap", c => first.Rewrap(c, sealedData, secondKey));
                byte[] opened = Step(s1, "Open with the second key", c => second.Open(c, rewrapped, Context));
                Session.Ensure(opened.AsSpan().SequenceEqual(Plaintext),
                    "the data opened after the rewrap is not the data sealed");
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
        s.CheckIf(TableArea, "Envelope: rewrap of files, resumable",
            "three files sealed with one Active AES-256 key, moved to another",
            "Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); Decrypt", Needs, s1 =>
            {
                using var folder = new Folder(s1);
                RewrapFiles(s1, folder);
            });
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
        s.CheckIf(TableArea, "Envelope: the two suites", "an Active AES-256 key",
            "Create; Activate; Encrypt and Decrypt (for each suite)", Needs, TheTwoSuites);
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
        s.CheckIf(TableArea, "Envelope: a data key used again", "5 messages with one data key",
            "Create; Activate; Encrypt (one data key); Decrypt (5 times)", Needs, ADataKeyUsedAgain);
        Streams(s);
        Files(s);
    }

    private static void TheTwoSuites(Session s)
    {
        string key = KmsKey(s);
        // Who opens does not say which: the data does.
        using var opening = new Envelope(key);
        foreach ((uint suite, ulong takes) in new[] { (1u, 16ul), (2u, 28ul) })
        {
            using var envelope = new Envelope(key).WithSuite(suite);
            byte[] sealedData = Seal(s, envelope);
            SealedInfo info = Step(s, "Read the header", _ => Envelope.Info(sealedData));
            // The tag of its only segment and, in the suite 2, the nonce.
            ulong more = info.SealedSize - info.HeaderSize - info.PlaintextSize;
            Session.Ensure(more == takes, () => $"the suite {suite} takes {more} bytes in a segment, not {takes}");
            byte[] opened = Step(s, "Open", c => opening.Open(c, sealedData, Context));
            Session.Ensure(opened.AsSpan().SequenceEqual(Plaintext),
                () => $"what was sealed with the suite {suite} is not what was opened");
        }
    }

    private static void ADataKeyUsedAgain(Session s)
    {
        using var envelope = new Envelope(KmsKey(s)).WithReuseDataKey(5, TimeSpan.FromSeconds(60));
        var all = new List<byte[]>();
        int encrypts = 0;
        s.Client().SetRequestHook(message =>
        {
            encrypts += message.ChildrenWith(Tag.BatchItem)
                .Count(item => item.Child(Tag.Operation)?.EnumerationValue == Operation.Encrypt);
            return Verdict.Send();
        });
        try
        {
            for (int index = 0; index < 5; index++)
            {
                all.Add(Seal(s, envelope));
            }
        }
        finally
        {
            // The connection has the hook: no other check has to inherit it.
            s.Reconnect();
        }
        Session.Ensure(encrypts == 1, () => $"5 messages asked the server to encrypt {encrypts} data keys, not 1");
        foreach (byte[] sealedData in all)
        {
            byte[] opened = Step(s, "Open", c => envelope.Open(c, sealedData, Context));
            Session.Ensure(opened.AsSpan().SequenceEqual(Plaintext), "a message is not what was sealed");
        }
    }

    /// <summary>
    /// Streams that give or take what they want: the common cases envelope_streams_in_pieces,
    /// _writer_that_fails, _reader_that_fails and _cleared_from_a_stream.
    /// </summary>
    private static void Streams(Session s)
    {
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
        s.CheckIf(TableArea, "Envelope: streams read in pieces", "the 11 sizes of the common test",
            "Create; Activate; Encrypt; Decrypt (for each size)", Needs, StreamsInPieces);
        // A stream of .NET takes all it is given or fails (docs/languages.md, note 24).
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
        s.NotRun(TableArea, "Envelope: a writer that takes a part each time", "100000 bytes, 1000 at most each time",
            "Create; Activate; Encrypt; Decrypt", "C# has no such thing");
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
        s.CheckIf(TableArea, "Envelope: a writer that fails", "after 1000 bytes of 100000",
            "Create; Activate; Encrypt", Needs, s1 =>
            {
                using var envelope = new Envelope(KmsKey(s1));
                int left = 1000;
                using var target = new Odd(write: given =>
                {
                    left -= given;
                    if (left < 0)
                    {
                        throw new IOException("the disk is full");
                    }
                });
                Says(s1, c => envelope.SealStream(c, new MemoryStream(Data(100_000)), target, []), "the disk is full");
            });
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
        s.CheckIf(TableArea, "Envelope: a reader that fails", "after 1000 bytes",
            "Create; Activate; Encrypt", Needs, s1 =>
            {
                using var envelope = new Envelope(KmsKey(s1));
                int left = 1000;
                using var source = new Odd(read: buffer =>
                {
                    if (left == 0)
                    {
                        throw new IOException("the line was cut");
                    }
                    int some = Math.Min(left, buffer.Length);
                    left -= some;
                    return some;
                });
                Says(s1, c => envelope.SealStream(c, source, Stream.Null, []), "the line was cut");
            });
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
        s.CheckIf(TableArea, "Envelope: data keys forgotten in the middle of a stream",
            "a writer that forgets them each time", "Create; Activate; Encrypt; Decrypt", Needs, s1 =>
            {
                using var envelope = new Envelope(KmsKey(s1)).WithReuseDataKey(10, TimeSpan.FromSeconds(60));
                byte[] plain = Data(1000);
                using var target = new Odd(write: _ => envelope.ClearDataKeys());
                Step(s1, "Seal", c => envelope.SealStream(c, new MemoryStream(plain), target, []));
                byte[] opened = Step(s1, "Open", c => envelope.Open(c, target.Taken.ToArray(), []));
                Session.Ensure(opened.AsSpan().SequenceEqual(plain), "what was opened is not what was sealed");
            });
    }

    private static void StreamsInPieces(Session s)
    {
        string key = KmsKey(s);
        foreach (string[] row in Common.Data("envelope_streams_in_pieces"))
        {
            string of = string.Join(' ', row);
            uint segment = uint.Parse(row[0], CultureInfo.InvariantCulture);
            int most = int.Parse(row[2], CultureInfo.InvariantCulture);
            byte[] plain = Data(int.Parse(row[1], CultureInfo.InvariantCulture));
            byte[] context = Common.Unhex(row[3]);
            using var envelope = new Envelope(key).WithSegmentSize(segment);
            // Gives so many bytes at most in each read.
            Odd Pieces(byte[] of)
            {
                var all = new MemoryStream(of);
                return new Odd(read: buffer => all.Read(buffer[..Math.Min(most, buffer.Length)]));
            }
            using var sealedStream = new MemoryStream();
            using var opened = new MemoryStream();
            Step(s, "Seal", c => envelope.SealStream(c, Pieces(plain), sealedStream, context));
            byte[] sealedData = sealedStream.ToArray();
            Step(s, "Open", c => envelope.OpenStream(c, Pieces(sealedData), opened, context));
            Session.Ensure(opened.ToArray().AsSpan().SequenceEqual(plain),
                () => $"{of}: what was opened is not what was sealed");
            SealedInfo info = Step(s, "Read the header", _ => Envelope.Info(sealedData));
            Session.Ensure(info.SegmentSize == segment && info.PlaintextSize == (ulong)plain.Length,
                () => $"{of}: the header says others");
            Refused(s, "Open with a byte more of context", c => envelope.Open(c, sealedData, [.. context, 0]));
        }
    }

    /// <summary>The common cases envelope_of_a_large_file and envelope_same_file_twice.</summary>
    private static void Files(Session s)
    {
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
        s.CheckIf(TableArea, "Envelope: a large file", "of --file-size bytes",
            "Create; Activate; Encrypt; Decrypt (twice)", Needs, s1 =>
            {
                using var envelope = new Envelope(KmsKey(s1));
                using var folder = new Folder(s1);
                (string plain, string sealedFile) = (folder.File("plain"), folder.File("sealed"));
                (string opened, string none) = (folder.File("opened"), folder.File("none"));
                WriteData(plain, Options.Number("file-size", 5 * 1024 * 1024 + 1));
                byte[] context = Kit.Text("a file");
                Step(s1, "Seal", c => envelope.SealFile(c, plain, sealedFile, context));
                Step(s1, "Open", c => envelope.OpenFile(c, sealedFile, opened, context));
                Session.Ensure(Same(plain, opened), "the file that was opened is not the one that was sealed");
                Refused(s1, "Open with another context",
                    c => envelope.OpenFile(c, sealedFile, none, Kit.Text("another")));
                Session.Ensure(!File.Exists(none), "a file that does not open was left");
            });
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
        s.CheckIf(TableArea, "Envelope: the same file twice in a rewrap", "with a file that is no sealed data, twice",
            "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key)", Needs, s1 =>
            {
                (string old, string next) = (KmsKey(s1), KmsKey(s1));
                using var folder = new Folder(s1);
                (string sealedFile, string broken) = (folder.File("sealed"), folder.File("broken"));
                using var first = new Envelope(old);
                File.WriteAllBytes(sealedFile, Seal(s1, first));
                File.WriteAllText(broken, "no sealed data");
                using var moving = new Envelope(next).Accept(old);
                RewrapReport report = Step(s1, "Rewrap the files",
                    c => moving.RewrapFiles(c, [sealedFile, broken, sealedFile, broken]));
                var counts = (report.Rewrapped, report.Already, report.Failed.Count);
                Session.Ensure(counts == (1, 0, 1),
                    () => $"rewrapped, already and failed are {counts}, not (1, 0, 1)");
            });
    }

    /// <summary>The bytes 0, 1, 2... 255, 0...</summary>
    private static byte[] Data(int size) => Enumerable.Range(0, size).Select(index => unchecked((byte)index)).ToArray();

    /// <summary>The same, in a file: up to 1 GiB, so not in memory.</summary>
    private static void WriteData(string path, long size)
    {
        using FileStream file = File.Create(path);
        byte[] piece = Data(1 << 16);
        for (long left = size; left > 0; left -= piece.Length)
        {
            file.Write(piece, 0, (int)Math.Min(left, piece.Length));
        }
    }

    private static bool Same(string one, string other)
    {
        using FileStream first = File.OpenRead(one);
        using FileStream second = File.OpenRead(other);
        if (first.Length != second.Length)
        {
            return false;
        }
        (byte[] ours, byte[] theirs) = (new byte[1 << 16], new byte[1 << 16]);
        while (true)
        {
            int read = first.ReadAtLeast(ours, ours.Length, throwOnEndOfStream: false);
            second.ReadExactly(theirs, 0, read);
            if (!ours.AsSpan(0, read).SequenceEqual(theirs.AsSpan(0, read)))
            {
                return false;
            }
            if (read < ours.Length)
            {
                return true;
            }
        }
    }

    private delegate int Reading(Span<byte> buffer);

    /// <summary>A stream that gives, or takes, as the check says.</summary>
    private sealed class Odd(Reading? read = null, Action<int>? write = null) : Stream
    {
        /// <summary>What it was given.</summary>
        public MemoryStream Taken { get; } = new();

        public override bool CanRead => read is not null;

        public override bool CanWrite => write is not null;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(Span<byte> buffer) => read!(buffer);

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            write!(buffer.Length);
            Taken.Write(buffer);
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }

    /// <summary>A failure that has to have these words, in it or in its cause.</summary>
    private static void Says(Session s, Action<Client> call, string words)
    {
        Client client = s.Client();
        try
        {
            call(client);
        }
        catch (Exception e) when (e is KmipException or IOException)
        {
            if (e is KmipException failure)
            {
                s.Keep(failure);
            }
            string said = e.Message;
            for (Exception? cause = e.InnerException; cause is not null; cause = cause.InnerException)
            {
                said += $": {cause.Message}";
            }
            Session.Ensure(said.Contains(words, StringComparison.Ordinal),
                () => $"the error does not say \"{words}\": {said}");
            return;
        }
        throw Fail.Wrong($"it did not fail with \"{words}\"");
    }

    /// <summary>
    /// Seals three files with one key, rewraps them to another, and runs the
    /// rewrap again.
    /// </summary>
    private static void RewrapFiles(Session s, Folder folder)
    {
        string oldKey = KmsKey(s);
        string newKey = KmsKey(s);
        using var first = new Envelope(oldKey);
        using var moving = new Envelope(newKey).Accept(oldKey);
        var files = new List<string>();
        for (int index = 0; index < 3; index++)
        {
            string file = folder.File($"{index}.sealed");
            File.WriteAllBytes(file, Seal(s, first));
            files.Add(file);
        }
        RewrapReport report = Step(s, "Rewrap the files", c => moving.RewrapFiles(c, files));
        if (report.Failed.Count > 0)
        {
            var one = report.Failed.First();
            throw Fail.Wrong($"{report.Failed.Count} of the files failed, {one.Key}: {one.Value.Message}");
        }
        Session.Ensure(report.Rewrapped == (ulong)files.Count,
            () => $"{report.Rewrapped} files rewrapped of {files.Count}");
        RewrapReport again = Step(s, "Rewrap the files again", c => moving.RewrapFiles(c, files));
        Session.Ensure(again.Rewrapped == 0 && again.Failed.Count == 0,
            () => $"the second run rewrapped {again.Rewrapped} files and failed {again.Failed.Count}");
        byte[] sealedData = File.ReadAllBytes(files[0]);
        using var onlyNew = new Envelope(newKey);
        byte[] opened = Step(s, "Open with the new key", c => onlyNew.Open(c, sealedData, Context));
        Session.Ensure(opened.AsSpan().SequenceEqual(Plaintext),
            "a file opened after the rewrap is not the data sealed");
    }

    /// <summary>An Active AES-256 key that may Encrypt and Decrypt, destroyed when the check ends.</summary>
    internal static string KmsKey(Session s) => Kit.ActiveAes(s, 256, Kit.CipherUsage);

    private static byte[] Seal(Session s, Envelope envelope) =>
        Step(s, "Seal", c => envelope.Seal(c, Plaintext, Context));

    /// <summary>A step of the envelope on the session's client.</summary>
    internal static T Step<T>(Session s, string step, Func<Client, T> call)
    {
        Client client = s.Client();
        try
        {
            return call(client);
        }
        catch (KmipException e)
        {
            throw Session.FailFrom(step, s.Keep(e));
        }
    }

    internal static void Step(Session s, string step, Action<Client> call) => Step(s, step, c =>
    {
        call(c);
        return true;
    });

    /// <summary>What must be refused as not authentic, and not for another reason.</summary>
    internal static void Refused(Session s, string step, Action<Client> call)
    {
        Client client = s.Client();
        try
        {
            call(client);
        }
        catch (KmipException e)
        {
            if (s.Keep(e).Kind == ErrorKind.Integrity)
            {
                return;
            }
            throw Session.FailFrom(step, e);
        }
        throw Fail.Wrong(step + " was not refused");
    }
}
