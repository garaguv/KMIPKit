#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using KmipKit;

namespace KmipKit.Verify.Checks;

/// <summary>
/// Envelope encryption (<see cref="Envelope"/>, docs/envelope.md) against the
/// server: data sealed here with a data key that a KMS key protects with
/// Encrypt and Decrypt in AES-GCM, opened again, refused when changed, and
/// moved to another KMS key, one message or a folder of files at once. The
/// library does the work: a check that does not pass says what a program
/// that seals data cannot do on this server.
///
/// The counterpart of verifications/rust/src/checks/envelope.rs: the same
/// checks, in the same order, with the same rows, variants and texts.
/// </summary>
public static class Envelopes
{
    private const Area TableArea = Area.Agility;

    /// <summary>The data the checks seal.</summary>
    private static readonly byte[] Plaintext = Kit.Text("kmipkit envelope");

    /// <summary>The context the data is sealed with.</summary>
    private static readonly byte[] Context = Kit.Text("table=users;column=iban");

    public static void Run(Session s)
    {
        s.Check(TableArea, "Envelope: seal and open", "an Active AES-256 key",
            "Create; Activate; Encrypt (the data key, AES-GCM); Decrypt", s1 =>
            {
                using var envelope = new Envelope(KmsKey(s1));
                byte[] sealedData = Seal(s1, envelope);
                byte[] opened = Step(s1, "Open", c => envelope.Open(c, sealedData, Context));
                Session.Ensure(opened.AsSpan().SequenceEqual(Plaintext), "the data opened is not the data sealed");
            });
        s.Check(TableArea, "Envelope: a changed byte or another context is refused", "an Active AES-256 key",
            "Create; Activate; Encrypt; Decrypt (twice)", s1 =>
            {
                using var envelope = new Envelope(KmsKey(s1));
                byte[] sealedData = Seal(s1, envelope);
                Refused(s1, "Open with another context",
                    c => envelope.Open(c, sealedData, Kit.Text("another context")));
                sealedData[^1] ^= 1;
                Refused(s1, "Open of a changed byte", c => envelope.Open(c, sealedData, Context));
            });
        s.Check(TableArea, "Envelope: rewrap to another key", "two Active AES-256 keys",
            "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt", s1 =>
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
        s.Check(TableArea, "Envelope: rewrap of files, resumable with its journal",
            "three files sealed with one Active AES-256 key, moved to another",
            "Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); Decrypt", s1 =>
            {
                string folder = Path.Combine(Path.GetTempPath(), s1.Name());
                try
                {
                    RewrapFiles(s1, folder);
                }
                finally
                {
                    try
                    {
                        Directory.Delete(folder, true);
                    }
                    catch (IOException)
                    {
                        // Only a temporary folder is left behind.
                    }
                    catch (UnauthorizedAccessException)
                    {
                        // The same.
                    }
                }
            });
    }

    /// <summary>
    /// Seals three files with one key, rewraps them to another, and runs the
    /// rewrap again with the same journal.
    /// </summary>
    private static void RewrapFiles(Session s, string folder)
    {
        string oldKey = KmsKey(s);
        string newKey = KmsKey(s);
        using var first = new Envelope(oldKey);
        using var moving = new Envelope(newKey).Accept(oldKey);
        var files = new List<string>();
        Directory.CreateDirectory(folder);
        for (int index = 0; index < 3; index++)
        {
            string file = Path.Combine(folder, $"{index}.sealed");
            File.WriteAllBytes(file, Seal(s, first));
            files.Add(file);
        }
        string journal = Path.Combine(folder, "journal.txt");
        RewrapReport report = Step(s, "Rewrap the files", c => moving.RewrapFiles(c, files, journal));
        if (report.Failed.Count > 0)
        {
            var one = report.Failed.First();
            throw Fail.Wrong($"{report.Failed.Count} of the files failed, {one.Key}: {one.Value.Message}");
        }
        Session.Ensure(report.Rewrapped == (ulong)files.Count,
            () => $"{report.Rewrapped} files rewrapped of {files.Count}");
        RewrapReport again = Step(s, "Rewrap the files again", c => moving.RewrapFiles(c, files, journal));
        Session.Ensure(again.Rewrapped == 0 && again.Failed.Count == 0,
            () => $"the second run rewrapped {again.Rewrapped} files and failed {again.Failed.Count}");
        byte[] sealedData = File.ReadAllBytes(files[0]);
        byte[] opened = Step(s, "Open with the new key", c => moving.Open(c, sealedData, Context));
        Session.Ensure(opened.AsSpan().SequenceEqual(Plaintext),
            "a file opened after the rewrap is not the data sealed");
    }

    /// <summary>An Active AES-256 key that may Encrypt and Decrypt, destroyed when the check ends.</summary>
    private static string KmsKey(Session s) => Kit.ActiveAes(s, 256, Kit.CipherUsage);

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

    /// <summary>What must be refused as not authentic, and not for another reason.</summary>
    private static void Refused(Session s, string step, Func<Client, byte[]> call)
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
