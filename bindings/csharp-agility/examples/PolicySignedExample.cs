#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using KmipKit.Spec;

namespace KmipKit.Agility.Examples;

/// <summary>
/// Accept only policies signed by whoever administers them: a store given a public key refuses a version that is not
/// signed with its private key, or that was changed after it was signed, or that is older than the one in force, and
/// keeps the previous one. The policy is docs/agility/samples/payments.yaml, copied to a folder of the example's own.
/// The two keys are PEM files, of any algorithm OpenSSL signs with:
/// <code>
/// openssl genpkey -algorithm ed25519 -out signing.pem
/// openssl pkey -in signing.pem -pubout -out trusted.pem
/// dotnet run --project bindings/csharp-agility/examples -- PolicySignedExample signing.pem trusted.pem
/// </code>
/// A real program has only the public key; whoever signs the policies has the private one, and signs them elsewhere.
/// </summary>
internal static class PolicySignedExample
{
    private static int Example(string folder, string first, SigningKey signing, TrustedKey trusted)
    {
        // [signed]
        // 1. The policy, signed: its last line is the signature.
        string signed = signing.Sign(first);
        Common.Write(folder, signed);

        // 2. A store that takes only what the trusted key signed.
        using var store = new Store(Source.Folder(folder), new StoreOptions { SignedBy = [trusted] });
        using Guard guard = store.Guard(Mode.Enforce);
        using Client client = Client.Connect(Common.Options().WithRequestHook(guard.Hook));
        Created key = guard.CreateKey(client, "payments-dek", Common.UniqueName("dek"));
        Console.WriteLine($"made {key.UniqueIdentifier} as the signed recipe says");
        Common.Retire(client, key.UniqueIdentifier);

        // 3. Someone changes the file without the private key, to let
        //    128-bit AES keys in: refused, and the signed version stays.
        Common.Write(folder, signed.Replace("at_least: 256", "at_least: 128"));
        IReadOnlyList<Change> changes = store.Refresh();
        if (changes.Count != 1 || changes[0].Kind != ChangeKind.Invalid)
        {
            Console.Error.WriteLine("an unsigned change was put in force");
            return 1;
        }
        Console.WriteLine($"the store says: {changes[0].Message}");
        try
        {
            CreateResponse made = client.Send(Common.SymmetricKey(CryptographicAlgorithm.Aes, 128));
            Console.Error.WriteLine("an unsigned change was put in force");
            Common.Retire(client, made.UniqueIdentifier!);
            return 1;
        }
        catch (KmipException refused) when (refused.Kind == ErrorKind.Refused)
        {
            Console.WriteLine("AES-128 is still refused");
        }

        // 4. A new version, with a higher serial, signed with the private
        //    key: put in force. A signed version is replaced only by a
        //    later one.
        Common.Write(folder, signing.Sign(first.Replace("serial: 1", "serial: 2")
            .Replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]")));
        foreach (Change change in store.Refresh())
        {
            Console.WriteLine($"the store says of the new signed version: {change.Kind}");
        }

        // 5. The first version again, as whoever took the folder over would
        //    put it back: its signature is good, its serial is not higher.
        //    Refused.
        Common.Write(folder, signed);
        foreach (Change change in store.Refresh())
        {
            Console.WriteLine($"the store says of the older signed version: {change.Message}");
        }
        return 0;
        // [/signed]
    }

    internal static int Run(string[] args)
    {
        if (args.Length != 2)
        {
            Console.Error.WriteLine("usage: PolicySignedExample <signing.pem> <trusted.pem>");
            return 2;
        }
        using SigningKey signing = SigningKey.FromPem(File.ReadAllBytes(args[0]));
        using TrustedKey trusted = TrustedKey.FromPem(File.ReadAllBytes(args[1]));
        string first = File.ReadAllText("docs/agility/samples/payments.yaml");
        // The folder the policies are kept in; a real program is given one.
        DirectoryInfo folder = Directory.CreateTempSubdirectory("kmipkit-example-signed");
        try
        {
            return Example(folder.FullName, first, signing, trusted);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }
}
