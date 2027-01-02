#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using KmipKit;
using KmipKit.Agility;
using KmipKit.Spec;
using KmipAttributes = KmipKit.Attributes;

namespace KmipKit.Verify.Checks;

/// <summary>
/// Where the policies of <c>KmipKit.Agility</c> are kept: in the KMS, in a folder
/// and signed, and in a central server that this program starts on its own
/// machine, with a certificate made here, and stops when the check ends. What
/// is kept in the KMS has the prefix of the run, and is destroyed.
///
/// The counterpart of verifications/runners/rust/src/checks/policy_places.rs: the same
/// checks, in the same order, with the same rows, variants and texts.
/// </summary>
internal static class PolicyPlaces
{
    /// <summary>How long a check waits for what goes through a connection of its own.</summary>
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(60);

    /// <summary>Opaque Data Type of a policy: of a vendor, since KMIP defines none.</summary>
    private const uint PolicyDataType = 0x80000001;

    public static void Run(Session s)
    {
        // [agility-store/a-policy-kept-in-the-kms-and-its-new]
        // A policy that is kept in the KMS is read from there by its name, and so is the one that
        // takes its place: each makes the keys it says.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="OpaqueObject"/>
        //     <Attributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <OpaqueObject>
        //       <OpaqueDataType type="Enumeration" value="0x80000001"/>
        //       <OpaqueDataValue type="ByteString" value="(bytes)"/>
        //     </OpaqueObject>
        //   </RequestPayload>
        Policies.Ours(s, Area.Store, "Store: a policy kept in the KMS, and its new version",
            "an Opaque Object, found by its Name",
            "Register (Opaque Object, Name); Locate and Get; Create (as the recipe says: AES-128); Destroy; Register "
                + "(the new version); Locate and Get; Create (AES-256)",
            Said(InTheKms));
        // [agility-store/signed-policies-only]
        // Only policies signed by who may are taken: one that was changed without the key is
        // refused, and so is one older than the last.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="128"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <ApplicationSpecificInformation>
        //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
        //         <ApplicationData type="TextString"
        //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
        //       </ApplicationSpecificInformation>
        //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
        //     </Attributes>
        //   </RequestPayload>
        Policies.Ours(s, Area.Store, "Store: signed policies only",
            "a folder; one changed without the key, and an older one, are refused",
            "Create (as the signed recipe says: AES-128); Create (as its new version says: AES-256)", Said(Signed));
        // [agility-store/the-policies-of-policy-are-signed]
        // The policies of --policy are signed with a key of --policy-signers.
        // No message here: nothing is sent.
        s.CheckIf(Area.Store, "Store: the policies of --policy are signed", "with a key of --policy-signers", "nothing",
            ["--policy", "--policy-signers"], Said(SignedByTheUser, Directory.Exists(Options.Option("policy")) ? "the policies" : "the policy"));
        // [agility-central/a-policy-and-its-new-version-reach]
        // A program that takes its policies from a central server makes its keys as they say, and
        // as the new version says when the server sends it.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="128"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <ApplicationSpecificInformation>
        //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
        //         <ApplicationData type="TextString"
        //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
        //       </ApplicationSpecificInformation>
        //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
        //     </Attributes>
        //   </RequestPayload>
        Policies.Ours(s, Area.Central, "Central: a policy and its new version reach the program",
            "a central server on this machine, which pushes the version",
            "Create (as the recipe says: AES-128); Create (as the new version says: AES-256); the central server is not "
                + "the KMS",
            Said(ReachTheProgram));
        // [agility-central/what-the-kms-of-a-program-can-make]
        // The central server asks the program what its KMS can make, and has the answer for each
        // recipe.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Query"/>
        //   <RequestPayload>
        //     <QueryFunction type="Enumeration" value="QueryOperations"/>
        //     <QueryFunction type="Enumeration" value="QueryObjects"/>
        //     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
        //   </RequestPayload>
        Policies.Ours(s, Area.Central, "Central: what the KMS of a program can make",
            "asked by a central server on this machine",
            "Query, sent by the program when the central server asks it", Said(WhatItCanMake));
    }

    /// <summary>What the package says by itself, and is no failure of a request, is a wrong result.</summary>
    private static Session.Body Said(Session.Body body, string what = "the store") => s =>
    {
        try
        {
            body(s);
        }
        catch (AgilityException e)
        {
            throw Fail.Wrong($"{what}: {e.Message}");
        }
    };

    /// <summary>The policy of the checks, with a name and a number of version.</summary>
    private static string Version(string name, int serial, int length) =>
        Policies.PolicyText(length).Replace("name: interop\n", $"name: {name}\nserial: {serial}\n", StringComparison.Ordinal);

    /// <summary>A key of the recipe <c>dek</c>, which must have <paramref name="length"/> bits.</summary>
    private static void KeyOf(Session s, Guard guard, int length) =>
        Policies.ExpectLength(s, Policies.Make(s, guard, "dek", s.Name()).UniqueIdentifier.Text!, length);

    /// <summary>What the store did with the one policy that changed.</summary>
    private static void ExpectChange(IReadOnlyList<Change> changes, ChangeKind expected) =>
        Session.Ensure(changes.Count == 1 && changes[0].Kind == expected,
            () => $"the store says {string.Join("; ", changes)}, not {expected}");

    // ---- In the KMS

    private static void InTheKms(Session s)
    {
        string name = s.Name();
        string first = Publish(s, name, Version(name, 1, 128));
        using var store = new Store(Source.Kmip(new ServerConnection(s.ConnectOptions()), [name]),
            new StoreOptions { Every = TimeSpan.FromHours(1) });
        using Guard guard = store.Guard(Mode.Enforce);
        Policies.Guarded(s, guard, (s1, _) => KeyOf(s1, guard, 128));
        // A name is of one object: the old one goes before.
        s.Go("Destroy", new DestroyRequest().WithUniqueIdentifier(first));
        Publish(s, name, Version(name, 2, 256));
        ExpectChange(store.Refresh(), ChangeKind.Applied);
        Policies.Guarded(s, guard, (s1, _) => KeyOf(s1, guard, 256));
    }

    /// <summary>Keeps a policy in the server under exactly this name.</summary>
    private static string Publish(Session s, string name, string text)
    {
        Item kept = Item.Structure(Tag.OpaqueObject, Item.Enumeration(Tag.OpaqueDataType, PolicyDataType),
            Item.Bytes(Tag.OpaqueDataValue, Kit.Text(text)));
        Id? id = s.Go("Register a policy", new RegisterRequest().WithObjectType(ObjectType.OpaqueObject)
            .WithAttributes(new KmipAttributes().AddName(name)).WithObject(kept)).UniqueIdentifier;
        s.Track(id);
        return Kit.TextOf(id)!;
    }

    // ---- Signed

    private static void Signed(Session s)
    {
        using var folder = new Folder(s);
        string file = folder.File("interop.yaml");
        (string privatePem, string publicPem) = Local.SigningPem();
        using SigningKey key = SigningKey.FromPem(Kit.Text(privatePem));
        using TrustedKey trusted = TrustedKey.FromPem(Kit.Text(publicPem));
        string first = key.Sign(Version("interop", 1, 128));
        File.WriteAllText(file, first);
        using var store = new Store(Source.Folder(Path.GetDirectoryName(file)!),
            new StoreOptions { Every = TimeSpan.FromHours(1), SignedBy = [trusted] });
        using Guard guard = store.Guard(Mode.Enforce);
        Policies.Guarded(s, guard, (s1, _) =>
        {
            KeyOf(s1, guard, 128);
            // Changed by someone who has not the key.
            File.WriteAllText(file, first.Replace("at_least: 128", "at_least: 64", StringComparison.Ordinal));
            ExpectChange(store.Refresh(), ChangeKind.Invalid);
            File.WriteAllText(file, key.Sign(Version("interop", 2, 256)));
            ExpectChange(store.Refresh(), ChangeKind.Applied);
            KeyOf(s1, guard, 256);
            // The first one again: well signed, and older.
            File.WriteAllText(file, first);
            ExpectChange(store.Refresh(), ChangeKind.Invalid);
            KeyOf(s1, guard, 256);
        });
    }

    private static void SignedByTheUser(Session s)
    {
        const string begin = "-----BEGIN PUBLIC KEY-----";
        string path = Options.Option("policy")!;
        List<TrustedKey> signers = File.ReadAllText(Options.Option("policy-signers")!).Split(begin).Skip(1)
            .Select(key => TrustedKey.FromPem(Kit.Text(begin + key))).ToList();
        try
        {
            if (!Directory.Exists(path))
            {
                Policy.FromSignedYaml(File.ReadAllText(path), signers).Dispose();
                return;
            }
            // None signs nothing: a store that asks for no signature is not this check.
            Session.Ensure(signers.Count > 0, "--policy-signers has no public key");
            using var store = new Store(Source.Folder(path),
                new StoreOptions { Every = TimeSpan.FromHours(1), SignedBy = signers });
            using Guard guard = store.Guard(Mode.Enforce);
            IReadOnlyList<Stored> stored = store.Policies();
            s.Note($"{stored.Count} policies");
            foreach (Stored one in stored)
            {
                one.Policy.Dispose();
            }
        }
        finally
        {
            signers.ForEach(key => key.Dispose());
        }
    }

    // ---- The central server

    /// <summary>A central server of this program, on its own machine, and a store that listens to it.</summary>
    private sealed class Central : IDisposable
    {
        public CentralServer Server { get; }

        public Store Store { get; }

        public Guard Guard { get; }

        public BlockingCollection<Change> Changes { get; } = new();

        public Central(string folder)
        {
            File.WriteAllText(Path.Combine(folder, "clients.yaml"),
                "format: 1\nclients:\n  - cn: \"*\"\n    policies: [interop]\n");
            (string certificate, string key) = Local.OfThisMachine();
            (byte[] certificatePem, byte[] keyPem) = (Kit.Text(certificate), Kit.Text(key));
            Server = CentralServer.Start(new CentralOptions(folder)
            {
                CertificatePem = certificatePem,
                KeyPem = keyPem,
                CaPem = certificatePem,
                Address = "127.0.0.1:0",
                Every = TimeSpan.FromMilliseconds(200),
            });
            try
            {
                Store = new Store(Source.Central(new ServerConnection(new ClientOptions("127.0.0.1")
                    .WithPort(Server.Port).WithCaPem(certificatePem)
                    .WithCertificatePem(certificatePem).WithKeyPem(keyPem))));
                try
                {
                    // Before the listener is set: the first version is no change.
                    Guard = Store.Guard(Mode.Enforce);
                    Store.OnChange(Changes.Add);
                    WaitFor("the program does not listen to the central server",
                        clients => clients.Any(client => client.Listening));
                }
                catch
                {
                    Guard?.Dispose();
                    Store.Dispose();
                    throw;
                }
            }
            catch
            {
                Server.Dispose();
                throw;
            }
        }

        public void WaitFor(string why, Func<IReadOnlyList<ClientReport>, bool> done)
        {
            DateTime until = DateTime.UtcNow + Wait;
            while (!done(Server.Clients()))
            {
                Session.Ensure(DateTime.UtcNow < until, why);
                Thread.Sleep(50);
            }
        }

        public void Dispose()
        {
            Guard.Dispose();
            Store.Dispose();
            Server.Dispose();
        }
    }

    private static void ReachTheProgram(Session s)
    {
        using var folder = new Folder(s);
        string file = folder.File("interop.yaml");
        File.WriteAllText(file, Version("interop", 1, 128));
        using var central = new Central(Path.GetDirectoryName(file)!);
        Policies.Guarded(s, central.Guard, (s1, guard) =>
        {
            KeyOf(s1, guard, 128);
            // Whole at once: the server reads the folder by itself.
            string next = folder.File(".interop.yaml.new");
            File.WriteAllText(next, Version("interop", 2, 256));
            File.Move(next, file, overwrite: true);
            Session.Ensure(central.Changes.TryTake(out Change? change, Wait), "the new version did not arrive");
            ExpectChange([change!], ChangeKind.Applied);
            KeyOf(s1, guard, 256);
        });
        central.WaitFor("the central server has no answer of the program", clients =>
            clients.SelectMany(client => client.Deliveries).Any(delivery => delivery.Answer == DeliveryAnswer.Applied));
    }

    private static void WhatItCanMake(Session s)
    {
        using var folder = new Folder(s);
        string file = folder.File("interop.yaml");
        File.WriteAllText(file, Version("interop", 1, 256));
        using var central = new Central(Path.GetDirectoryName(file)!);
        central.Store.CheckWith("this server", new ServerConnection(s.ConnectOptions()));
        IReadOnlyList<CheckAnswer> answers = central.Server.Check(Version("next", 1, 256), "*", Wait);
        Session.Ensure(answers.Count == 1, () => $"{answers.Count} programs answer");
        CheckOutcome outcome = answers[0].Outcome;
        Session.Ensure(outcome.State == CheckState.Checked, () => $"the program answers {answers[0]}");
        Session.Ensure(outcome.Connections.Count == 1, () => $"{outcome.Connections.Count} connections answer");
        KmsReport report = outcome.Connections[0].Report
            ?? throw Fail.Wrong($"the Query of the program: {outcome.Connections[0].Error}");
        foreach (RecipeCheck recipe in report.Recipes)
        {
            s.Note($"{recipe.Recipe}: {recipe.Can.ToString().ToLowerInvariant()} ({recipe.Why})");
        }
        // What it says of each is compared with the server in the row
        // "Policy: whether the server can make its keys".
        Session.Ensure(report.Recipes.Count == 3, () => $"it answers for {report.Recipes.Count} recipes, not 3");
    }
}
