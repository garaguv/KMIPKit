#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using KmipKit;
using KmipKit.Agility;
using KmipKit.Spec;
using KmipAttributes = KmipKit.Attributes;

namespace KmipKit.Verify.Checks;

/// <summary>
/// The package of crypto-agility, <c>KmipKit.Agility</c>, against the server:
/// the keys its recipes make, the requests its rules refuse, fill in or
/// report, and what it does over time (rotation, migration, encrypting again,
/// two signatures). <see cref="Checks.Agility"/> measures what the server does
/// by itself; here the package does the work, and a check that does not pass
/// says what a program with policies cannot do on this server.
///
/// Where policies are kept, and the central server, are in <see cref="PolicyPlaces"/>.
///
/// The counterpart of verifications/runners/rust/src/checks/policies.rs: the same
/// checks, in the same order, with the same rows, variants and texts.
/// </summary>
public static class Policies
{
    /// <summary>The plaintext the checks encrypt and sign.</summary>
    private static readonly byte[] Plaintext = Kit.Text("kmipkit crypto-agility");

    private const string ContactText = "kmipkit-interop@example.com";

    /// <summary>
    /// The policy of the checks, with the length of its data keys. Its rules
    /// are of <i>Create</i> only, so that what a check cleans up is never
    /// refused.
    /// </summary>
    internal static string PolicyText(int length) => $$"""
        format: 1
        name: interop
        recipes:
          dek:
            object_type: Symmetric Key
            rotate_every: 90 days
            attributes:
              Cryptographic Algorithm: AES
              Cryptographic Length: {{length}}
              Cryptographic Usage Mask: [Encrypt, Decrypt]
          signing:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 2048}
            private_key_attributes: {Cryptographic Usage Mask: [Sign]}
            public_key_attributes: {Cryptographic Usage Mask: [Verify]}
          signing-long:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
            private_key_attributes: {Cryptographic Usage Mask: [Sign]}
            public_key_attributes: {Cryptographic Usage Mask: [Verify]}
        rules:
          - rule: length
            operations: [Create]
            object_types: [Symmetric Key]
            field: Cryptographic Length
            allow: {at_least: {{length}}}
          - rule: contact
            operations: [Create]
            field: Contact Information
            fill: {{ContactText}}

        """;

    /// <summary>
    /// Runs <paramref name="body"/> with every request of the connection under
    /// <paramref name="guard"/>. The connection is dropped afterwards, so that
    /// no other check has the guard.
    /// </summary>
    internal static void Guarded(Session s, Guard guard, Action<Session, Guard> body)
    {
        s.Client().SetRequestHook(guard.Hook);
        try
        {
            body(s, guard);
        }
        finally
        {
            s.Reconnect();
        }
    }

    /// <summary>The same, under a guard of its own with the policy.</summary>
    private static Session.Body UnderPolicy(
        Action<Session, Guard> body, int length = 256, Mode mode = Mode.Enforce) => s =>
    {
        try
        {
            using Policy policy = Policy.FromYaml(PolicyText(length));
            using var guard = new Guard(policy, mode);
            Guarded(s, guard, body);
        }
        catch (AgilityException e)
        {
            throw Fail.Wrong("the policy: " + e.Message);
        }
    };

    /// <summary>
    /// What a step of the package gave. What it says by itself, and is no
    /// failure of a request, is a wrong result.
    /// </summary>
    private static T Step<T>(Session s, string step, Func<Client, T> call)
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
        catch (AgilityException e)
        {
            throw Fail.Wrong(step + ": " + e.Message);
        }
    }

    private static void Track(Session s, Created key)
    {
        s.Track(key.UniqueIdentifier);
        s.Track(key.PublicKey);
    }

    /// <summary>A key made by a recipe.</summary>
    internal static Created Make(Session s, Guard guard, string recipe, string name)
    {
        Created made = Step(s, "Create by recipe", c => guard.CreateKey(c, recipe, name));
        Track(s, made);
        return made;
    }

    /// <summary>The same, <i>Active</i>.</summary>
    private static Created MakeActive(Session s, Guard guard, string recipe, string name)
    {
        Created made = Make(s, guard, recipe, name);
        Kit.Activate(s, made.UniqueIdentifier.Text!);
        if (made.PublicKey is not null)
        {
            Kit.Activate(s, made.PublicKey.Text!);
        }
        return made;
    }

    private static void ExpectName(Session s, Guard guard, string name, string key)
    {
        string found = Step(s, "the key by its name", c => guard.Key(c, name)).Text!;
        Session.Ensure(found == key, $"{name} leads to {found}, not {key}");
    }

    /// <summary>What a rotation or a migration made, with nothing left to look at.</summary>
    private static string Replaced(Session s, Guard guard, string name, Rotated done)
    {
        Track(s, done.Created);
        foreach (RotationProblem problem in done.Problems)
        {
            s.Note($"{problem.Kind}: {problem.Message}");
        }
        Session.Ensure(done.Problems.Count == 0, () => "the new key was made, with problems: "
            + string.Join(", ", done.Problems.Select(problem => problem.Kind)));
        string key = done.Created.UniqueIdentifier.Text!;
        ExpectName(s, guard, name, key);
        return key;
    }

    internal static void ExpectLength(Session s, string key, int length)
    {
        Item? read = Kit.GetAttribute(s, key, Tag.CryptographicLength);
        Session.Ensure(Kit.ItemEqual(read, Item.Integer(Tag.CryptographicLength, length)),
            () => $"the key has {Kit.ItemLine(read)}, not {length}");
    }

    private static Encrypted Encrypt(Session s, string key)
    {
        EncryptResponse answer = s.Go("Encrypt", new EncryptRequest().WithUniqueIdentifier(key).WithData(Plaintext)
            .WithCryptographicParameters(Kit.Gcm()));
        Session.Ensure(answer.Data is not null, "Encrypt returned no data");
        return Encrypted.Of(answer, null, Kit.Gcm());
    }

    private static void ExpectDecrypts(Session s, Encrypted encrypted)
    {
        DecryptResponse answer = s.Go("Decrypt", new DecryptRequest()
            .WithUniqueIdentifier(encrypted.UniqueIdentifier).WithData(encrypted.Data)
            .WithCryptographicParameters(Kit.Gcm()).WithIvCounterNonce(encrypted.IvCounterNonce)
            .WithAuthenticatedEncryptionTag(encrypted.AuthenticatedEncryptionTag));
        Session.Ensure(answer.Data is not null && answer.Data.AsSpan().SequenceEqual(Plaintext),
            "Decrypt gave something else than what was encrypted");
    }

    private static IReadOnlyList<Id> LocateByName(Session s, string name) =>
        Operations.Locate(s, new KmipAttributes().AddName(name));

    public static void Run(Session s)
    {
        if (Options.Option("policy") is string path)
        {
            Theirs(s, path);
        }
        Recipes(s);
        Rules(s);
        Marks(s);
        NewVersions(s);
        Rotation(s);
        Migration(s);
        EncryptingAgain(s);
        Signatures(s);
        CertificateChecks(s);
        PolicyPlaces.Run(s);
    }

    /// <summary>The rows that <c>--policy</c> runs with its own recipes (<see cref="Theirs"/>).</summary>
    private static readonly (string Row, Area Area)[] OfTheirRecipes =
    [
        ("Policy: a key by recipe", Area.Policies),
        ("Policy: a key pair by recipe", Area.Policies),
        ("Policy: whether the server can make its keys", Area.Policies),
        ("Policy: a key rotated by its name", Area.Rotate),
        ("Policy: a key pair rotated by its name", Area.Rotate),
    ];

    /// <summary>
    /// A check that needs the rules of this program: with policies of the user it is not run,
    /// since theirs may say anything else.
    /// </summary>
    internal static void Ours(Session s, Area area, string row, string variant, string sent, Session.Body body)
    {
        if (Options.Option("policy") is null)
        {
            s.Check(area, row, variant, sent, body);
        }
        else if (!OfTheirRecipes.Any(each => each.Row == row))
        {
            s.NotRun(area, row, variant, sent, "needs the policy of this program, and --policy gives another");
        }
    }

    // ---- Recipes

    private static void KeyByRecipe(Session s, Guard guard)
    {
        string name = s.Name();
        string key = Make(s, guard, "dek", name).UniqueIdentifier.Text!;
        IReadOnlyList<Item> read = Kit.GetAttributes(s, key, Tag.CryptographicAlgorithm, Tag.CryptographicLength);
        foreach (Item expected in new[]
        {
            Item.Enumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes),
            Item.Integer(Tag.CryptographicLength, 256),
        })
        {
            Session.Ensure(Kit.ItemsContain(read, expected),
                () => "the key does not have " + Kit.ItemLine(expected));
        }
        Session.Ensure(Operations.OnlyId(LocateByName(s, name), key),
            "Locate by its Name does not give the key alone");
    }

    private static void PairByRecipe(Session s, Guard guard)
    {
        string name = s.Name();
        Created made = MakeActive(s, guard, "signing", name);
        string publicKey = made.PublicKey?.Text ?? throw Fail.Wrong("no public key was given");
        ExpectName(s, guard, name, made.UniqueIdentifier.Text!);
        ExpectName(s, guard, name + Guard.PublicSuffix, publicKey);
    }

    /// <summary>Whether the server makes the keys that the check of the policies says.</summary>
    private static void WhetherItCan(Session s, Guard guard)
    {
        foreach (Policy policy in guard.Policies())
        {
            using (policy)
            {
                Foreseen(s, guard, policy);
            }
        }
    }

    private static void Foreseen(Session s, Guard guard, Policy policy)
    {
        KmsReport report = Step(s, "Query", policy.Check);
        foreach (RecipeCheck recipe in report.Recipes)
        {
            string can = recipe.Can.ToString().ToLowerInvariant();
            s.Note($"{recipe.Recipe}: {can} ({recipe.Why})");
            bool made;
            try
            {
                Make(s, guard, recipe.Recipe, s.Name());
                made = true;
            }
            catch (Fail f) when (f.WasRefused || f.Outcome.Kind == Outcome.OutcomeKind.NotInVersion)
            {
                made = false;
            }
            Session.Ensure(recipe.Can == Capability.Unknown || (recipe.Can == Capability.Yes) == made,
                $"the check says {can} of {recipe.Recipe}, and the server {(made ? "made" : "did not make")} it");
        }
    }

    private static void Recipes(Session s)
    {
        // [agility-policies/a-key-by-recipe]
        // The program asks for the recipe and says no algorithm: the server has a key of the
        // algorithm and the length that the policy says, with the name of the program.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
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
        Ours(s, Area.Policies, "Policy: a key by recipe", "AES-256, named by the program",
            "Create (as the recipe says); Get Attributes (Cryptographic Algorithm, Cryptographic Length); "
                + "Locate (Name)",
            UnderPolicy(KeyByRecipe));
        // [agility-policies/a-key-pair-by-recipe]
        // Both keys of the pair are as the recipe says, and each is found by its name.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="CreateKeyPair"/>
        //   <RequestPayload>
        //     <CommonAttributes>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //       <ApplicationSpecificInformation>
        //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
        //         <ApplicationData type="TextString"
        //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (172 characters)"/>
        //       </ApplicationSpecificInformation>
        //     </CommonAttributes>
        //     <PrivateKeyAttributes>
        //       <CryptographicUsageMask type="Integer" value="Sign"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </PrivateKeyAttributes>
        //     <PublicKeyAttributes>
        //       <CryptographicUsageMask type="Integer" value="Verify"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0-public"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </PublicKeyAttributes>
        //   </RequestPayload>
        Ours(s, Area.Policies, "Policy: a key pair by recipe", "RSA-2048, each key with its Name",
            "Create Key Pair (as the recipe says); Activate both; the key by its name, of each",
            UnderPolicy(PairByRecipe));
        // [agility-policies/whether-the-server-can-make-its-keys]
        // What the library says that the server can make, before anything is made, is what the
        // server does.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Query"/>
        //   <RequestPayload>
        //     <QueryFunction type="Enumeration" value="QueryOperations"/>
        //     <QueryFunction type="Enumeration" value="QueryObjects"/>
        //     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
        //   </RequestPayload>
        Ours(s, Area.Policies, "Policy: whether the server can make its keys",
            "what the check says, and what the server does",
            "Query; Create and Create Key Pair (as each recipe says)",
            UnderPolicy(WhetherItCan));
    }

    // ---- Rules

    private static void RefusedBeforeSent(Session s, Guard guard)
    {
        string name = s.Name();
        CreateRequest request = new CreateRequest().WithObjectType(ObjectType.SymmetricKey)
            .WithAttributes(new KmipAttributes()
                .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
                .AddInteger(Tag.CryptographicLength, 128)
                .AddName(name)
                .AddMask(Tag.CryptographicUsageMask, Kit.CipherUsage));
        Client client = s.Client();
        try
        {
            s.Track(client.Send(request).UniqueIdentifier);
            throw Fail.Wrong("the AES-128 key was made");
        }
        catch (KmipException e)
        {
            if (e.Kind != ErrorKind.Refused)
            {
                throw Session.FailFrom("Create", s.Keep(e));
            }
            Session.Ensure(e.Message.Contains("length", StringComparison.Ordinal),
                "the refusal does not name the rule: " + e.Message);
        }
        Session.Ensure(LocateByName(s, name).Count == 0, "the server has the refused key");
    }

    /// <summary>The <i>Contact Information</i> of a new AES-256 key.</summary>
    private static Item? Contact(Session s) =>
        Kit.GetAttribute(s, Kit.CreateAes(s, 256, Kit.CipherUsage), Tag.ContactInformation);

    private static void FilledIn(Session s, Guard guard)
    {
        Item? read = Contact(s);
        Session.Ensure(Kit.ItemEqual(read, Item.Text(Tag.ContactInformation, ContactText)),
            () => "the key has " + Kit.ItemLine(read));
    }

    private static void Warned(Session s, Guard guard)
    {
        var seen = new List<Finding>();
        guard.OnFinding(seen.Add);
        Item? read = Contact(s);
        Session.Ensure(read is null, () => "the key has " + Kit.ItemLine(read));
        Session.Ensure(seen.Any(finding => finding.Kind == FindingKind.Filled && !finding.Enforced),
            () => "the rule was not reported: " + string.Join("; ", seen));
    }

    private static void Rules(Session s)
    {
        // [agility-policies/what-a-rule-refuses-is-not-sent]
        // The library refuses a key shorter than the policy says, with the reason, and the server
        // never has it.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <Attributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //   </RequestPayload>
        Ours(s, Area.Policies, "Policy: what a rule refuses is not sent",
            "an AES-128 key, where the policy asks for 256 bits",
            "Create (AES-128, refused before it is sent); Locate (Name)",
            UnderPolicy(RefusedBeforeSent));
        // [agility-policies/a-field-a-rule-fills]
        // The rule adds an attribute that the program did not write, and the key has it.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
        //       <ApplicationSpecificInformation>
        //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
        //         <ApplicationData type="TextString"
        //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (133 characters)"/>
        //       </ApplicationSpecificInformation>
        //     </Attributes>
        //   </RequestPayload>
        Ours(s, Area.Policies, "Policy: a field a rule fills in", "Contact Information",
            "Create (AES-256, the rule adds the attribute); Get Attributes (Contact Information)",
            UnderPolicy(FilledIn));
        // [agility-policies/warn-mode-sends-and-reports]
        // In warn mode the request goes as the program wrote it, and the program is told what the
        // rule would have added.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //   </RequestPayload>
        Ours(s, Area.Policies, "Policy: warn mode sends and reports", "a field it would fill in",
            "Create (AES-256, sent as it is); Get Attributes (Contact Information)",
            UnderPolicy(Warned, mode: Mode.Warn));
    }

    // ---- What the keys say

    private static void Mark(Session s, Guard guard)
    {
        string key = Make(s, guard, "dek", s.Name()).UniqueIdentifier.Text!;
        Item? information = Kit.GetAttributes(s, key, Tag.ApplicationSpecificInformation)
            .FirstOrDefault(item => Kit.ChildText(item, Tag.ApplicationNamespace) == Guard.TagNamespace);
        string mark = Kit.ChildText(information, Tag.ApplicationData) ?? throw Fail.Wrong("the key has no mark");
        Session.Ensure(mark.Contains("\"recipe\":\"dek\"", StringComparison.Ordinal),
            "the mark does not name the recipe: " + mark);
        IReadOnlyList<Id> found = Operations.Locate(s, new KmipAttributes().AddItem(Item.Structure(
            Tag.ApplicationSpecificInformation,
            Item.Text(Tag.ApplicationNamespace, Guard.TagNamespace),
            Item.Text(Tag.ApplicationData, mark))));
        Session.Ensure(found.Any(id => id.Text == key),
            () => "Locate by the mark does not find the key: " + Operations.IdsLine(found));
    }

    private static InventoryKey In(Inventory inventory, string id) =>
        inventory.Keys.FirstOrDefault(key => key.UniqueIdentifier == id)
            ?? throw Fail.Wrong(id + " is not in the inventory");

    private static void TheInventory(Session s)
    {
        string old = Operations.CreateAes(s, 128, null, null);
        UnderPolicy((s, guard) =>
        {
            string made = Make(s, guard, "dek", s.Name()).UniqueIdentifier.Text!;
            Inventory inventory = Step(s, "the inventory", c => guard.Inventory(c));
            Session.Ensure(inventory.Complete, "the inventory is not complete");
            InventoryKey key = In(inventory, made);
            InventoryKey unmarked = In(inventory, old);
            Session.Ensure(key.MadeUnder == MadeUnder.InForce && key.Today.Answer == RulesAnswer.Allowed,
                $"the new key: {key.MadeUnder}, {key.Today}");
            Session.Ensure(unmarked.MadeUnder == MadeUnder.Unmarked
                    && unmarked.Today is { Answer: RulesAnswer.Refused, Rule: "length" },
                $"the AES-128 key: {unmarked.MadeUnder}, {unmarked.Today}");
            Session.Ensure(key.QuantumSafe == true && unmarked.QuantumSafe == true,
                $"quantum safe: AES-256 {key.QuantumSafe}, AES-128 {unmarked.QuantumSafe}");
            string csv = inventory.Csv();
            Session.Ensure(csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries).Length == inventory.Keys.Count + 1
                    && csv.Contains($"{made},Symmetric Key,", StringComparison.Ordinal),
                "the CSV has not a row for each key");
            string cbom = inventory.Cbom();
            Session.Ensure(cbom.Contains("\"specVersion\": \"1.6\"", StringComparison.Ordinal)
                    && cbom.Contains($"\"bom-ref\": \"key:{made}\"", StringComparison.Ordinal),
                "the CBOM has not the key");
        })(s);
    }

    private static void Marks(Session s)
    {
        // [agility-policies/the-mark-of-the-policies-in-a-key]
        // A key made by a recipe says which one, and is found by it.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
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
        Ours(s, Area.Policies, "Policy: the mark of the policies in a key", "Application Specific Information",
            "Create (as the recipe says, marked); Get Attributes (Application Specific Information); "
                + "Locate (by it)",
            UnderPolicy(Mark));
        // [agility-inventory/the-inventory]
        // The inventory has every key, and says which was made under the policy in force, which the
        // policy would refuse today and which resist a quantum computer. Both forms, CSV and CBOM,
        // have them.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <MaximumItems type="Integer" value="500"/>
        //     <Attributes>
        //       <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     </Attributes>
        //   </RequestPayload>
        Ours(s, Area.Inventory, "Policy: the inventory",
            "a key made under the policy, and one the policy would refuse today; whether each resists a quantum "
                + "computer; the inventory as CSV and as a CBOM",
            "Create (as the recipe says); Create (AES-128, without the policy); Locate and Get Attributes of "
                + "every key",
            TheInventory);
    }

    // ---- A new version

    private static void FromFolder(Session s)
    {
        try
        {
            string folder = Directory.CreateTempSubdirectory("kmipkit-interop-").FullName;
            try
            {
                Follow(s, folder);
            }
            finally
            {
                Directory.Delete(folder, recursive: true);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw Fail.Wrong("the folder of policies: " + e.Message);
        }
    }

    private static void Follow(Session s, string folder)
    {
        string file = Path.Combine(folder, "interop.yaml");
        File.WriteAllText(file, PolicyText(128));
        try
        {
            // Without a time to read again, it is read when the check says.
            using var store = new Store(Source.Folder(folder));
            using Guard guard = store.Guard(Mode.Enforce);
            Guarded(s, guard, (s, guard) =>
            {
                ExpectLength(s, Make(s, guard, "dek", s.Name()).UniqueIdentifier.Text!, 128);
                File.WriteAllText(file, PolicyText(256));
                IReadOnlyList<Change> changes = store.Refresh();
                Session.Ensure(changes.Any(change => change.Kind == ChangeKind.Applied),
                    () => "the new version was not applied: " + string.Join("; ", changes));
                ExpectLength(s, Make(s, guard, "dek", s.Name()).UniqueIdentifier.Text!, 256);
            });
        }
        catch (AgilityException e)
        {
            throw Fail.Wrong("the store: " + e.Message);
        }
    }

    private static void NewVersions(Session s)
    {
        // [agility-store/a-new-version-while-the-program-runs]
        // When the file of the policy changes, the next key is made as the new version says,
        // without starting the program again.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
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
        Ours(s, Area.Store, "Policy: a new version while the program runs", "from a folder",
            "Create (as the recipe says: AES-128); the policy changes; Create (as the recipe says: AES-256); "
                + "Get Attributes (Cryptographic Length)",
            FromFolder);
    }

    // ---- Rotation and migration

    private static void KeyRotated(Session s, Guard guard)
    {
        string name = s.Name();
        string old = MakeActive(s, guard, "dek", name).UniqueIdentifier.Text!;
        Encrypted before = Encrypt(s, old);
        Rotated rotated = Step(s, "Re-key by policy", c => guard.Rotate(c, "dek", name));
        string key = Replaced(s, guard, name, rotated);
        ExpectDecrypts(s, before);
        ExpectDecrypts(s, Encrypt(s, key));
    }

    private static void PairRotated(Session s, Guard guard)
    {
        string name = s.Name();
        MakeActive(s, guard, "signing", name);
        Rotated rotated = Step(s, "Re-key Key Pair by policy", c => guard.Rotate(c, "signing", name));
        Replaced(s, guard, name, rotated);
    }

    private static void NotDue(Session s, Guard guard)
    {
        string name = s.Name();
        MakeActive(s, guard, "dek", name);
        Rotated? due = Step(s, "Re-key if due", c => guard.RotateIfDue(c, "dek", name));
        if (due is not null)
        {
            Track(s, due.Created);
            throw Fail.Wrong("a key just made was rotated");
        }
    }

    /// <summary>A key rotated by an asynchronous client of a pool.</summary>
    private static void RotatedOverThePool(Session s, Guard guard)
    {
        string name = s.Name();
        MakeActive(s, guard, "dek", name);
        async Task<Rotated> Rotate()
        {
            await using AsyncPool pool = await AsyncPool.OpenAsync(s.ConnectOptions().WithRequestHook(guard.Hook), 2);
            await using AsyncClient client = await pool.AcquireAsync();
            return await guard.RotateAsync(client, "dek", name);
        }
        Replaced(s, guard, name, Step(s, "Re-key by policy", _ => Rotate().GetAwaiter().GetResult()));
    }

    private static void Rotation(Session s)
    {
        // [agility-rotate/a-key-rotated-by-its-name]
        // The program goes on with the same name: it is now that of the new key. What the old one
        // encrypted can still be decrypted.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReKey"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        Ours(s, Area.Rotate, "Policy: a key rotated by its name", "AES-256, with what the old key encrypted",
            "Create (as the recipe says); Activate; Encrypt; Re-key; the key by its name; Decrypt with the old "
                + "key; Encrypt and Decrypt with the new one",
            UnderPolicy(KeyRotated));
        // [agility-rotate/a-key-pair-rotated-by-its-name]
        // The name is now that of the new pair.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReKeyKeyPair"/>
        //   <RequestPayload>
        //     <PrivateKeyUniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        Ours(s, Area.Rotate, "Policy: a key pair rotated by its name", "RSA-2048",
            "Create Key Pair (as the recipe says); Activate both; Re-key Key Pair; the key by its name",
            UnderPolicy(PairRotated));
        // [agility-rotate/a-key-that-is-not-due-is-not-rotated]
        // A key that was just made is not rotated when the policy says every 90 days.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="Name"/>
        //     <AttributeReference type="Enumeration" value="State"/>
        //     <AttributeReference type="Enumeration" value="ObjectType"/>
        //     <AttributeReference type="Enumeration" value="CryptographicAlgorithm"/>
        //     <AttributeReference type="Enumeration" value="CryptographicLength"/>
        //     <AttributeReference type="Enumeration" value="CryptographicUsageMask"/>
        //     <AttributeReference type="Enumeration" value="Sensitive"/>
        //     <AttributeReference type="Enumeration" value="Extractable"/>
        //     <AttributeReference type="Enumeration" value="InitialDate"/>
        //     <AttributeReference type="Enumeration" value="ActivationDate"/>
        //     <AttributeReference type="Enumeration" value="ProtectStopDate"/>
        //     <AttributeReference type="Enumeration" value="DeactivationDate"/>
        //     <AttributeReference type="Enumeration" value="Link"/>
        //     <AttributeReference type="Enumeration" value="ApplicationSpecificInformation"/>
        //     <AttributeReference>
        //       <VendorIdentification type="TextString" value="kmipkit"/>
        //       <AttributeName type="TextString" value="agility-policy"/>
        //     </AttributeReference>
        //     <AttributeReference type="Enumeration" value="Description"/>
        //   </RequestPayload>
        Ours(s, Area.Rotate, "Policy: a key that is not due is not rotated", "just made, with rotate_every 90 days",
            "Create (as the recipe says); Activate; Get Attributes (its dates)",
            UnderPolicy(NotDue));
        // [agility-rotate/a-key-rotated-over-the-asynchronous-pool]
        // The same rotation, with a client of the asynchronous pool: the name is now that of the
        // new key.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReKey"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        Ours(s, Area.Rotate, "Policy: a key rotated over the asynchronous pool", "AES-256",
            "Create (as the recipe says); Activate; Re-key, by a client of the asynchronous pool; the key by its name",
            UnderPolicy(RotatedOverThePool));
    }

    private static void Migrated(Session s, Guard guard)
    {
        string name = s.Name();
        string old = MakeActive(s, guard, "dek", name).UniqueIdentifier.Text!;
        Encrypted before = Encrypt(s, old);
        using (Policy policy = Policy.FromYaml(PolicyText(256)))
        {
            guard.SetPolicy(policy);
        }
        Rotated migrated = Step(s, "the migration", c => guard.Migrate(c, "dek", name))
            ?? throw Fail.Wrong("the AES-128 key was not migrated");
        string key = Replaced(s, guard, name, migrated);
        ExpectLength(s, key, 256);
        ExpectDecrypts(s, before);
        Rotated? again = Step(s, "the migration, again", c => guard.Migrate(c, "dek", name));
        if (again is not null)
        {
            Track(s, again.Created);
            throw Fail.Wrong("it was migrated twice");
        }
    }

    private static void Migration(Session s)
    {
        // [agility-migrate/a-key-migrated-to-what-the-recipe-says]
        // When the recipe asks for another length, a new key takes the name and the links, the old
        // one still decrypts, and doing it again does nothing.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0-migrating"/>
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
        Ours(s, Area.Migrate, "Policy: a key migrated to what the recipe says now",
            "AES-128 to AES-256, with what the old key encrypted",
            "Create (as the recipe says: AES-128); Activate; Encrypt; the policy changes; Create (AES-256); "
                + "the links, the Name and Activate; the key by its name; Decrypt with the old key",
            UnderPolicy(Migrated, length: 128));
    }

    // ---- Encrypting again

    private static void EncryptedAgain(Session s, Guard guard, bool throughTheClient)
    {
        string name = s.Name();
        string old = MakeActive(s, guard, "dek", name).UniqueIdentifier.Text!;
        Encrypted before = Encrypt(s, old);
        Created key = Step(s, "Re-key by policy", c => guard.Rotate(c, "dek", name)).Created;
        Track(s, key);
        var options = new ReencryptOptions
        {
            ThroughTheClient = throughTheClient,
            CryptographicParameters = Kit.Gcm(),
        };
        Encrypted moved = Step(s, "encrypting again", c => guard.Reencrypt(c, "dek", name, before, options))
            ?? throw Fail.Wrong("the data was taken for encrypted already");
        Session.Ensure(moved.UniqueIdentifier == key.UniqueIdentifier,
            $"it is under {moved.UniqueIdentifier}, not {key.UniqueIdentifier}");
        ExpectDecrypts(s, moved);
    }

    private static void EncryptingAgain(Session s)
    {
        const string sent = "Create (as the recipe says); Activate; Encrypt; Re-key; Decrypt with the old key and "
            + "Encrypt with the new one; Decrypt";
        // [agility-migrate/data-encrypted-again]
        // What the old key encrypted is encrypted with the new one, in one message that does not
        // give the plaintext or through the program, and is decrypted with it.
        // It makes 2 checks: Policy: data encrypted again inside the server: in one batch, without
        // giving the plaintext | Policy: data encrypted again through the program: the plaintext
        // comes and goes back.
        // It sends, in KMIP 2.1, for Policy: data encrypted again inside the server: in one batch,
        // without giving the plaintext (in the others change Data, Ephemeral):
        //   <Operation type="Enumeration" value="Decrypt"/>
        //   <Ephemeral type="Boolean" value="true"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <RandomIV type="Boolean" value="true"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
        //   </RequestPayload>
        Ours(s, Area.Migrate, "Policy: data encrypted again inside the server",
            "in one batch, without giving the plaintext", sent,
            UnderPolicy((s, guard) => EncryptedAgain(s, guard, false)));
        // [agility-migrate/data-encrypted-again]
        // What the old key encrypted is encrypted with the new one, in one message that does not
        // give the plaintext or through the program, and is decrypted with it.
        // It makes 2 checks: Policy: data encrypted again inside the server: in one batch, without
        // giving the plaintext | Policy: data encrypted again through the program: the plaintext
        // comes and goes back.
        // It sends, in KMIP 2.1, for Policy: data encrypted again inside the server: in one batch,
        // without giving the plaintext (in the others change Data, Ephemeral):
        //   <Operation type="Enumeration" value="Decrypt"/>
        //   <Ephemeral type="Boolean" value="true"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <RandomIV type="Boolean" value="true"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
        //   </RequestPayload>
        Ours(s, Area.Migrate, "Policy: data encrypted again through the program",
            "the plaintext comes and goes back", sent,
            UnderPolicy((s, guard) => EncryptedAgain(s, guard, true)));
    }

    // ---- Two signatures

    private static void TwoSignatures(Session s, Guard guard)
    {
        Item parameters = Kit.Padded(CryptographicAlgorithm.Rsa, PaddingMethod.Pss, HashingAlgorithm.Sha256);
        SignWith[] keys =
            [new("signing", s.Name(), parameters), new("signing-long", s.Name(), parameters)];
        foreach (SignWith key in keys)
        {
            MakeActive(s, guard, key.Recipe, key.Name);
        }
        IReadOnlyList<KeySignature> signed = Step(s, "two signatures", c => guard.SignDual(c, keys, Plaintext));
        Step(s, "verifying the two", c => guard.VerifyDual(c, Plaintext, signed));

        byte[] wrong = (byte[])signed[0].Signature.Clone();
        wrong[0] ^= 1;
        KeySignature[] altered = [signed[0] with { Signature = wrong }, signed[1]];
        bool taken = Step(s, "verifying one altered", c =>
        {
            try
            {
                guard.VerifyDual(c, Plaintext, altered);
                return true;
            }
            catch (AgilityException e) when (e.Status == AgilityStatus.NotVerified)
            {
                return false;
            }
        });
        Session.Ensure(!taken, "an altered signature was taken for valid");
        IReadOnlyList<SignatureCheck> checks = Step(s, "verifying one altered, if one is enough",
            c => guard.VerifyDual(c, Plaintext, altered, new VerifyOptions { OneIsEnough = true }));
        Session.Ensure(checks[0].State != SignatureState.Valid && checks[1].State == SignatureState.Valid,
            () => "the checks are " + string.Join(", ", checks));
    }

    private static void Signatures(Session s)
    {
        // [agility-migrate/two-signatures-of-a-document]
        // The document has two signatures, of two keys. If one is altered, the two are not taken
        // for valid, and one is enough only if the policy says so.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="PSS"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <SaltLength type="Integer" value="32"/>
        //       <MaskGenerator type="Enumeration" value="MGF1"/>
        //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(22 bytes)"/>
        //   </RequestPayload>
        Ours(s, Area.Migrate, "Policy: two signatures of a document", "RSA-2048 and RSA-3072, PSS with SHA-256",
            "Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of both; the same "
                + "with one altered",
            UnderPolicy(TwoSignatures));
        // [agility-migrate/two-signatures-one-of-them-post-quantum]
        // The document has a signature of today and a post-quantum one, and the server verifies
        // both.
        // It sends, in KMIP 3.0:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(22 bytes)"/>
        //   </RequestPayload>
        Ours(s, Area.Migrate, "Policy: two signatures, one of them post-quantum",
            "RSA-2048 (PSS with SHA-256) and ML-DSA-65",
            "Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of both",
            HybridSignatures);
    }

    /// <summary>The recipe of a post-quantum key pair, which only KMIP 3.0 has.</summary>
    private const string PostQuantum = """
          signing-pq:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: ML-DSA-65}
            private_key_attributes: {Cryptographic Usage Mask: [Sign]}
            public_key_attributes: {Cryptographic Usage Mask: [Verify]}

        """;

    /// <summary>The same with a signature that a quantum computer does not forge.</summary>
    private static void HybridSignatures(Session s)
    {
        Versions.Since(s, KmipVersion.V3_0, "ML-DSA-65");
        UnderPolicy((s, guard) =>
        {
            string text = PolicyText(256);
            using (Policy policy = Policy.FromYaml(text.Insert(text.IndexOf("rules:", StringComparison.Ordinal), PostQuantum)))
            {
                guard.SetPolicy(policy);
            }
            SignWith[] keys =
            [
                new("signing", s.Name(), Kit.Padded(CryptographicAlgorithm.Rsa, PaddingMethod.Pss, HashingAlgorithm.Sha256)),
                new("signing-pq", s.Name(), Item.Structure(Tag.CryptographicParameters,
                    Item.Enumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.MlDsa65))),
            ];
            foreach (SignWith key in keys)
            {
                MakeActive(s, guard, key.Recipe, key.Name);
            }
            IReadOnlyList<KeySignature> signed = Step(s, "two signatures", c => guard.SignDual(c, keys, Plaintext));
            Step(s, "verifying the two", c => guard.VerifyDual(c, Plaintext, signed));
        })(s);
    }

    // ---- Certificates (docs/certificates.md): they need no policy

    private static void CertificateEndsSoon(Session s)
    {
        string id = Kit.TextOf(s.Go("Register", new RegisterRequest().WithObjectType(ObjectType.Certificate)
            .WithAttributes(new KmipAttributes())
            .WithObject(Objects.CertificateObject(Local.Certificate(Local.Rsa(), s.Name())))).UniqueIdentifier)!;
        s.Track(id);
        CertificateInventory list = Step(s, "the certificates", c => Certificates.List(c, TimeSpan.FromDays(60)));
        Session.Ensure(list.Complete, "the list is not complete");
        InventoryCertificate one = list.Certificates.FirstOrDefault(found => found.UniqueIdentifier == id)
            ?? throw Fail.Wrong($"{id} is not in the list");
        Session.Ensure(one.Expiring == true && one.NotAfter is not null,
            () => $"whether it ends soon: {one.Expiring}, its date: {one.NotAfter}, {one.Error}");
    }

    /// <summary>The renewal, and if the server refuses it, again with a PKCS#10 request made here.</summary>
    private static Renewed Renew(Session s, string old, string commonName)
    {
        try
        {
            return Step(s, "the renewal", c => Certificates.Renew(c, old));
        }
        catch (Fail refusal)
        {
            if (!refusal.WasRefused)
            {
                throw;
            }
            var options = new RenewOptions
            {
                CertificateRequest = Local.CertificateRequest(Local.Rsa(), commonName),
            };
            Renewed renewed;
            try
            {
                renewed = Step(s, "the renewal with a certificate request",
                    c => Certificates.Renew(c, old, options));
            }
            catch (Fail)
            {
                throw refusal;
            }
            s.Note("the server renews the certificate with its request sent again");
            return renewed;
        }
    }

    private static void CertificateIssuedAgain(Session s)
    {
        string commonName = s.Name();
        string old = Operations.Issued(s, commonName);
        // Whether the server activates certificates or not does not matter.
        try
        {
            Kit.Activate(s, old);
        }
        catch (Fail)
        {
            // Forgiven.
        }
        Renewed renewed = Renew(s, old, commonName);
        string made = renewed.Created.UniqueIdentifier.Text!;
        s.Track(made);
        foreach (RotationProblem problem in renewed.Problems)
        {
            s.Note($"{problem.Kind}: {problem.Message}");
        }
        // Issued one after the other, the two can end at the same time.
        string kinds = string.Join(", ", renewed.Problems.Select(problem => problem.Kind)
            .Where(kind => kind != RotationProblemKind.Dates));
        Session.Ensure(kinds.Length == 0, $"the new certificate was made, with problems: {kinds}");
        string? by = renewed.Replaced.ReplacedBy?.Text;
        Session.Ensure(made != old && by == made, $"{old} is replaced by {by}, and the new one is {made}");
    }

    private static void CertificateChecks(Session s)
    {
        // [agility-certificates/the-one-that-ends-soon]
        // Of the certificates of the server, the list says that the one of 30 days ends within 60,
        // and when.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <MaximumItems type="Integer" value="500"/>
        //     <Attributes>
        //       <ObjectType type="Enumeration" value="Certificate"/>
        //     </Attributes>
        //   </RequestPayload>
        s.Check(Area.Certificates, "Certificates: the one that ends soon", "of 30 days, asked for those that end within 60",
            "Register (a self-signed certificate made here); Locate, and Get Attributes and Get of every certificate",
            CertificateEndsSoon);
        // [agility-certificates/one-issued-again]
        // The library asks for the certificate again: there is another one, and the two are linked.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReCertify"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.Check(Area.Certificates, "Certificates: one issued again", "a certificate the server issued",
            "Certify; Activate; Get and Get Attributes; Re-certify, with a PKCS#10 request if the server refuses "
                + "without one; Get and Get Attributes of both; their links",
            CertificateIssuedAgain);
        // [agility-inventory/without-policies-with-the-certificates]
        // Without any policy, the inventory has a key and a certificate, and both are in one CBOM.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <MaximumItems type="Integer" value="500"/>
        //     <Attributes>
        //       <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     </Attributes>
        //   </RequestPayload>
        s.CheckIf(Area.Inventory, "Inventory: without policies, with the certificates",
            "a key and a certificate, in one CBOM",
            "Create (AES-256); Register (a self-signed certificate made here); Locate, Get Attributes and Get of every "
                + "key and certificate",
            ["Create", "Register", "Locate", "Get Attributes", "Get"], InventoryWithoutPolicies);
        // [agility-certificates/one-of-the-authority-of-issuer]
        // The authority of the server that --issuer names signs a certificate request made here.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Certify"/>
        //   <RequestPayload>
        //     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
        //     <CertificateRequestValue type="ByteString" value="(bytes)"/>
        //     <Attributes>
        //       <Link>
        //         <LinkType type="Enumeration" value="CertificateLink"/>
        //         <LinkedObjectIdentifier type="TextString" value="authority"/>
        //       </Link>
        //     </Attributes>
        //   </RequestPayload>
        s.CheckIf(Area.Certificates, "Certificates: one of the authority of --issuer", "of a PKCS#10 request made here",
            "Get (the certificate of --issuer); Certify, with a Certificate Link to it; Get (the new certificate)",
            ["--issuer", "Certify", "Get"], OfTheIssuer);
    }

    /// <summary>What is in the server, for a program without policies.</summary>
    private static void InventoryWithoutPolicies(Session s)
    {
        string key = Kit.CreateAes(s, 256, Kit.CipherUsage);
        string certificate = Kit.Register(s,
            Objects.CertificateObject(Local.Certificate(Local.Rsa(), s.Name())), null);
        Inventory keys = Step(s, "the inventory", c => Inventory.Read(c));
        CertificateInventory certificates =
            Step(s, "the certificates", c => Certificates.List(c, TimeSpan.FromDays(60)));
        Session.Ensure(keys.Complete && certificates.Complete, "the inventory is not complete");
        InventoryKey one = In(keys, key);
        Session.Ensure(one.QuantumSafe == true && one.Length == 256, () => $"the key is {one}");
        string cbom = keys.Cbom(certificates);
        Session.Ensure(cbom.Contains($"\"bom-ref\": \"key:{key}\"", StringComparison.Ordinal)
                && cbom.Contains($"\"bom-ref\": \"certificate:{certificate}\"", StringComparison.Ordinal),
            "the CBOM has not the key and the certificate");
    }

    /// <summary>
    /// A certificate of the authority the user says. KMIP has no field to choose one: it is
    /// asked for as the parent of the new certificate, a Certificate Link (KMIP 2.1, Link).
    /// </summary>
    private static void OfTheIssuer(Session s)
    {
        string issuer = Options.Option("issuer")!;
        byte[] request = Local.CertificateRequest(Local.Rsa(), s.Name());
        string made = Operations.Certify(s, "Certify", null, CertificateRequestType.Pkcs10, request,
            new KmipAttributes().AddItem(Kit.MakeLinkAttribute(s, LinkType.CertificateLink, issuer)));
        // Read, and nothing else: it is the user's.
        Local.X509 authority = Operations.GetCertificate(s, issuer);
        Session.Ensure(Local.VerifyCertificateSignature(Operations.GetCertificate(s, made), authority),
            "the certificate is not signed by the authority of --issuer");
    }

    // ---- The policies of --policy

    /// <summary>Keys as the recipes of the user say, under the user's rules.</summary>
    private static void Theirs(Session s, string path)
    {
        try
        {
            if (!Directory.Exists(path))
            {
                using Policy policy = Policy.FromFile(path);
                using var guard = new Guard(policy, Mode.Enforce);
                TheirRecipes(s, guard);
                return;
            }
            // Read when the guard is made, and not by itself.
            using var store = new Store(Source.Folder(path));
            using Guard ofTheFolder = store.Guard(Mode.Enforce);
            TheirRecipes(s, ofTheFolder);
        }
        catch (AgilityException e)
        {
            string can = OfTheirRecipes[2].Row;
            s.Check(Area.Policies, can, "of --policy", "nothing",
                _ => throw Fail.Wrong($"the policies of --policy: {e.Message}"));
            foreach ((string row, Area area) in OfTheirRecipes.Where(each => each.Row != can))
            {
                s.NotRun(area, row, "of --policy", "nothing", "the policies of --policy cannot be read");
            }
        }
    }

    private static void TheirRecipes(Session s, Guard guard)
    {
        // [agility-policies/of-the-option/can-make]
        // With the policies of --policy, what the library says that the server can make is what the
        // server does.
        // No message here: it is what those policies say.
        s.Check(Area.Policies, OfTheirRecipes[2].Row, "of --policy: what the check says, and what the server does",
            "Query; Create and Create Key Pair (as each recipe says)", s1 => Guarded(s1, guard, WhetherItCan));
        var recipes = new List<Recipe>();
        foreach (Policy policy in guard.Policies())
        {
            using (policy)
            {
                recipes.AddRange(policy.Recipes.Select(name => policy.Recipe(name)!));
            }
        }
        foreach ((bool pairs, string row, string rotated, string what) in new[]
        {
            (false, OfTheirRecipes[0].Row, OfTheirRecipes[3].Row, "a key"),
            (true, OfTheirRecipes[1].Row, OfTheirRecipes[4].Row, "a key pair"),
        })
        {
            List<Recipe> some = recipes.Where(recipe => recipe.Makes is KeyRequest.Pair == pairs).ToList();
            if (some.Count == 0)
            {
                string why = $"no recipe of --policy makes {what}";
                s.NotRun(Area.Policies, row, "of --policy", "nothing", why);
                s.NotRun(Area.Rotate, rotated, "of --policy", "nothing", why);
            }
            foreach (Recipe recipe in some)
            {
                string variant = $"the recipe {recipe.Name} of --policy";
                // [agility-policies/of-the-option/recipe]
                // Each recipe of --policy makes its key, as it says.
                // No message here: it is what those policies say.
                s.Check(Area.Policies, row, variant,
                    "Create or Create Key Pair (as the recipe says); Get Attributes",
                    s1 => Guarded(s1, guard, (s2, _) => AsTheRecipeSays(s2, guard, recipe)));
                // [agility-rotate/of-the-option]
                // A key of each recipe of --policy is rotated, and its name is that of the new one.
                // No message here: it is what those policies say.
                s.Check(Area.Rotate, rotated, variant,
                    "Create or Create Key Pair (as the recipe says); Activate; Re-key or Re-key Key Pair; the key by "
                        + "its name",
                    s1 => Guarded(s1, guard, (s2, _) => TheirKeyRotated(s2, guard, recipe.Name)));
            }
        }
    }

    /// <summary>The key has the algorithm and the length its recipe says.</summary>
    private static void AsTheRecipeSays(Session s, Guard guard, Recipe recipe)
    {
        string key = Make(s, guard, recipe.Name, s.Name()).UniqueIdentifier.Text!;
        KmipAttributes? said = recipe.Makes switch
        {
            KeyRequest.Pair pair => pair.CreateKeyPair.CommonAttributes,
            KeyRequest.Key one => one.Create.Attributes,
            _ => null,
        };
        foreach (Item item in said?.Items ?? [])
        {
            if (item.Tag is not (Tag.CryptographicAlgorithm or Tag.CryptographicLength))
            {
                continue;
            }
            Item? has = Kit.GetAttribute(s, key, item.Tag);
            Session.Ensure(Kit.ItemEqual(has, item),
                () => $"the key has {Kit.ItemLine(has)}, and the recipe says {Kit.ItemLine(item)}");
        }
    }

    private static void TheirKeyRotated(Session s, Guard guard, string recipe)
    {
        string name = s.Name();
        Created made = Make(s, guard, recipe, name);
        foreach (string id in new[] { made.UniqueIdentifier.Text, made.PublicKey?.Text }.OfType<string>())
        {
            try
            {
                Kit.Activate(s, id);
            }
            catch (Fail)
            {
                // The recipe may activate it.
            }
        }
        Replaced(s, guard, name, Step(s, "Re-key by policy", c => guard.Rotate(c, recipe, name)));
    }
}
