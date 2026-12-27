#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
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
/// The central server is not here: it needs a certificate of a server, which
/// a verification is not given (verifications/cosmian/agility-examples.sh
/// runs it).
///
/// The counterpart of verifications/rust/src/checks/policies.rs: the same
/// checks, in the same order, with the same rows, variants and texts.
/// </summary>
public static class Policies
{
    private const Area TableArea = Area.Agility;

    /// <summary>The plaintext the checks encrypt and sign.</summary>
    private static readonly byte[] Plaintext = Kit.Text("kmipkit crypto-agility");

    private const string ContactText = "kmipkit-interop@example.com";

    /// <summary>
    /// The policy of the checks, with the length of its data keys. Its rules
    /// are of <i>Create</i> only, so that what a check cleans up is never
    /// refused.
    /// </summary>
    private static string PolicyText(int length) => $$"""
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
    private static void Guarded(Session s, Guard guard, Action<Session, Guard> body)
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
    private static Created Make(Session s, Guard guard, string recipe, string name)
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

    private static void ExpectLength(Session s, string key, int length)
    {
        Item? read = Kit.GetAttribute(s, key, Tag.CryptographicLength);
        Session.Ensure(Kit.ItemEqual(read, Item.Integer(Tag.CryptographicLength, length)),
            () => $"the key has {Kit.ItemLine(read)}, not {length}");
    }

    private static Encrypted Encrypt(Session s, string key)
    {
        EncryptResponse answer = s.Go("Encrypt", new EncryptRequest().WithUniqueIdentifier(key).WithData(Plaintext)
            .WithCryptographicParameters(Operations.GcmRandomIv()));
        Session.Ensure(answer.Data is not null, "Encrypt returned no data");
        return Encrypted.Of(answer, null, Operations.GcmRandomIv());
    }

    private static void ExpectDecrypts(Session s, Encrypted encrypted)
    {
        DecryptResponse answer = s.Go("Decrypt", new DecryptRequest()
            .WithUniqueIdentifier(encrypted.UniqueIdentifier).WithData(encrypted.Data)
            .WithCryptographicParameters(Operations.GcmRandomIv()).WithIvCounterNonce(encrypted.IvCounterNonce)
            .WithAuthenticatedEncryptionTag(encrypted.AuthenticatedEncryptionTag));
        Session.Ensure(answer.Data is not null && answer.Data.AsSpan().SequenceEqual(Plaintext),
            "Decrypt gave something else than what was encrypted");
    }

    private static IReadOnlyList<Id> LocateByName(Session s, string name) =>
        Operations.Locate(s, new KmipAttributes().AddName(name));

    public static void Run(Session s)
    {
        Recipes(s);
        Rules(s);
        Marks(s);
        NewVersions(s);
        Rotation(s);
        Migration(s);
        EncryptingAgain(s);
        Signatures(s);
        CertificateChecks(s);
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

    private static void WhetherItCan(Session s, Guard guard)
    {
        using Policy policy = guard.Policies()[0];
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
            catch (Fail f) when (f.WasRefused)
            {
                made = false;
            }
            Session.Ensure(recipe.Can == Capability.Unknown || (recipe.Can == Capability.Yes) == made,
                $"the check says {can} of {recipe.Recipe}, and the server {(made ? "made" : "did not make")} it");
        }
    }

    private static void Recipes(Session s)
    {
        s.Check(TableArea, "Policy: a key by recipe", "AES-256, named by the program",
            "Create (as the recipe says); Get Attributes (Cryptographic Algorithm, Cryptographic Length); "
                + "Locate (Name)",
            UnderPolicy(KeyByRecipe));
        s.Check(TableArea, "Policy: a key pair by recipe", "RSA-2048, each key with its Name",
            "Create Key Pair (as the recipe says); Activate both; the key by its name, of each",
            UnderPolicy(PairByRecipe));
        s.Check(TableArea, "Policy: whether the server can make its keys",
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
        s.Check(TableArea, "Policy: what a rule refuses is not sent",
            "an AES-128 key, where the policy asks for 256 bits",
            "Create (AES-128, refused before it is sent); Locate (Name)",
            UnderPolicy(RefusedBeforeSent));
        s.Check(TableArea, "Policy: a field a rule fills in", "Contact Information",
            "Create (AES-256, the rule adds the attribute); Get Attributes (Contact Information)",
            UnderPolicy(FilledIn));
        s.Check(TableArea, "Policy: warn mode sends and reports", "a field it would fill in",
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
        s.Check(TableArea, "Policy: the mark of the policies in a key", "Application Specific Information",
            "Create (as the recipe says, marked); Get Attributes (Application Specific Information); "
                + "Locate (by it)",
            UnderPolicy(Mark));
        s.Check(TableArea, "Policy: the inventory",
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
        s.Check(TableArea, "Policy: a new version while the program runs", "from a folder",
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

    private static void Rotation(Session s)
    {
        s.Check(TableArea, "Policy: a key rotated by its name", "AES-256, with what the old key encrypted",
            "Create (as the recipe says); Activate; Encrypt; Re-key; the key by its name; Decrypt with the old "
                + "key; Encrypt and Decrypt with the new one",
            UnderPolicy(KeyRotated));
        s.Check(TableArea, "Policy: a key pair rotated by its name", "RSA-2048",
            "Create Key Pair (as the recipe says); Activate both; Re-key Key Pair; the key by its name",
            UnderPolicy(PairRotated));
        s.Check(TableArea, "Policy: a key that is not due is not rotated", "just made, with rotate_every 90 days",
            "Create (as the recipe says); Activate; Get Attributes (its dates)",
            UnderPolicy(NotDue));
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
        s.Check(TableArea, "Policy: a key migrated to what the recipe says now",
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
            CryptographicParameters = Operations.GcmRandomIv(),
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
        s.Check(TableArea, "Policy: data encrypted again inside the server",
            "in one batch, without giving the plaintext", sent,
            UnderPolicy((s, guard) => EncryptedAgain(s, guard, false)));
        s.Check(TableArea, "Policy: data encrypted again through the program",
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
        s.Check(TableArea, "Policy: two signatures of a document", "RSA-2048 and RSA-3072, PSS with SHA-256",
            "Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of both; the same "
                + "with one altered",
            UnderPolicy(TwoSignatures));
    }

    // ---- Certificates (docs/certificates.md): they need no policy

    private static void CertificateEndsSoon(Session s)
    {
        string id = Kit.Register(s, Objects.CertificateObject(Local.Certificate(Local.Rsa(), s.Name())), null);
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
        s.Check(TableArea, "Certificates: the one that ends soon", "of 30 days, asked for those that end within 60",
            "Register (a self-signed certificate made here); Locate, and Get Attributes and Get of every certificate",
            CertificateEndsSoon);
        s.Check(TableArea, "Certificates: one issued again", "a certificate the server issued",
            "Certify; Activate; Get and Get Attributes; Re-certify, with a PKCS#10 request if the server refuses "
                + "without one; Get and Get Attributes of both; their links",
            CertificateIssuedAgain);
    }
}
