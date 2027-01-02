package io.github.kmipkit.verify.checks;

import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.DecryptRequest;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.agility.AgilityException;
import io.github.kmipkit.agility.Capability;
import io.github.kmipkit.agility.CertificateInventory;
import io.github.kmipkit.agility.Certificates;
import io.github.kmipkit.agility.Change;
import io.github.kmipkit.agility.Created;
import io.github.kmipkit.agility.Encrypted;
import io.github.kmipkit.agility.Finding;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.Inventory;
import io.github.kmipkit.agility.InventoryCertificate;
import io.github.kmipkit.agility.InventoryKey;
import io.github.kmipkit.agility.KeyRequest;
import io.github.kmipkit.agility.KeySignature;
import io.github.kmipkit.agility.KmsReport;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Policy;
import io.github.kmipkit.agility.RecipeCheck;
import io.github.kmipkit.agility.ReencryptOptions;
import io.github.kmipkit.agility.RenewOptions;
import io.github.kmipkit.agility.Renewed;
import io.github.kmipkit.agility.Rotated;
import io.github.kmipkit.agility.RotationProblem;
import io.github.kmipkit.agility.RulesToday;
import io.github.kmipkit.agility.SignWith;
import io.github.kmipkit.agility.SignatureCheck;
import io.github.kmipkit.agility.Source;
import io.github.kmipkit.agility.Store;
import io.github.kmipkit.agility.VerifyOptions;
import io.github.kmipkit.spec.CertificateRequestType;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.LinkType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.PaddingMethod;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Local;
import io.github.kmipkit.verify.Options;
import io.github.kmipkit.verify.Outcome;
import io.github.kmipkit.verify.Session;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletionException;
import java.util.function.Supplier;

/**
 * The package of crypto-agility, {@code io.github.kmipkit.agility}, against
 * the server: the keys its recipes make, the requests its rules refuse, fill
 * in or report, and what it does over time (rotation, migration, encrypting
 * again, two signatures). {@link Agility} measures what the server does by
 * itself; here the package does the work, and a check that does not pass
 * says what a program with policies cannot do on this server.
 *
 * <p>Where policies are kept, and the central server, are in
 * {@link PolicyPlaces}.
 *
 * <p>The counterpart of verifications/runners/rust/src/checks/policies.rs: the same
 * checks, in the same order, with the same rows, variants and texts.
 */
public final class Policies {
    private Policies() {}

    /** The plaintext the checks encrypt and sign. */
    private static final byte[] PLAINTEXT = Kit.text("kmipkit crypto-agility");

    private static final String CONTACT = "kmipkit-interop@example.com";

    /**
     * The policy of the checks, with the length of its data keys. Its rules
     * are of <em>Create</em> only, so that what a check cleans up is never
     * refused.
     */
    static String policyText(int length) {
        return """
            format: 1
            name: interop
            recipes:
              dek:
                object_type: Symmetric Key
                rotate_every: 90 days
                attributes:
                  Cryptographic Algorithm: AES
                  Cryptographic Length: %1$d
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
                allow: {at_least: %1$d}
              - rule: contact
                operations: [Create]
                field: Contact Information
                fill: %2$s
            """.formatted(length, CONTACT);
    }

    /** What a check does under a guard. */
    @FunctionalInterface
    interface Guarded {
        void run(Session s, Guard guard) throws Fail;
    }

    /**
     * Runs {@code body} with every request of the connection under
     * {@code guard}. The connection is dropped afterwards, so that no other
     * check has the guard.
     */
    static void guarded(Session s, Guard guard, Guarded body) throws Fail {
        s.client().setRequestHook(guard.hook());
        try {
            body.run(s, guard);
        } finally {
            s.reconnect();
        }
    }

    /** The same, under a guard of its own with the policy. */
    private static Session.Body underPolicy(int length, Mode mode, Guarded body) {
        return s -> {
            try (Policy policy = ask("the policy", () -> Policy.fromYaml(policyText(length)));
                    Guard guard = ask("the policy", () -> Guard.of(policy, mode))) {
                guarded(s, guard, body);
            }
        };
    }

    private static Session.Body underPolicy(Guarded body) {
        return underPolicy(256, Mode.ENFORCE, body);
    }

    /** What the package says by itself is a wrong result, or that this version of KMIP has not what it needs. */
    static Fail said(String step, AgilityException e) {
        return e.status() == AgilityException.INVALID_REQUEST
            ? new Fail(Outcome.notInVersion(e.getMessage())) : Fail.wrong(step + ": " + e.getMessage());
    }

    /** A call of the package that sends nothing on the connection of the check. */
    static <T> T ask(String step, Supplier<T> call) throws Fail {
        try {
            return call.get();
        } catch (AgilityException e) {
            throw said(step, e);
        }
    }

    /** A call of the package that sends requests. */
    @FunctionalInterface
    private interface Step<T> {
        T run(Client client);
    }

    /**
     * What a step of the package gave. What it says by itself, and is no
     * failure of a request, is a wrong result.
     */
    private static <T> T step(Session s, String step, Step<T> call) throws Fail {
        Client client = s.client();
        try {
            return call.run(client);
        } catch (KmipException e) {
            throw Session.fail(step, s.keep(e));
        } catch (AgilityException e) {
            throw said(step, e);
        }
    }

    private static void track(Session s, Created key) {
        s.track(key.uniqueIdentifier());
        s.track(key.publicKey());
    }

    /** A key made by a recipe. */
    static Created make(Session s, Guard guard, String recipe, String name) throws Fail {
        Created made = step(s, "Create by recipe", c -> guard.createKey(c, recipe, name));
        track(s, made);
        return made;
    }

    /** The same, <em>Active</em>. */
    private static Created makeActive(Session s, Guard guard, String recipe, String name) throws Fail {
        Created made = make(s, guard, recipe, name);
        Kit.activate(s, made.uniqueIdentifier().text());
        if (made.publicKey() != null) {
            Kit.activate(s, made.publicKey().text());
        }
        return made;
    }

    private static void expectName(Session s, Guard guard, String name, String key) throws Fail {
        String found = step(s, "the key by its name", c -> guard.key(c, name)).text();
        Session.ensure(found.equals(key), name + " leads to " + found + ", not " + key);
    }

    /** What a rotation or a migration made, with nothing left to look at. */
    private static String replaced(Session s, Guard guard, String name, Rotated done) throws Fail {
        track(s, done.created());
        for (RotationProblem problem : done.problems()) {
            s.note(problem.kind() + ": " + problem.message());
        }
        Session.ensure(done.problems().isEmpty(), () -> "the new key was made, with problems: "
            + done.problems().stream().map(RotationProblem::kind).toList());
        String key = done.created().uniqueIdentifier().text();
        expectName(s, guard, name, key);
        return key;
    }

    static void expectLength(Session s, String key, int length) throws Fail {
        Item read = Kit.attribute(s, key, Tag.CRYPTOGRAPHIC_LENGTH);
        Session.ensure(Kit.itemEqual(read, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, length)),
            () -> "the key has " + Kit.itemLine(read) + ", not " + length);
    }

    private static Encrypted encrypt(Session s, String key) throws Fail {
        var answer = s.go("Encrypt", new EncryptRequest().uniqueIdentifier(key).data(PLAINTEXT)
            .cryptographicParameters(Operations.gcmRandomIv()));
        Session.ensure(answer.data() != null, "Encrypt returned no data");
        return Encrypted.of(answer, null, Operations.gcmRandomIv());
    }

    private static void expectDecrypts(Session s, Encrypted encrypted) throws Fail {
        var answer = s.go("Decrypt", new DecryptRequest().uniqueIdentifier(encrypted.uniqueIdentifier())
            .data(encrypted.data()).cryptographicParameters(Operations.gcmRandomIv())
            .ivCounterNonce(encrypted.ivCounterNonce())
            .authenticatedEncryptionTag(encrypted.authenticatedEncryptionTag()));
        Session.ensure(Arrays.equals(answer.data(), PLAINTEXT),
            "Decrypt gave something else than what was encrypted");
    }

    private static List<Id> locateByName(Session s, String name) throws Fail {
        return Operations.locate(s, new Attributes().addName(name));
    }

    public static void run(Session s) {
        if (Options.option("policy") != null) {
            ofTheUser(s, Path.of(Options.option("policy")));
        }
        recipes(s);
        rules(s);
        marks(s);
        newVersions(s);
        rotation(s);
        migration(s);
        encryptingAgain(s);
        signatures(s);
        certificates(s);
        PolicyPlaces.run(s);
    }

    // ---- The policies of --policy

    private static final String ONE_KEY = "Policy: a key by recipe";
    private static final String ONE_PAIR = "Policy: a key pair by recipe";
    private static final String CAN = "Policy: whether the server can make its keys";
    private static final String KEY_ROTATED = "Policy: a key rotated by its name";
    private static final String PAIR_ROTATED = "Policy: a key pair rotated by its name";

    /**
     * A check that needs the rules of this program: with policies of the user
     * it is not run, since theirs may say anything else. The rows that
     * --policy runs with its own recipes are of {@link #ofTheUser}.
     */
    static void ours(Session s, Area area, String row, String variant, String sent, Session.Body body) {
        if (Options.option("policy") == null) {
            s.check(area, row, variant, sent, body);
        } else if (!List.of(ONE_KEY, ONE_PAIR, CAN, KEY_ROTATED, PAIR_ROTATED).contains(row)) {
            s.notRun(area, row, variant, sent, "needs the policy of this program, and --policy gives another");
        }
    }

    /** A recipe of --policy, and the attributes it says. */
    private record Said(String name, Attributes says) {}

    /** The rows that say something with any policy. */
    private static void ofTheUser(Session s, Path path) {
        try {
            if (Files.isDirectory(path)) {
                try (Store store = Store.of(Source.folder(path)); Guard guard = store.guard(Mode.ENFORCE)) {
                    ofTheUser(s, guard);
                }
            } else {
                try (Policy policy = Policy.fromFile(path); Guard guard = Guard.of(policy, Mode.ENFORCE)) {
                    ofTheUser(s, guard);
                }
            }
        } catch (AgilityException e) {
            s.check(Area.POLICIES, CAN, "of --policy", "nothing", s1 -> {
                throw Fail.wrong("the policies of --policy: " + e.getMessage());
            });
            for (String row : List.of(ONE_KEY, ONE_PAIR)) {
                s.notRun(Area.POLICIES, row, "of --policy", "nothing", "the policies of --policy cannot be read");
            }
            for (String row : List.of(KEY_ROTATED, PAIR_ROTATED)) {
                s.notRun(Area.ROTATE, row, "of --policy", "nothing", "the policies of --policy cannot be read");
            }
        }
    }

    private static void ofTheUser(Session s, Guard guard) {
        List<Policy> policies = guard.policies();
        try {
            List<Said> keys = new ArrayList<>();
            List<Said> pairs = new ArrayList<>();
            for (Policy policy : policies) {
                for (String name : policy.recipes()) {
                    switch (policy.recipe(name).makes()) {
                        case KeyRequest.Key key -> keys.add(new Said(name, key.create().attributes()));
                        case KeyRequest.Pair pair ->
                            pairs.add(new Said(name, pair.createKeyPair().commonAttributes()));
                    }
                }
            }
            // [agility-policies/of-the-option/can-make]
            // With the policies of --policy, what the library says that the server can make is what
            // the server does.
            // No message here: it is what those policies say.
            s.check(Area.POLICIES, CAN, "of --policy: what the check says, and what the server does",
                "Query; Create and Create Key Pair (as each recipe says)",
                s1 -> guarded(s1, guard, (session, g) -> {
                    for (Policy policy : policies) {
                        foreseen(session, g, policy);
                    }
                }));
            byRecipe(s, guard, keys, ONE_KEY, KEY_ROTATED, "a key");
            byRecipe(s, guard, pairs, ONE_PAIR, PAIR_ROTATED, "a key pair");
        } finally {
            policies.forEach(Policy::close);
        }
    }

    private static void byRecipe(Session s, Guard guard, List<Said> recipes, String made, String rotated,
            String what) {
        if (recipes.isEmpty()) {
            String why = "no recipe of --policy makes " + what;
            s.notRun(Area.POLICIES, made, "of --policy", "nothing", why);
            s.notRun(Area.ROTATE, rotated, "of --policy", "nothing", why);
        }
        for (Said recipe : recipes) {
            String variant = "the recipe " + recipe.name() + " of --policy";
            // [agility-policies/of-the-option/recipe]
            // Each recipe of --policy makes its key, as it says.
            // No message here: it is what those policies say.
            s.check(Area.POLICIES, made, variant, "Create or Create Key Pair (as the recipe says); Get Attributes",
                s1 -> guarded(s1, guard, (session, g) -> {
                    String id = make(session, g, recipe.name(), session.name()).uniqueIdentifier().text();
                    for (int tag : new int[] {Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.CRYPTOGRAPHIC_LENGTH}) {
                        Item says = recipe.says() == null ? null : recipe.says().first(tag);
                        if (says != null) {
                            Item has = Kit.attribute(session, id, tag);
                            Session.ensure(Kit.itemEqual(has, says), () -> "the key has " + Kit.itemLine(has)
                                + ", and the recipe says " + Kit.itemLine(says));
                        }
                    }
                }));
            // [agility-rotate/of-the-option]
            // A key of each recipe of --policy is rotated, and its name is that of the new one.
            // No message here: it is what those policies say.
            s.check(Area.ROTATE, rotated, variant,
                "Create or Create Key Pair (as the recipe says); Activate; Re-key or Re-key Key Pair; "
                    + "the key by its name",
                s1 -> guarded(s1, guard, (session, g) -> recipeRotated(session, g, recipe.name())));
        }
    }

    private static void recipeRotated(Session s, Guard guard, String recipe) throws Fail {
        String name = s.name();
        Created made = make(s, guard, recipe, name);
        for (Id id : new Id[] {made.uniqueIdentifier(), made.publicKey()}) {
            try {
                if (id != null) {
                    Kit.activate(s, id.text());
                }
            } catch (Fail f) {
                // The recipe may activate it.
            }
        }
        replaced(s, guard, name, step(s, "Re-key by policy", c -> guard.rotate(c, recipe, name)));
    }

    // ---- Recipes

    private static void keyByRecipe(Session s, Guard guard) throws Fail {
        String name = s.name();
        String key = make(s, guard, "dek", name).uniqueIdentifier().text();
        List<Item> read = Kit.attributes(s, key, Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.CRYPTOGRAPHIC_LENGTH);
        for (Item expected : List.of(
                Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
                Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256))) {
            Session.ensure(Kit.itemsContain(read, expected),
                () -> "the key does not have " + Kit.itemLine(expected));
        }
        Session.ensure(Operations.onlyId(locateByName(s, name), key),
            "Locate by its Name does not give the key alone");
    }

    private static void pairByRecipe(Session s, Guard guard) throws Fail {
        String name = s.name();
        Created made = makeActive(s, guard, "signing", name);
        Session.ensure(made.publicKey() != null, "no public key was given");
        expectName(s, guard, name, made.uniqueIdentifier().text());
        expectName(s, guard, name + Guard.PUBLIC_SUFFIX, made.publicKey().text());
    }

    private static void whetherItCan(Session s, Guard guard) throws Fail {
        try (Policy policy = guard.policies().get(0)) {
            foreseen(s, guard, policy);
        }
    }

    /** Whether the server makes the keys of {@code policy} that its check says. */
    private static void foreseen(Session s, Guard guard, Policy policy) throws Fail {
        KmsReport report = step(s, "Query", policy::check);
        for (RecipeCheck recipe : report.recipes()) {
            String can = recipe.can().name().toLowerCase(Locale.ROOT);
            s.note(recipe.recipe() + ": " + can + " (" + recipe.why() + ")");
            boolean made;
            try {
                make(s, guard, recipe.recipe(), s.name());
                made = true;
            } catch (Fail f) {
                if (!f.wasRefused() && f.outcome().kind() != Outcome.Kind.NOT_IN_VERSION) {
                    throw f;
                }
                made = false;
            }
            Session.ensure(recipe.can() == Capability.UNKNOWN || (recipe.can() == Capability.YES) == made,
                "the check says " + can + " of " + recipe.recipe() + ", and the server "
                    + (made ? "made" : "did not make") + " it");
        }
    }

    private static void recipes(Session s) {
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
        ours(s, Area.POLICIES, ONE_KEY, "AES-256, named by the program",
            "Create (as the recipe says); Get Attributes (Cryptographic Algorithm, Cryptographic Length); "
                + "Locate (Name)",
            underPolicy(Policies::keyByRecipe));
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
        ours(s, Area.POLICIES, ONE_PAIR, "RSA-2048, each key with its Name",
            "Create Key Pair (as the recipe says); Activate both; the key by its name, of each",
            underPolicy(Policies::pairByRecipe));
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
        ours(s, Area.POLICIES, CAN,
            "what the check says, and what the server does",
            "Query; Create and Create Key Pair (as each recipe says)",
            underPolicy(Policies::whetherItCan));
    }

    // ---- Rules

    private static void refusedBeforeSent(Session s, Guard guard) throws Fail {
        String name = s.name();
        CreateRequest request = new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 128)
            .addName(name)
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, Kit.CIPHER_USAGE));
        Client client = s.client();
        try {
            s.track(client.send(request).uniqueIdentifier());
            throw Fail.wrong("the AES-128 key was made");
        } catch (KmipException e) {
            if (e.kind() != ErrorKind.REFUSED) {
                throw Session.fail("Create", s.keep(e));
            }
            Session.ensure(e.getMessage().contains("length"),
                "the refusal does not name the rule: " + e.getMessage());
        }
        Session.ensure(locateByName(s, name).isEmpty(), "the server has the refused key");
    }

    /** The <em>Contact Information</em> of a new AES-256 key. */
    private static Item contact(Session s) throws Fail {
        return Kit.attribute(s, Kit.createAes(s, 256, Kit.CIPHER_USAGE), Tag.CONTACT_INFORMATION);
    }

    private static void filledIn(Session s, Guard guard) throws Fail {
        Item read = contact(s);
        Session.ensure(Kit.itemEqual(read, Item.text(Tag.CONTACT_INFORMATION, CONTACT)),
            () -> "the key has " + Kit.itemLine(read));
    }

    private static void warned(Session s, Guard guard) throws Fail {
        List<Finding> seen = new ArrayList<>();
        guard.onFinding(seen::add);
        Item read = contact(s);
        Session.ensure(read == null, () -> "the key has " + Kit.itemLine(read));
        Session.ensure(seen.stream().anyMatch(f -> f.kind() == Finding.Kind.FILLED && !f.enforced()),
            () -> "the rule was not reported: " + seen);
    }

    private static void rules(Session s) {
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
        ours(s, Area.POLICIES, "Policy: what a rule refuses is not sent",
            "an AES-128 key, where the policy asks for 256 bits",
            "Create (AES-128, refused before it is sent); Locate (Name)",
            underPolicy(Policies::refusedBeforeSent));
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
        ours(s, Area.POLICIES, "Policy: a field a rule fills in", "Contact Information",
            "Create (AES-256, the rule adds the attribute); Get Attributes (Contact Information)",
            underPolicy(Policies::filledIn));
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
        ours(s, Area.POLICIES, "Policy: warn mode sends and reports", "a field it would fill in",
            "Create (AES-256, sent as it is); Get Attributes (Contact Information)",
            underPolicy(256, Mode.WARN, Policies::warned));
    }

    // ---- What the keys say

    private static void mark(Session s, Guard guard) throws Fail {
        String key = make(s, guard, "dek", s.name()).uniqueIdentifier().text();
        String mark = null;
        for (Item item : Kit.attributes(s, key, Tag.APPLICATION_SPECIFIC_INFORMATION)) {
            if (mark == null && Guard.TAG_NAMESPACE.equals(Kit.childText(item, Tag.APPLICATION_NAMESPACE))) {
                mark = Kit.childText(item, Tag.APPLICATION_DATA);
            }
        }
        Session.ensure(mark != null, "the key has no mark");
        Session.ensure(mark.contains("\"recipe\":\"dek\""), "the mark does not name the recipe: " + mark);
        List<Id> found = Operations.locate(s, new Attributes().addItem(Item.structure(
            Tag.APPLICATION_SPECIFIC_INFORMATION,
            Item.text(Tag.APPLICATION_NAMESPACE, Guard.TAG_NAMESPACE),
            Item.text(Tag.APPLICATION_DATA, mark))));
        Session.ensure(found.stream().anyMatch(id -> key.equals(id.text())),
            () -> "Locate by the mark does not find the key: " + Operations.idsLine(found));
    }

    private static InventoryKey in(Inventory inventory, String id) throws Fail {
        for (InventoryKey key : inventory.keys()) {
            if (id.equals(key.uniqueIdentifier().text())) {
                return key;
            }
        }
        throw Fail.wrong(id + " is not in the inventory");
    }

    private static void inventory(Session s) throws Fail {
        String old = Operations.createAes(s, 128, null, null);
        underPolicy((session, guard) -> {
            String made = make(s, guard, "dek", s.name()).uniqueIdentifier().text();
            Inventory inventory = step(s, "the inventory", guard::inventory);
            Session.ensure(inventory.complete(), "the inventory is not complete");
            InventoryKey key = in(inventory, made);
            InventoryKey unmarked = in(inventory, old);
            Session.ensure(key.madeUnder() == InventoryKey.MadeUnder.IN_FORCE
                    && key.today().answer() == RulesToday.Answer.ALLOWED,
                "the new key: " + key.madeUnder() + ", " + key.today());
            Session.ensure(unmarked.madeUnder() == InventoryKey.MadeUnder.UNMARKED
                    && unmarked.today().answer() == RulesToday.Answer.REFUSED
                    && "length".equals(unmarked.today().rule()),
                "the AES-128 key: " + unmarked.madeUnder() + ", " + unmarked.today());
            Session.ensure(Boolean.TRUE.equals(key.quantumSafe()) && Boolean.TRUE.equals(unmarked.quantumSafe()),
                "quantum safe: AES-256 " + key.quantumSafe() + ", AES-128 " + unmarked.quantumSafe());
            String csv = inventory.csv();
            Session.ensure(csv.split("\r\n").length == inventory.keys().size() + 1
                    && csv.contains(made + ",Symmetric Key,"), "the CSV has not a row for each key");
            String cbom = inventory.cbom();
            Session.ensure(cbom.contains("\"specVersion\": \"1.6\"")
                    && cbom.contains("\"bom-ref\": \"key:" + made + "\""),
                "the CBOM has not the key");
        }).run(s);
    }

    private static void marks(Session s) {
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
        ours(s, Area.POLICIES, "Policy: the mark of the policies in a key", "Application Specific Information",
            "Create (as the recipe says, marked); Get Attributes (Application Specific Information); "
                + "Locate (by it)",
            underPolicy(Policies::mark));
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
        ours(s, Area.INVENTORY, "Policy: the inventory",
            "a key made under the policy, and one the policy would refuse today; whether each resists a quantum "
                + "computer; the inventory as CSV and as a CBOM",
            "Create (as the recipe says); Create (AES-128, without the policy); Locate and Get Attributes of "
                + "every key",
            Policies::inventory);
    }

    // ---- A new version

    private static void fromFolder(Session s) throws Fail {
        Envelopes.inAFolder(s, (s1, folder) -> {
            Path file = folder.resolve("interop.yaml");
            Files.writeString(file, policyText(128));
            // Without a time to read again, it is read when the check says.
            try (Store store = ask("the store", () -> Store.of(Source.folder(folder)));
                    Guard guard = ask("the store", () -> store.guard(Mode.ENFORCE))) {
                PolicyPlaces.keyOf(s1, guard, 128);
                Files.writeString(file, policyText(256));
                PolicyPlaces.refreshed(store, Change.Kind.APPLIED);
                PolicyPlaces.keyOf(s1, guard, 256);
            }
        });
    }

    private static void newVersions(Session s) {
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
        ours(s, Area.STORE, "Policy: a new version while the program runs", "from a folder",
            "Create (as the recipe says: AES-128); the policy changes; Create (as the recipe says: AES-256); "
                + "Get Attributes (Cryptographic Length)",
            Policies::fromFolder);
    }

    // ---- Rotation and migration

    private static void rotated(Session s, Guard guard) throws Fail {
        String name = s.name();
        String old = makeActive(s, guard, "dek", name).uniqueIdentifier().text();
        Encrypted before = encrypt(s, old);
        Rotated rotated = step(s, "Re-key by policy", c -> guard.rotate(c, "dek", name));
        String key = replaced(s, guard, name, rotated);
        expectDecrypts(s, before);
        expectDecrypts(s, encrypt(s, key));
    }

    private static void pairRotated(Session s, Guard guard) throws Fail {
        String name = s.name();
        makeActive(s, guard, "signing", name);
        Rotated rotated = step(s, "Re-key Key Pair by policy", c -> guard.rotate(c, "signing", name));
        replaced(s, guard, name, rotated);
    }

    private static void notDue(Session s, Guard guard) throws Fail {
        String name = s.name();
        makeActive(s, guard, "dek", name);
        Rotated due = step(s, "Re-key if due", c -> guard.rotateIfDue(c, "dek", name));
        if (due != null) {
            track(s, due.created());
            throw Fail.wrong("a key just made was rotated");
        }
    }

    private static void rotatedOverThePool(Session s, Guard guard) throws Fail {
        String name = s.name();
        makeActive(s, guard, "dek", name);
        try (AsyncPool pool = s.step("connect", () -> AsyncPool.open(s.options().requestHook(guard.hook()), 2))) {
            Rotated rotated = step(s, "Re-key by policy", c -> {
                try {
                    return guard.rotateAsync(pool, "dek", name, null).join();
                } catch (CompletionException e) {
                    throw e.getCause() instanceof RuntimeException cause ? cause : e;
                }
            });
            replaced(s, guard, name, rotated);
        }
    }

    private static void rotation(Session s) {
        // [agility-rotate/a-key-rotated-by-its-name]
        // The program goes on with the same name: it is now that of the new key. What the old one
        // encrypted can still be decrypted.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReKey"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        ours(s, Area.ROTATE, KEY_ROTATED, "AES-256, with what the old key encrypted",
            "Create (as the recipe says); Activate; Encrypt; Re-key; the key by its name; Decrypt with the old "
                + "key; Encrypt and Decrypt with the new one",
            underPolicy(Policies::rotated));
        // [agility-rotate/a-key-pair-rotated-by-its-name]
        // The name is now that of the new pair.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReKeyKeyPair"/>
        //   <RequestPayload>
        //     <PrivateKeyUniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        ours(s, Area.ROTATE, PAIR_ROTATED, "RSA-2048",
            "Create Key Pair (as the recipe says); Activate both; Re-key Key Pair; the key by its name",
            underPolicy(Policies::pairRotated));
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
        ours(s, Area.ROTATE, "Policy: a key that is not due is not rotated", "just made, with rotate_every 90 days",
            "Create (as the recipe says); Activate; Get Attributes (its dates)",
            underPolicy(Policies::notDue));
        // [agility-rotate/a-key-rotated-over-the-asynchronous-pool]
        // The same rotation, with a client of the asynchronous pool: the name is now that of the
        // new key.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReKey"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        ours(s, Area.ROTATE, "Policy: a key rotated over the asynchronous pool", "AES-256",
            "Create (as the recipe says); Activate; Re-key, by a client of the asynchronous pool; the key by its name",
            underPolicy(Policies::rotatedOverThePool));
    }

    private static void migrated(Session s, Guard guard) throws Fail {
        String name = s.name();
        String old = makeActive(s, guard, "dek", name).uniqueIdentifier().text();
        Encrypted before = encrypt(s, old);
        try (Policy policy = Policy.fromYaml(policyText(256))) {
            guard.setPolicy(policy);
        }
        Rotated migrated = step(s, "the migration", c -> guard.migrate(c, "dek", name));
        Session.ensure(migrated != null, "the AES-128 key was not migrated");
        String key = replaced(s, guard, name, migrated);
        expectLength(s, key, 256);
        expectDecrypts(s, before);
        Rotated again = step(s, "the migration, again", c -> guard.migrate(c, "dek", name));
        if (again != null) {
            track(s, again.created());
            throw Fail.wrong("it was migrated twice");
        }
    }

    private static void migration(Session s) {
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
        ours(s, Area.MIGRATE, "Policy: a key migrated to what the recipe says now",
            "AES-128 to AES-256, with what the old key encrypted",
            "Create (as the recipe says: AES-128); Activate; Encrypt; the policy changes; Create (AES-256); "
                + "the links, the Name and Activate; the key by its name; Decrypt with the old key",
            underPolicy(128, Mode.ENFORCE, Policies::migrated));
    }

    // ---- Encrypting again

    private static void encryptedAgain(Session s, Guard guard, boolean throughTheClient) throws Fail {
        String name = s.name();
        String old = makeActive(s, guard, "dek", name).uniqueIdentifier().text();
        Encrypted before = encrypt(s, old);
        Created key = step(s, "Re-key by policy", c -> guard.rotate(c, "dek", name)).created();
        track(s, key);
        ReencryptOptions options = new ReencryptOptions().throughTheClient(throughTheClient)
            .cryptographicParameters(Operations.gcmRandomIv());
        Encrypted moved = step(s, "encrypting again", c -> guard.reencrypt(c, "dek", name, before, options));
        Session.ensure(moved != null, "the data was taken for encrypted already");
        Session.ensure(moved.uniqueIdentifier().equals(key.uniqueIdentifier().text()),
            "it is under " + moved.uniqueIdentifier() + ", not " + key.uniqueIdentifier());
        expectDecrypts(s, moved);
    }

    private static void encryptingAgain(Session s) {
        String sent = "Create (as the recipe says); Activate; Encrypt; Re-key; Decrypt with the old key and "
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
        ours(s, Area.MIGRATE, "Policy: data encrypted again inside the server",
            "in one batch, without giving the plaintext", sent,
            underPolicy((session, guard) -> encryptedAgain(session, guard, false)));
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
        ours(s, Area.MIGRATE, "Policy: data encrypted again through the program",
            "the plaintext comes and goes back", sent,
            underPolicy((session, guard) -> encryptedAgain(session, guard, true)));
    }

    // ---- Two signatures

    private static void twoSignatures(Session s, Guard guard) throws Fail {
        Item parameters = Kit.padded(CryptographicAlgorithm.RSA, PaddingMethod.PSS, HashingAlgorithm.SHA_256);
        List<SignWith> keys = List.of(new SignWith("signing", s.name(), parameters),
            new SignWith("signing-long", s.name(), parameters));
        for (SignWith key : keys) {
            makeActive(s, guard, key.recipe(), key.name());
        }
        List<KeySignature> signed = step(s, "two signatures", c -> guard.signDual(c, keys, PLAINTEXT));
        step(s, "verifying the two", c -> guard.verifyDual(c, PLAINTEXT, signed));

        KeySignature first = signed.get(0);
        byte[] wrong = first.signature().clone();
        wrong[0] ^= 1;
        List<KeySignature> altered =
            List.of(new KeySignature(first.id(), wrong, first.cryptographicParameters()), signed.get(1));
        boolean taken = step(s, "verifying one altered", c -> {
            try {
                guard.verifyDual(c, PLAINTEXT, altered);
                return true;
            } catch (AgilityException e) {
                if (e.status() != AgilityException.NOT_VERIFIED) {
                    throw e;
                }
                return false;
            }
        });
        Session.ensure(!taken, "an altered signature was taken for valid");
        List<SignatureCheck> checks = step(s, "verifying one altered, if one is enough",
            c -> guard.verifyDual(c, PLAINTEXT, altered, new VerifyOptions().oneIsEnough(true)));
        Session.ensure(checks.get(0).state() != SignatureCheck.State.VALID
            && checks.get(1).state() == SignatureCheck.State.VALID, () -> "the checks are " + checks);
    }

    /** A recipe more for the policy of the checks. */
    private static final String POST_QUANTUM = """
          signing-pq:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: ML-DSA-65}
            private_key_attributes: {Cryptographic Usage Mask: [Sign]}
            public_key_attributes: {Cryptographic Usage Mask: [Verify]}
        """;

    private static void hybridSignatures(Session s, Guard guard) throws Fail {
        try (Policy policy = ask("the policy cannot be read",
                () -> Policy.fromYaml(policyText(256).replace("rules:", POST_QUANTUM + "rules:")))) {
            guard.setPolicy(policy);
        }
        List<SignWith> keys = List.of(
            new SignWith("signing", s.name(),
                Kit.padded(CryptographicAlgorithm.RSA, PaddingMethod.PSS, HashingAlgorithm.SHA_256)),
            new SignWith("signing-pq", s.name(),
                new Kit.Parameters().algorithm(CryptographicAlgorithm.ML_DSA_65).item()));
        for (SignWith key : keys) {
            makeActive(s, guard, key.recipe(), key.name());
        }
        List<KeySignature> signed = step(s, "two signatures", c -> guard.signDual(c, keys, PLAINTEXT));
        step(s, "verifying the two", c -> guard.verifyDual(c, PLAINTEXT, signed));
    }

    private static void signatures(Session s) {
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
        ours(s, Area.MIGRATE, "Policy: two signatures of a document", "RSA-2048 and RSA-3072, PSS with SHA-256",
            "Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of both; the same "
                + "with one altered",
            underPolicy(Policies::twoSignatures));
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
        ours(s, Area.MIGRATE, "Policy: two signatures, one of them post-quantum",
            "RSA-2048 (PSS with SHA-256) and ML-DSA-65",
            "Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of both", s1 -> {
                Versions.since(s1, KmipVersion.V3_0, "ML-DSA-65");
                underPolicy(Policies::hybridSignatures).run(s1);
            });
    }

    // ---- Certificates (docs/certificates.md): they need no policy

    private static void certificateEndsSoon(Session s) throws Fail {
        String id = Kit.register(s, Objects.certificateObject(Local.certificate(Local.rsa(), s.name())), null);
        CertificateInventory list = step(s, "the certificates", c -> Certificates.list(c, Duration.ofDays(60)));
        Session.ensure(list.complete(), "the list is not complete");
        InventoryCertificate one = list.certificates().stream()
            .filter(found -> id.equals(found.uniqueIdentifier().text())).findFirst()
            .orElseThrow(() -> Fail.wrong(id + " is not in the list"));
        Session.ensure(Boolean.TRUE.equals(one.expiring()) && one.notAfter() != null,
            () -> "whether it ends soon: " + java.util.Objects.requireNonNullElse(one.expiring(), "None") + ", its date: "
                + java.util.Objects.requireNonNullElse(one.notAfter(), "None") + ", " + one.error());
    }

    /** The renewal, and if the server refuses it, again with a PKCS#10 request made here. */
    private static Renewed renew(Session s, String old, String commonName) throws Fail {
        try {
            return step(s, "the renewal", c -> Certificates.renew(c, old));
        } catch (Fail refusal) {
            if (!refusal.wasRefused()) {
                throw refusal;
            }
            RenewOptions options =
                new RenewOptions().certificateRequest(Local.certificateRequest(Local.rsa(), commonName));
            Renewed renewed;
            try {
                renewed = step(s, "the renewal with a certificate request", c -> Certificates.renew(c, old, options));
            } catch (Fail again) {
                throw refusal;
            }
            s.note("the server renews the certificate with its request sent again");
            return renewed;
        }
    }

    private static void certificateIssuedAgain(Session s) throws Fail {
        String commonName = s.name();
        String old = Operations.issued(s, commonName);
        // Whether the server activates certificates or not does not matter.
        try {
            Kit.activate(s, old);
        } catch (Fail f) {
            // Forgiven.
        }
        Renewed renewed = renew(s, old, commonName);
        String made = renewed.created().uniqueIdentifier().text();
        s.track(made);
        for (RotationProblem problem : renewed.problems()) {
            s.note(problem.kind() + ": " + problem.message());
        }
        // Issued one after the other, the two can end at the same time.
        List<RotationProblem.Kind> kinds = renewed.problems().stream().map(RotationProblem::kind)
            .filter(kind -> kind != RotationProblem.Kind.DATES).toList();
        Session.ensure(kinds.isEmpty(), () -> "the new certificate was made, with problems: " + kinds);
        Id by = renewed.replaced().replacedBy();
        Session.ensure(!made.equals(old) && by != null && made.equals(by.text()),
            () -> old + " is replaced by " + by + ", and the new one is " + made);
    }

    private static void inventoryWithoutPolicies(Session s) throws Fail {
        String key = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        String certificate =
            Kit.register(s, Objects.certificateObject(Local.certificate(Local.rsa(), s.name())), null);
        Inventory keys = step(s, "the inventory", Inventory::read);
        CertificateInventory certificates =
            step(s, "the certificates", c -> Certificates.list(c, Duration.ofDays(60)));
        Session.ensure(keys.complete() && certificates.complete(), "the inventory is not complete");
        InventoryKey one = in(keys, key);
        Session.ensure(Boolean.TRUE.equals(one.quantumSafe()) && one.length() != null && one.length() == 256,
            () -> "the key is " + one);
        String cbom = ask("the CBOM", () -> keys.cbom(certificates));
        Session.ensure(cbom.contains("\"bom-ref\": \"key:" + key + "\"")
            && cbom.contains("\"bom-ref\": \"certificate:" + certificate + "\""),
            "the CBOM has not the key and the certificate");
    }

    private static void certificateOfTheIssuer(Session s) throws Fail {
        byte[] request = Local.certificateRequest(Local.rsa(), s.name());
        String issuer = Options.option("issuer");
        String made = Operations.certify(s, "Certify", null, CertificateRequestType.PKCS_10, request,
            new Attributes().addItem(Kit.makeLinkAttribute(s, LinkType.CERTIFICATE_LINK, issuer)));
        // Read, and nothing else: it is the user's.
        byte[] authority = certificateOf(s, issuer);
        Session.ensure(Local.isIssuedBy(certificateOf(s, made), authority),
            "the certificate is not signed by the authority of --issuer");
    }

    private static byte[] certificateOf(Session s, String id) throws Fail {
        Item object = Kit.get(s, id);
        Session.ensure(object != null && object.tag() == Tag.CERTIFICATE, () -> id + " is not a certificate");
        return Kit.childBytes(object, Tag.CERTIFICATE_VALUE);
    }

    private static void certificates(Session s) {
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
        s.checkIf(Area.INVENTORY, "Inventory: without policies, with the certificates",
            "a key and a certificate, in one CBOM",
            "Create (AES-256); Register (a self-signed certificate made here); Locate, Get Attributes and Get of "
                + "every key and certificate",
            List.of("Create", "Register", "Locate", "Get Attributes", "Get"), Policies::inventoryWithoutPolicies);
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
        s.check(Area.CERTIFICATES, "Certificates: the one that ends soon", "of 30 days, asked for those that end within 60",
            "Register (a self-signed certificate made here); Locate, and Get Attributes and Get of every certificate",
            Policies::certificateEndsSoon);
        // [agility-certificates/one-issued-again]
        // The library asks for the certificate again: there is another one, and the two are linked.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReCertify"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(Area.CERTIFICATES, "Certificates: one issued again", "a certificate the server issued",
            "Certify; Activate; Get and Get Attributes; Re-certify, with a PKCS#10 request if the server refuses "
                + "without one; Get and Get Attributes of both; their links",
            Policies::certificateIssuedAgain);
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
        s.checkIf(Area.CERTIFICATES, "Certificates: one of the authority of --issuer",
            "of a PKCS#10 request made here",
            "Get (the certificate of --issuer); Certify, with a Certificate Link to it; Get (the new certificate)",
            List.of("--issuer", "Certify", "Get"), Policies::certificateOfTheIssuer);
    }
}
