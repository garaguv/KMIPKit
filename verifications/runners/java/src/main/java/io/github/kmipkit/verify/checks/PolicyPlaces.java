package io.github.kmipkit.verify.checks;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.DestroyRequest;
import io.github.kmipkit.Item;
import io.github.kmipkit.RegisterRequest;
import io.github.kmipkit.agility.CentralServer;
import io.github.kmipkit.agility.Change;
import io.github.kmipkit.agility.CheckAnswer;
import io.github.kmipkit.agility.CheckOutcome;
import io.github.kmipkit.agility.ClientReport;
import io.github.kmipkit.agility.Connection;
import io.github.kmipkit.agility.Delivery;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.KmsCheck;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Policy;
import io.github.kmipkit.agility.Profiles;
import io.github.kmipkit.agility.RecipeCheck;
import io.github.kmipkit.agility.SigningKey;
import io.github.kmipkit.agility.Source;
import io.github.kmipkit.agility.Store;
import io.github.kmipkit.agility.Stored;
import io.github.kmipkit.agility.TrustedKey;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Ec;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Local;
import io.github.kmipkit.verify.Options;
import io.github.kmipkit.verify.Session;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

/**
 * Where the policies of the package of crypto-agility are kept: in the KMS, in
 * a folder and signed, and in a central server that this program starts on its
 * own machine, with a certificate made here, and stops when the check ends.
 * What is kept in the KMS has the prefix of the run, and is destroyed.
 *
 * <p>The counterpart of verifications/runners/rust/src/checks/policy_places.rs.
 */
final class PolicyPlaces {
    private PolicyPlaces() {}

    /** How long a check waits for what goes through a connection of its own. */
    private static final Duration WAIT = Duration.ofSeconds(60);

    static void run(Session s) {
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
        Policies.ours(s, Area.STORE, "Store: a policy kept in the KMS, and its new version",
            "an Opaque Object, found by its Name",
            "Register (Opaque Object, Name); Locate and Get; Create (as the recipe says: AES-128); Destroy; Register "
                + "(the new version); Locate and Get; Create (AES-256)",
            PolicyPlaces::inTheKms);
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
        Policies.ours(s, Area.STORE, "Store: signed policies only",
            "a folder; one changed without the key, and an older one, are refused",
            "Create (as the signed recipe says: AES-128); Create (as its new version says: AES-256)",
            s1 -> Envelopes.inAFolder(s1, PolicyPlaces::signed));
        // [agility-store/the-policies-of-policy-are-signed]
        // The policies of --policy are signed with a key of --policy-signers.
        // No message here: nothing is sent.
        s.checkIf(Area.STORE, "Store: the policies of --policy are signed", "with a key of --policy-signers",
            "nothing", List.of("--policy", "--policy-signers"), PolicyPlaces::signedByTheUser);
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
        Policies.ours(s, Area.CENTRAL, "Central: a policy and its new version reach the program",
            "a central server on this machine, which pushes the version",
            "Create (as the recipe says: AES-128); Create (as the new version says: AES-256); the central server is "
                + "not the KMS",
            s1 -> Envelopes.inAFolder(s1, PolicyPlaces::centralPushes));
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
        Policies.ours(s, Area.CENTRAL, "Central: what the KMS of a program can make",
            "asked by a central server on this machine",
            "Query, sent by the program when the central server asks it",
            s1 -> Envelopes.inAFolder(s1, PolicyPlaces::centralAsks));
    }

    /** The policy of the checks, with a name and a number of version. */
    private static String version(String name, int serial, int length) {
        return Policies.policyText(length).replace("name: interop", "name: " + name + "\nserial: " + serial);
    }

    /** Makes a key of the recipe dek, which must have {@code length} bits. */
    static void keyOf(Session s, Guard guard, int length) throws Fail {
        Policies.guarded(s, guard, (session, g) ->
            Policies.expectLength(s, Policies.make(s, g, "dek", s.name()).uniqueIdentifier().text(), length));
    }

    /** Reads the store again: the one policy that changed ends so. */
    static void refreshed(Store store, Change.Kind expected) throws Fail {
        expect(Policies.ask("the store", store::refresh), expected);
    }

    private static void expect(List<Change> changes, Change.Kind expected) throws Fail {
        Session.ensure(changes.size() == 1 && changes.get(0).kind() == expected,
            () -> "the store says " + changes + ", not " + expected);
    }

    /**
     * What the package connects with by itself, as the check does. It has
     * profiles of its own, so that of --profile is loaded there too.
     */
    private static Connection connection(Session s) throws Fail {
        if (Options.option("profile") != null) {
            Policies.ask("the profile", () -> {
                Profiles.load(Path.of(Options.option("profile")));
                return null;
            });
        }
        return new Connection(s.options());
    }

    // ---- In the KMS

    private static void inTheKms(Session s) throws Fail {
        String name = s.name();
        String first = publish(s, name, version(name, 1, 128));
        Connection connection = connection(s);
        try (Store store = Policies.ask("the store", () -> Store.of(Source.kmip(connection, List.of(name))));
                Guard guard = Policies.ask("the store", () -> store.guard(Mode.ENFORCE))) {
            keyOf(s, guard, 128);
            // A name is of one object: the old one goes before.
            s.go("Destroy", new DestroyRequest().uniqueIdentifier(first));
            publish(s, name, version(name, 2, 256));
            refreshed(store, Change.Kind.APPLIED);
            keyOf(s, guard, 256);
        }
    }

    /** Keeps a policy in the server under exactly this name. */
    private static String publish(Session s, String name, String text) throws Fail {
        Item object = Item.structure(Tag.OPAQUE_OBJECT,
            // Of a vendor, since KMIP defines none.
            Item.enumeration(Tag.OPAQUE_DATA_TYPE, io.github.kmipkit.verify.checks.Attributes.OPAQUE_DATA_TYPE),
            Item.bytes(Tag.OPAQUE_DATA_VALUE, Kit.text(text)));
        String id = Kit.text(s.go("Register a policy", new RegisterRequest().objectType(ObjectType.OPAQUE_OBJECT)
            .attributes(new Attributes().addName(name)).object(object)).uniqueIdentifier());
        s.track(id);
        return id;
    }

    // ---- Signed

    private static void signed(Session s, Path folder) throws Fail, IOException {
        KeyPair pair;
        try {
            pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw Fail.wrong("a key of this program: " + e.getMessage());
        }
        try (SigningKey key = Policies.ask("the key that signs",
                    () -> SigningKey.fromPem(Local.pem("PRIVATE KEY", pair.getPrivate().getEncoded())));
                TrustedKey trusted = Policies.ask("the key trusted",
                    () -> TrustedKey.fromPem(Local.pem("PUBLIC KEY", pair.getPublic().getEncoded())))) {
            String first = Policies.ask("signing the policy", () -> key.sign(version("interop", 1, 128)));
            String second = Policies.ask("signing the policy", () -> key.sign(version("interop", 2, 256)));
            Path file = folder.resolve("interop.yaml");
            Files.writeString(file, first);
            try (Store store = Policies.ask("the store",
                        () -> Store.builder(Source.folder(folder)).signedBy(List.of(trusted)).build());
                    Guard guard = Policies.ask("the store", () -> store.guard(Mode.ENFORCE))) {
                keyOf(s, guard, 128);
                // Changed by someone who has not the key.
                Files.writeString(file, first.replace("at_least: 128", "at_least: 64"));
                refreshed(store, Change.Kind.INVALID);
                Files.writeString(file, second);
                refreshed(store, Change.Kind.APPLIED);
                keyOf(s, guard, 256);
                // The first one again: well signed, and older.
                Files.writeString(file, first);
                refreshed(store, Change.Kind.INVALID);
                keyOf(s, guard, 256);
            }
        }
    }

    private static void signedByTheUser(Session s) throws Fail {
        String begin = "-----BEGIN PUBLIC KEY-----";
        Path path = Path.of(Options.option("policy"));
        List<TrustedKey> signers = new ArrayList<>();
        try {
            String[] keys = Files.readString(Path.of(Options.option("policy-signers"))).split(begin);
            for (int at = 1; at < keys.length; at++) {
                byte[] pem = Kit.text(begin + keys[at]);
                signers.add(Policies.ask("a key of --policy-signers", () -> TrustedKey.fromPem(pem)));
            }
            if (!Files.isDirectory(path)) {
                String text = Files.readString(path);
                Policies.ask("the policy", () -> Policy.fromSignedYaml(text, signers)).close();
                return;
            }
            // None signs nothing: a store that asks for no signature is not this check.
            Session.ensure(!signers.isEmpty(), "--policy-signers has no public key");
            try (Store store = Policies.ask("the policies",
                    () -> Store.builder(Source.folder(path)).signedBy(signers).build())) {
                List<Stored> policies = Policies.ask("the policies", store::policies);
                policies.forEach(one -> one.policy().close());
                s.note(policies.size() + " policies");
            }
        } catch (IOException e) {
            throw Envelopes.ofTheDisk(e);
        } finally {
            signers.forEach(TrustedKey::close);
        }
    }

    // ---- The central server

    /** What a check does with a central server of this program, and a store that listens to it. */
    @FunctionalInterface
    private interface WithCentral {
        void run(CentralServer server, Store store, Guard guard, BlockingQueue<Change> changes)
            throws Fail, IOException;
    }

    /** Starts a central server on this machine, with the policies of the folder. */
    private static void withCentral(Path folder, WithCentral check) throws Fail, IOException {
        Files.writeString(folder.resolve("clients.yaml"),
            "format: 1\nclients:\n  - cn: \"*\"\n    policies: [interop]\n");
        KeyPair pair = Local.ec(Ec.Curve.P256);
        byte[] certificate = Local.pem("CERTIFICATE", Local.ofThisMachine(pair));
        byte[] key = Local.pem("PRIVATE KEY", Local.privateKeyToPkcs8(pair.getPrivate()));
        try (CentralServer server = Policies.ask("the central server", () -> CentralServer.builder(folder)
                    .certificatePem(certificate).keyPem(key).caPem(certificate).address("127.0.0.1:0")
                    .every(Duration.ofMillis(200)).start());
                Store store = Policies.ask("the store of the central server",
                    () -> Store.of(Source.central(new Connection(new ClientOptions().host("127.0.0.1")
                        .port(server.port()).caPem(certificate).certificatePem(certificate).keyPem(key)))));
                Guard guard = Policies.ask("the store", () -> store.guard(Mode.ENFORCE))) {
            // Set after the first version, which is no change.
            BlockingQueue<Change> changes = new LinkedBlockingQueue<>();
            store.onChange(changes::add);
            waitFor(server, "the program does not listen to the central server", ClientReport::listening);
            check.run(server, store, guard, changes);
        }
    }

    /** Waits until the server says it of one of its clients. */
    private static void waitFor(CentralServer server, String why, Predicate<ClientReport> is) throws Fail {
        long started = System.nanoTime();
        while (System.nanoTime() - started < WAIT.toNanos()) {
            if (Policies.ask("the central server", server::clients).stream().anyMatch(is)) {
                return;
            }
            pause();
        }
        throw Fail.wrong(why);
    }

    private static void pause() throws Fail {
        try {
            Thread.sleep(50);
        } catch (InterruptedException e) {
            throw interrupted();
        }
    }

    private static Fail interrupted() {
        Thread.currentThread().interrupt();
        return Fail.wrong("the program was interrupted");
    }

    private static void centralPushes(Session s, Path folder) throws Fail, IOException {
        Path file = folder.resolve("interop.yaml");
        Files.writeString(file, version("interop", 1, 128));
        withCentral(folder, (server, store, guard, changes) -> {
            keyOf(s, guard, 128);
            // Whole at once: the server reads the folder by itself.
            Path next = folder.resolve(".interop.yaml.new");
            Files.writeString(next, version("interop", 2, 256));
            Files.move(next, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            Change change;
            try {
                change = changes.poll(WAIT.toMillis(), TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                throw interrupted();
            }
            Session.ensure(change != null, "the new version did not arrive");
            expect(List.of(change), Change.Kind.APPLIED);
            keyOf(s, guard, 256);
            waitFor(server, "the central server has no answer of the program", client ->
                client.deliveries().stream().anyMatch(delivery -> delivery.answer() == Delivery.Answer.APPLIED));
        });
    }

    private static void centralAsks(Session s, Path folder) throws Fail, IOException {
        Files.writeString(folder.resolve("interop.yaml"), version("interop", 1, 256));
        Connection connection = connection(s);
        withCentral(folder, (server, store, guard, changes) -> {
            Policies.ask("the connection of the program", () -> {
                store.checkWith("this server", connection);
                return null;
            });
            List<CheckAnswer> answers =
                Policies.ask("the question", () -> server.check(version("next", 1, 256), "*", WAIT));
            Session.ensure(answers.size() == 1, () -> answers.size() + " programs answer");
            CheckOutcome outcome = answers.get(0).outcome();
            Session.ensure(outcome.state() == CheckOutcome.State.CHECKED,
                () -> "the program answers " + outcome.state() + ": " + outcome.why());
            Session.ensure(outcome.connections().size() == 1,
                () -> outcome.connections().size() + " connections answer");
            KmsCheck check = outcome.connections().get(0);
            Session.ensure(check.report() != null, () -> "the Query of the program: " + check.error());
            List<RecipeCheck> recipes = check.report().recipes();
            for (RecipeCheck recipe : recipes) {
                s.note(recipe.recipe() + ": " + recipe.can().name().toLowerCase(Locale.ROOT) + " (" + recipe.why() + ")");
            }
            // What it says of each is compared with the server in the row
            // "Policy: whether the server can make its keys".
            Session.ensure(recipes.size() == 3, () -> "it answers for " + recipes.size() + " recipes, not 3");
        });
    }
}
