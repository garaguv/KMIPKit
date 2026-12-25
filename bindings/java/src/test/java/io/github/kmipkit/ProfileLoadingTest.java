package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.QueryFunction;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

/**
 * Profiles loaded at run time, from a file and from a text, as {@code abi.c}
 * does in C: the example profile of the tests of every language
 * (crates/kmipkit/tests/profile-files/example-kms.yaml, Example KMS 1.2.0),
 * detected on the server of the test server that says it is that product.
 *
 * <p>A loaded profile belongs to the library for as long as the process runs,
 * and the hints of the errors name every profile the library has. So this
 * class runs in a JVM of its own (the execution {@code profile-loading} of
 * surefire in pom.xml), and the default execution leaves it out: no other
 * test ever sees a loaded profile, whatever the order the tests run in.
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class ProfileLoadingTest {
    /** The example profile of the tests of every language: Example KMS 1.2.0. */
    private static Path exampleFile() {
        return TestServer.repository().resolve("crates/kmipkit/tests/profile-files/example-kms.yaml");
    }

    private static final String EXAMPLE = "example|Example KMS|1.2.0";

    private static Profile.Detected detect(TestServer test, String identity) {
        try (Client client = Client.connect(test.identityOptions(identity))) {
            Profile.Detected detected = client.detectProfile();
            // Only a suggestion: the connection goes on as it was.
            assertEquals(new Settings(), client.settings());
            return detected;
        }
    }

    @Test
    @Order(1)
    void aProfileLoadedFromAFileIsOneOfTheLibrarys() throws Exception {
        TestServer test = TestServer.get();
        // Before it is loaded: nothing knows it. Only this class loads it,
        // and its JVM is its own.
        assertNull(detect(test, EXAMPLE).product());
        assertThrows(KmipException.class, () -> Profile.find("Example KMS", "1.2.0"));

        Profile example = Profile.fromFile(exampleFile(), "1.2.0");
        assertEquals("Example KMS", example.product());
        assertEquals("1.2.0", example.version());
        assertEquals("example_kms", example.name());
        assertFalse(example.builtIn());
        assertEquals("none; an example for the tests", example.source());
        assertNull(example.vendor());
        assertEquals("example", example.identifies().vendorIdentification());
        assertEquals(MaskNames.NUMBER, example.settings().maskNames());
        assertEquals(EnumerationNames.HEXADECIMAL, example.settings().enumerationNames());
        assertEquals(2, example.entries().size());

        // Loaded again, from the file or its text: the same profile.
        assertEquals(example, Profile.fromFile(exampleFile(), "1.2.0"));
        String text = Files.readString(exampleFile());
        assertEquals(example, Profile.fromString(text, "1.2.0"));
        Profile.load(exampleFile());
        Profile.loadText(text);
        Profile.validate(text);
        assertEquals(example, Profile.find("example kms", "1.2.0"));
        assertEquals(example, Profile.find("example_kms", "1.2.0"));
        List<Profile> all = Profile.all();
        assertTrue(all.contains(example), all.toString());
        assertEquals(1, all.stream().filter(example::equals).count(), all.toString());
        assertTrue(all.get(0).builtIn(), all.toString());

        // Detection names it now, and a connection takes it by name.
        Profile.Detected detected = detect(test, EXAMPLE);
        assertEquals("Example KMS", detected.product());
        assertEquals(example, detected.profile());
        try (Client client = Client.connect(test.identityOptions(EXAMPLE).profile(detected.profile()))) {
            assertEquals(MaskNames.NUMBER, client.settings().maskNames());
            // The same from an answer to Query the program has.
            QueryResponse answer = client.query(new QueryRequest()
                .queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION)));
            Profile.Detected identified = Profile.identify(answer);
            assertEquals("example", identified.vendorIdentification());
            assertEquals(example, identified.profile());
            assertEquals(detected.toString(), identified.toString());
        }

        // A version the file does not have.
        KmipException missing = assertThrows(KmipException.class, () -> Profile.fromFile(exampleFile(), "9.9.9"));
        assertEquals(ErrorKind.INVALID_ARGUMENT, missing.kind());
    }

    @Test
    @Order(2)
    void aRefusedProfileSaysWhereAndWhy() {
        String never = """
            format: 1
            product: Bad KMS
            versions: ["1.0.0"]
            source: a test
            settings:
              - setting: identifier_check
                value: off
                since: "1.0.0"
                note: {date: 2026-12-10, change: c, reason: r, standard: s, evidence: e}
            """;
        for (Runnable refused : List.<Runnable>of(
                () -> Profile.validate(never),
                () -> Profile.loadText(never),
                () -> Profile.fromString(never, "1.0.0"))) {
            KmipException error = assertThrows(KmipException.class, refused::run);
            assertEquals(ErrorKind.INVALID_ARGUMENT, error.kind());
            assertTrue(error.getMessage().contains("line 6"), error.getMessage());
            assertTrue(error.getMessage().contains("settings[0].setting"), error.getMessage());
            assertEquals(6, error.values().orElseThrow().profileLine());
            assertEquals("settings[0].setting", error.values().orElseThrow().profileKey());
            assertTrue(error.getMessage().contains("never"), error.getMessage());
        }
        assertThrows(KmipException.class, () -> Profile.find("Bad KMS", "1.0.0"));

        KmipException absent = assertThrows(KmipException.class,
            () -> Profile.load(Path.of("no-such-dir", "profile.yaml")));
        assertEquals(ErrorKind.INVALID_ARGUMENT, absent.kind());
        assertTrue(absent.getMessage().contains("profile.yaml"), absent.getMessage());
        assertThrows(NullPointerException.class, () -> Profile.fromFile(null, "1.0.0"));
        assertThrows(NullPointerException.class, () -> Profile.validate(null));
    }
}
