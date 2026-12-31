package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.ConnectionMode;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.EnumerationNames;
import io.github.kmipkit.HeaderFields;
import io.github.kmipkit.Id;
import io.github.kmipkit.IdKind;
import io.github.kmipkit.IdentifierCheck;
import io.github.kmipkit.Item;
import io.github.kmipkit.JsonDateTimes;
import io.github.kmipkit.JsonNumbers;
import io.github.kmipkit.KeyPurpose;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.Negotiation;
import io.github.kmipkit.Profile;
import io.github.kmipkit.Retry;
import io.github.kmipkit.StructureTypes;
import io.github.kmipkit.TagNames;
import io.github.kmipkit.TextReading;
import io.github.kmipkit.TimeStamp;
import io.github.kmipkit.TlsVersion;
import io.github.kmipkit.UnreadableAttributes;
import io.github.kmipkit.Vendor;
import io.github.kmipkit.XmlNamespace;
import io.github.kmipkit.spec.CredentialType;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.Tag;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CompletionException;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Every setting of the connection of a store, by what the server sees of it. The library of crypto-agility reads the
 * options of a connection with code of its own.
 */
class ConnectionTest {
    private static final String PASSPHRASE = "kmipkit test passphrase";

    private static byte[] read(Path file) {
        try {
            return Files.readAllBytes(file);
        } catch (IOException failure) {
            throw new UncheckedIOException(failure);
        }
    }

    private static Duration milliseconds(String value) {
        return Duration.ofMillis(Long.parseLong(value));
    }

    /** The attempts, the delay, the backoff and the longest delay of a line. */
    private static Retry retryOf(String value) {
        int[] parts = Stream.of(value.split(":")).mapToInt(Integer::parseInt).toArray();
        Retry given = Retry.of(parts[0], Duration.ofMillis(parts[1]));
        return new Retry(parts[0], given.delay(), parts[2] == 0 ? given.backoff() : parts[2],
            parts[3] == 0 ? given.maxDelay() : Duration.ofMillis(parts[3]), given.also());
    }

    private static void set(ClientOptions options, TestServer server, String name, String value) {
        Path path = value.equals("-") ? null : server.file(value.replace(':', '-'));
        switch (name) {
            case "host" -> options.host(value);
            case "ca_file" -> options.caFile(path);
            case "ca_files" -> options.caFiles(path);
            case "ca_pem" -> options.caPem(read(path));
            case "certificate_file" -> options.certificateFile(path);
            case "key_file" -> options.keyFile(path);
            case "certificate_pem" -> options.certificatePem(read(path));
            case "key_pem" -> options.keyPem(read(path));
            case "pkcs12" -> options.pkcs12(read(path), PASSPHRASE);
            case "pkcs12_password" -> {} // Given with the archive.
            case "key_passphrase" -> options.keyPassphrase(PASSPHRASE);
            case "server_name" -> options.serverName(value);
            case "insecure_skip_verification" -> options.insecureSkipVerification(true);
            case "allow_common_name" -> options.allowCommonName(true);
            case "cipher_list" -> options.cipherList(value);
            case "cipher_suites" -> options.cipherSuites(value);
            case "groups" -> options.groups(value);
            case "signature_algorithms" -> options.signatureAlgorithms(value);
            case "minimum_tls_version" -> options.minimumTlsVersion(TlsVersion.TLS_1_3);
            case "maximum_tls_version" -> options.maximumTlsVersion(TlsVersion.TLS_1_2);
            case "crl_file" -> options.crlFile(path);
            case "crl_files" -> options.crlFiles(path);
            case "crl_pem" -> options.crlPem(read(path));
            case "disable_tls_session_reuse" -> options.disableTlsSessionReuse(true);
            case "connection" -> options.connection(ConnectionMode.PER_REQUEST);
            case "https" -> options.https(true);
            case "https_path" -> options.httpsPath(value);
            case "encoding" -> options.encoding(value.equals("json") ? Encoding.JSON : Encoding.XML);
            case "version" -> options.version(KmipVersion.V2_0);
            case "versions" -> options.versions(KmipVersion.V2_0);
            case "timeout_ms" -> options.timeout(milliseconds(value));
            case "connect_timeout_ms" -> options.connectTimeout(milliseconds(value));
            case "exchange_timeout_ms" -> options.exchangeTimeout(milliseconds(value));
            case "max_message_size" -> options.maxMessageSize(Long.parseLong(value));
            case "max_depth" -> options.maxDepth(Long.parseLong(value));
            case "max_message_items" -> options.maxMessageItems(Long.parseLong(value));
            case "username" -> options.credential(value, null);
            case "password" -> options.credential("alice", value);
            case "credentials" -> options.credential(Item.structure(Tag.CREDENTIAL, Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
                Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.DEVICE_SERIAL_NUMBER, value))));
            case "retry" -> options.retry(retryOf(value));
            case "connect_retry" -> options.connectRetry(retryOf(value));
            case "negotiation" -> options.negotiation(Negotiation.ONLY_REFUSALS);
            case "text_reading" -> options.textReading(TextReading.STRICT);
            case "vendors" -> options.vendor(Vendor.of("Cosmian KMS"));
            case "unreadable_attributes" -> options.unreadableAttributes(UnreadableAttributes.KEEP);
            case "identifier_check" -> options.identifierCheck(IdentifierCheck.OFF);
            case "profile" -> options.profile(Profile.find("Cosmian KMS", value));
            case "tag_names" -> options.tagNames(TagNames.HEXADECIMAL);
            case "enumeration_names" -> options.enumerationNames(EnumerationNames.HEXADECIMAL);
            case "json_numbers" -> options.jsonNumbers(JsonNumbers.HEXADECIMAL);
            case "json_date_times" -> options.jsonDateTimes(JsonDateTimes.HEXADECIMAL);
            case "structure_types" -> options.structureTypes(StructureTypes.WRITTEN);
            case "xml_namespace" -> options.xmlNamespace(XmlNamespace.WRITTEN);
            case "maximum_response_size" -> options.headerFields(new HeaderFields().maximumResponseSize(Integer.parseInt(value)));
            case "attestation_capable" -> options.headerFields(new HeaderFields().attestationCapable(true));
            case "attestation_type" -> options.headerFields(new HeaderFields().attestationType(Integer.parseInt(value)));
            case "server_correlation_value" -> options.headerFields(new HeaderFields().serverCorrelationValue(value));
            case "time_stamp" -> options.headerFields(value.equals("now") ? new HeaderFields().timeStamp(TimeStamp.NOW)
                : new HeaderFields().timeStampAt(Instant.ofEpochSecond(Long.parseLong(value))));
            default -> throw new IllegalArgumentException(name);
        }
    }

    @Test
    void commonAgilitySettingsOfAConnection() throws IOException {
        TestServer server = TestServer.get();
        for (String[] row : CommonCasesTest.rows("agility_settings_of_a_connection")) {
            String line = String.join(" ", row);
            int port = Integer.parseInt(server.say("watch " + row[1], "watch"));
            ClientOptions options = new ClientOptions().host("localhost").port(port).caFile(server.file("ca.pem"))
                .certificateFile(server.file("client.pem")).keyFile(server.file("client.key"));
            for (String each : row[0].split(",")) {
                String[] setting = each.split("=", 2);
                set(options, server, setting[0], setting[1]);
            }
            Connection connection = new Connection(options);
            Source source = row[1].equals("given") ? Source.central(connection)
                : Source.kmip(connection, List.of("orders"));
            Instant started = Instant.now();
            try (Store store = Store.builder(source).whenUnavailable(Store.Unavailable.REFUSE).build()) {
                if (row[2].equals("taken")) {
                    try (Guard guard = store.guard(Mode.ENFORCE)) {
                        List<Policy> held = guard.policies();
                        assertEquals(1, held.size(), line);
                        held.forEach(Policy::close);
                    }
                } else {
                    AgilityException refused = assertThrows(AgilityException.class, () -> store.guard(Mode.ENFORCE), line);
                    assertEquals(AgilityException.UNAVAILABLE, refused.status(), line);
                }
            }
            assertTrue(Duration.between(started, Instant.now()).toSeconds() < 20, line);
            if (!row[3].equals("-")) {
                assertEquals(row[4], server.say("seen " + port + " " + row[3].replace(':', ' '), "seen"), line);
            }
        }
    }

    @Test
    void commonAgilityCentralServerWithADepth(@TempDir Path folder) throws IOException {
        TestServer server = TestServer.get();
        Files.writeString(folder.resolve("orders.yaml"), "format: 1\nname: orders\n");
        Files.writeString(folder.resolve("clients.yaml"),
            "format: 1\nclients:\n  - cn: client\n    policies: [orders]\n");
        for (int depth : new int[] {1, 0}) {
            CentralServer.Builder builder = CentralServer.builder(folder, server.file("server.pem"),
                server.file("server.key"), server.file("ca.pem")).address("127.0.0.1:0").maxDepth(depth);
            try (CentralServer central = builder.start()) {
                ClientOptions options = server.options().port(central.port());
                if (depth == 0) {
                    Client.connect(options).close();
                } else {
                    assertThrows(KmipException.class, () -> Client.connect(options));
                }
            }
        }
    }

    @Test
    void commonAgilityRenewalOfAReference() throws IOException {
        int port = TestServer.get().another("links-by-name");
        try (Client client = Client.connect(TestServer.get().options().port(port).version(KmipVersion.V3_0))) {
            InventoryCertificate web = Certificates.list(client, Duration.ZERO).certificates().stream()
                .filter(one -> one.names().contains("web")).findFirst().orElseThrow();
            Id key = client.createKeyPair(CryptographicAlgorithm.EC, 256, KeyPurpose.SIGN).send().publicKeyUniqueIdentifier();
            client.activate(key).send();
            assertEquals(IdKind.REFERENCE, key.kind());
            RenewOptions asText = new RenewOptions().publicKey(key.text());
            assertTrue(assertThrows(KmipException.class,
                () -> Certificates.renew(client, web.uniqueIdentifier(), asText)).getMessage().contains("reference"));
            Renewed renewed = Certificates.renew(client, web.uniqueIdentifier(), new RenewOptions().publicKey(key));
            assertEquals(List.of(), renewed.problems());
            assertEquals(key, renewed.created().publicKey());
        }
    }

    /** The ways to say the same with a text. */
    @Test
    void whatIsGivenAsATextIsAnIdentifier() {
        assertEquals(new OldKey(Id.of("a-key"), null), new OldKey("a-key", null));
        CentralStatus status = new CentralStatus(List.of(), List.of(), List.of("a problem"), true);
        assertEquals(List.of("a problem"), status.problems());
        assertTrue(status.hasTrouble());
        try (AsyncPool pool = AsyncPool.open(TestServer.get().options(), 1)) {
            CompletionException failed = assertThrows(CompletionException.class,
                () -> Certificates.renewAsync(pool, "no-such-certificate", new RenewOptions()).join());
            assertTrue(failed.getCause().getMessage().contains("no-such-certificate"), failed.toString());
        }
    }
}
