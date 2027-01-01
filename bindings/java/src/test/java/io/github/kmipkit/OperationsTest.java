package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.Tag;
import java.io.IOException;
import java.lang.reflect.Method;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/** Every operation, with every field: tests/operations.txt, which Rust wrote. */
class OperationsTest {
    /** The fields a version has, those it refuses with what the error says, and why it refuses the operation. */
    private record Sample(List<TypesTest.Line> lines, Map<TypesTest.Line, String> without, String[] refused,
        String[] payload) {}

    /** What every response has beside its fields. */
    private static final int COMMON = 6;

    /** The samples of a version by what they are ({@code "Create request"}). */
    private static Map<String, Sample> samples(KmipVersion version) throws IOException {
        String number = version.name().substring(1).replace('_', '.');
        Map<String, Sample> samples = new LinkedHashMap<>();
        Sample last = null;
        TypesTest.Line without = null;
        for (String text : Files.readAllLines(
                TestServer.repository().resolve("crates/kmipkit-ffi/tests/operations.txt"), StandardCharsets.UTF_8)) {
            if (text.startsWith("[")) {
                List<String> words = List.of(text.substring(1, text.length() - 1).split(" "));
                last = new Sample(new ArrayList<>(), new LinkedHashMap<>(), new String[1], new String[1]);
                if (words.subList(2, words.size()).contains(number)) {
                    samples.put(words.get(0) + " " + words.get(1), last);
                }
            } else if (text.startsWith("refused: ")) {
                String why = text.substring("refused: ".length());
                if (without == null) {
                    last.refused()[0] = why;
                } else {
                    last.without().put(without, why);
                }
                without = null;
            } else if (text.startsWith("= ")) {
                last.payload()[0] = text.substring(2);
            } else if (!text.isEmpty() && !text.startsWith("#")) {
                String[] parts = text.replaceFirst("^without ", "").split(" ", 3);
                TypesTest.Line line = new TypesTest.Line(parts[0], parts[1], parts[2]);
                if (text.startsWith("without ")) {
                    without = line;
                } else {
                    last.lines().add(line);
                }
            }
        }
        return samples;
    }

    private static Object value(TypesTest.Line line, Class<?> type) {
        return switch (line.kind()) {
            case "data" -> OperationData.of(HexFormat.of().parseHex(line.value()));
            case "attribute", "object" -> Item.decode(Encoding.TTLV, HexFormat.of().parseHex(line.value()));
            default -> TypesTest.value(Map.of(), line, type);
        };
    }

    private static Request<?> build(String operation, List<TypesTest.Line> lines) {
        try {
            Class<?> type = Class.forName("io.github.kmipkit." + operation + "Request");
            Object request = type.getDeclaredConstructor().newInstance();
            for (TypesTest.Line line : lines) {
                // The other method of the name takes the bytes of an OperationData.
                List<Method> setters = TypesTest.setters(type, line.field()).stream()
                    .filter(each -> !line.kind().equals("data") || each.getParameterTypes()[0] != byte[].class).toList();
                assertEquals(1, setters.size(), operation + "." + line.field());
                setters.get(0).invoke(request, value(line, setters.get(0).getParameterTypes()[0]));
            }
            return (Request<?>) request;
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(operation + ": " + e, e);
        }
    }

    private static Object call(Object on, Request<?> request) {
        return on instanceof Client client ? client.send(request) : ((AsyncPool) on).send(request);
    }

    /** Gives the request that a shortcut started the fields that it leaves empty. */
    private static void complete(Shortcut<?, ?, ?> started, List<TypesTest.Line> lines) throws ReflectiveOperationException {
        Request<?> request = (Request<?>) started.request();
        for (TypesTest.Line line : lines) {
            Method setter = TypesTest.setters(request.getClass(), line.field()).stream()
                .filter(each -> !line.kind().equals("data") || each.getParameterTypes()[0] != byte[].class).findFirst().orElseThrow();
            Object now = request.getClass().getMethod(setter.getName()).invoke(request);
            if (now == null || now.equals(0) || now.equals(0L)) {
                setter.invoke(request, value(line, setter.getParameterTypes()[0]));
            }
        }
    }

    private static void check(String operation, Sample sample, Object response) throws ReflectiveOperationException {
        assertEquals(operation + "Response", response.getClass().getSimpleName());
        Map<String, RecordComponent> parts = new LinkedHashMap<>();
        for (RecordComponent part : response.getClass().getRecordComponents()) {
            parts.put(part.getName().replace("_", "").toLowerCase(java.util.Locale.ROOT), part);
        }
        assertEquals(sample.lines().size() + sample.without().size() + COMMON, parts.size(), operation);
        for (TypesTest.Line line : sample.lines()) {
            RecordComponent part = parts.get(line.field().replace("_", ""));
            Object read = part.getAccessor().invoke(response);
            assertTrue(Show.same(value(line, part.getType()), read), operation + "." + line.field() + ": " + read);
        }
        for (TypesTest.Line line : sample.lines()) {
            RecordComponent part = parts.get(line.field().replace("_", ""));
            changesAlone(response, part, value(line, part.getType()));
        }
        for (TypesTest.Line line : sample.without().keySet()) {
            Object read = parts.get(line.field().replace("_", "")).getAccessor().invoke(response);
            assertTrue(read == null || read.equals(0) || read instanceof List<?> list && list.isEmpty(),
                operation + "." + line.field() + ": " + read);
        }
        assertEquals(List.of(Item.integer(0x540001, 7)), ((Response) response).extensions(), operation);
    }

    /** A response with another value in one field is not equal, and with the first one is again. */
    private static void changesAlone(Object response, RecordComponent part, Object value)
            throws ReflectiveOperationException {
        String name = part.getName();
        Method with = response.getClass().getMethod(
            "with" + Character.toUpperCase(name.charAt(0)) + name.substring(1), part.getType());
        Object other = switch (part.getType().getSimpleName()) {
            case "int" -> 0;
            case "long" -> 0L;
            case "boolean" -> !(Boolean) value;
            default -> null;
        };
        Object changed = with.invoke(response, other);
        assertNotEquals(response, changed, with.toString());
        assertEquals(response, with.invoke(changed, value), with.toString());
    }

    private static ClientOptions options(KmipVersion version) {
        TestServer server = TestServer.get();
        int port = Integer.parseInt(server.ask("operations").substring("operations ".length()));
        return server.options().port(port).version(version);
    }

    /** The operations the version has. */
    private static List<String> operations(Map<String, Sample> samples) {
        List<String> names = samples.keySet().stream().filter(name -> name.endsWith(" response"))
            .map(name -> name.split(" ")[0]).toList();
        assertTrue(names.size() >= 50, names.size() + " operations");
        return names;
    }

    @Test
    void commonOperationsInEveryForm() throws Exception {
        for (KmipVersion version : KmipVersion.values()) {
            Map<String, Sample> samples = samples(version);
            ClientOptions options = options(version);
            int shortcuts = 0;
            try (Client client = Client.connect(options); Pool pool = Pool.open(options, 1);
                    AsyncPool async = AsyncPool.open(options, 1)) {
                for (String operation : operations(samples)) {
                    Sample sample = samples.get(operation + " response");
                    Request<?> request = build(operation, samples.get(operation + " request").lines());
                    Object response = call(client, request);
                    check(operation, sample, response);
                    List<Object> others = new ArrayList<>();
                    others.add(pool.send(request));
                    others.add(((java.util.concurrent.Future<?>) call(async, request)).get(30, TimeUnit.SECONDS));
                    Request<?> last = request;
                    Shortcut<?, ?, ?> started = OperationStarts.of(client, request);
                    if (started != null) {
                        List<TypesTest.Line> lines = samples.get(operation + " request").lines();
                        complete(started, lines);
                        last = (Request<?>) started.request();
                        others.add(started.send());
                        others.add(pool.send(last));
                        Shortcut<?, ?, ?> startedAsync = OperationStarts.of(async, request);
                        complete(startedAsync, lines);
                        others.add(((java.util.concurrent.Future<?>) startedAsync.send()).get(30, TimeUnit.SECONDS));
                        shortcuts++;
                    }
                    try (Batch batch = client.batch()) {
                        List<Receipt<?>> receipts = List.of(batch.add(request), batch.add(last));
                        BatchResults results = batch.send();
                        for (Receipt<?> receipt : receipts) {
                            Object answer = results.get(receipt);
                            check(operation, sample, answer);
                        }
                    }
                    for (Object other : others) {
                        check(operation, sample, other);
                        assertEquals(response, other);
                        assertEquals(response.hashCode(), other.hashCode());
                    }
                }
                assertTrue(shortcuts > 30, shortcuts + " shortcuts");
            }
        }
    }

    @Test
    void commonOperationsRefusedByAVersion() throws Exception {
        int refused = 0;
        for (KmipVersion version : KmipVersion.values()) {
            Map<String, Sample> samples = samples(version);
            assertEquals(66, samples.keySet().stream().filter(name -> name.endsWith(" request")).count());
            try (Client client = Client.connect(options(version))) {
                for (Map.Entry<String, Sample> each : samples.entrySet()) {
                    if (each.getKey().endsWith(" response")) {
                        continue;
                    }
                    String operation = each.getKey().split(" ")[0];
                    Sample sample = each.getValue();
                    Map<List<TypesTest.Line>, String> wrong = new LinkedHashMap<>();
                    if (sample.refused()[0] != null) {
                        wrong.put(sample.lines(), sample.refused()[0]);
                    } else {
                        sample.without().forEach((line, why) -> {
                            List<TypesTest.Line> lines = new ArrayList<>(sample.lines());
                            lines.add(line);
                            wrong.put(lines, why);
                        });
                    }
                    for (Map.Entry<List<TypesTest.Line>, String> one : wrong.entrySet()) {
                        KmipException error = assertThrows(KmipException.class,
                            () -> call(client, build(operation, one.getKey())), operation + ": " + one.getValue());
                        assertEquals(ErrorKind.INVALID_REQUEST, error.kind(), operation);
                        assertTrue(error.getMessage().contains(one.getValue()), error.getMessage());
                        refused++;
                    }
                }
            }
        }
        assertTrue(refused > 20, refused + " refused");
    }

    @Test
    void commonOperationsWithoutAnIdentifier() throws Exception {
        for (KmipVersion version : KmipVersion.values()) {
            Map<String, Sample> samples = samples(version);
            for (String[] row : Cases.rows("operations_without_an_identifier")) {
                List<TypesTest.Line> all = samples.get(row[0] + " request").lines();
                List<TypesTest.Line> lines = all.stream().filter(line -> !line.field().equals("unique_identifier")).toList();
                assertEquals(all.size() - 1, lines.size(), row[0]);
                List<Item> sent = new ArrayList<>();
                try (Client client = Client.over(request -> {
                    sent.add(Item.decode(Encoding.TTLV, request));
                    return Kmip.respond(new Handler(), request).reply();
                }, version)) {
                    KmipException error = assertThrows(KmipException.class, () -> call(client, build(row[0], lines)), row[0]);
                    if (version == KmipVersion.V3_0) {
                        assertEquals(ErrorKind.INVALID_REQUEST, error.kind(), row[0]);
                        assertTrue(error.getMessage().contains("Unique Identifier"), error.getMessage());
                        assertEquals(List.of(), sent, row[0]);
                    } else {
                        // The server in memory has none of them.
                        assertEquals(ErrorKind.SERVER, error.kind(), row[0]);
                        Item payload = sent.get(0).child(Tag.BATCH_ITEM).child(Tag.REQUEST_PAYLOAD);
                        assertNull(payload.child(Tag.UNIQUE_IDENTIFIER), row[0]);
                    }
                }
            }
        }
    }

    @Test
    void commonOperationsInJsonAndXml() throws Exception {
        for (KmipVersion version : KmipVersion.values()) {
            Map<String, Sample> samples = samples(version);
            for (Encoding encoding : List.of(Encoding.JSON, Encoding.XML)) {
                try (Client client = Client.connect(options(version).encoding(encoding))) {
                    for (String operation : operations(samples)) {
                        Object response = call(client, build(operation, samples.get(operation + " request").lines()));
                        check(operation, samples.get(operation + " response"), response);
                    }
                }
            }
        }
    }

    @Test
    void commonOperationsPolled() throws Exception {
        for (KmipVersion version : KmipVersion.values()) {
            Map<String, Sample> samples = samples(version);
            try (Client client = Client.connect(options(version))) {
                for (String operation : operations(samples)) {
                    if (operation.equals("Poll")) {
                        continue;
                    }
                    PollResponse polled = client.send(new PollRequest()
                        .asynchronousCorrelationValue(operation.getBytes(StandardCharsets.UTF_8)));
                    Object response = Class.forName("io.github.kmipkit." + operation + "Response")
                        .getMethod("fromPoll", PollResponse.class, KmipVersion.class).invoke(null, polled, version);
                    check(operation, samples.get(operation + " response"), response);
                }
            }
        }
    }

    @Test
    void commonOperationsAsItems() throws Exception {
        for (KmipVersion version : KmipVersion.values()) {
            for (Map.Entry<String, Sample> each : samples(version).entrySet()) {
                Sample sample = each.getValue();
                if (sample.refused()[0] != null) {
                    continue;
                }
                String[] name = each.getKey().split(" ");
                boolean request = name[1].equals("request");
                String payload = sample.payload()[0];
                Class<?> type = Class.forName("io.github.kmipkit." + name[0] + (request ? "Request" : "Response"));
                Object read = type.getMethod("of", Item.class, KmipVersion.class)
                    .invoke(null, Item.decode(Encoding.TTLV, HexFormat.of().parseHex(payload)), version);
                Object made = type.getMethod("item", KmipVersion.class).invoke(read, version);
                assertEquals(payload, hex((Item) made), each.getKey());
                if (request) {
                    assertEquals(payload, hex(build(name[0], sample.lines()).item(version)), each.getKey());
                }
            }
        }
    }

    private static String hex(Item item) {
        return HexFormat.of().withUpperCase().formatHex(item.encode(Encoding.TTLV));
    }

    /** An argument of a shortcut: each array has a length of its own, by its place. */
    private static Object argument(Class<?> type, int place) {
        return switch (type.getSimpleName()) {
            case "String" -> "id-" + place;
            case "Id" -> Id.of("id-" + place);
            case "int" -> io.github.kmipkit.spec.Tag.CRYPTOGRAPHIC_LENGTH;
            case "long" -> 5L + place;
            case "List" -> List.of();
            case "Attributes" -> new Attributes();
            case "byte[]" -> new byte[3 + place];
            case "OperationData" -> OperationData.of(new byte[3 + place]);
            case "VendorAttributeName" -> new VendorAttributeName("x.vendor", "tier");
            case "KeyPurpose" -> KeyPurpose.SIGN;
            case "WrapMode" -> WrapMode.PADDED;
            case "EncryptedData" -> new EncryptedData(Id.of("key"), new byte[12], new byte[3], new byte[16]);
            case "Item", "ItemSource" -> Item.integer(io.github.kmipkit.spec.Tag.CRYPTOGRAPHIC_LENGTH, place);
            default -> throw new AssertionError("no argument of the type " + type);
        };
    }

    /** What the client's make is in ShortcutsTest. */
    @Test
    void everyShortcutOfTheAsynchronousPoolMakesTheRequestOfTheClient() throws Exception {
        ClientOptions options = options(KmipVersion.V2_1);
        Item key = TypesTest.build(TypesTest.samples(), "SymmetricKey full").item();
        int seen = 0;
        try (Client client = Client.connect(options); AsyncPool pool = AsyncPool.open(options, 1)) {
            for (Method method : AsyncShortcuts.class.getMethods()) {
                if (!Shortcut.class.isAssignableFrom(method.getReturnType())) {
                    continue;
                }
                Class<?>[] types = method.getParameterTypes();
                Object[] arguments = java.util.stream.IntStream.range(0, types.length)
                    .mapToObj(at -> ItemSource.class.isAssignableFrom(types[at]) && List.of("register", "import_", "put").contains(method.getName())
                        ? key : argument(types[at], at)).toArray();
                arguments = ShortcutsTest.arguments(method, arguments);
                Shortcut<?, ?, ?> made = (Shortcut<?, ?, ?>) method.invoke(pool, arguments);
                Shortcut<?, ?, ?> expected =
                    (Shortcut<?, ?, ?>) Shortcuts.class.getMethod(method.getName(), types).invoke(client, arguments);
                assertEquals(expected.request().toString(), made.request().toString(), method.toString());
                // Not all are an attribute, or a reason: some cannot be written, and that alike.
                assertEquals(preview(expected), preview(made), method.toString());
                seen++;
            }
        }
        assertTrue(seen >= 50, seen + " shortcuts");
    }

    private static String preview(Shortcut<?, ?, ?> shortcut) {
        try {
            return shortcut.preview();
        } catch (KmipException refused) {
            return refused.getMessage();
        }
    }
}
