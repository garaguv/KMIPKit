package io.github.kmipkit.verify;

import io.github.kmipkit.Client;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.GetConstraintsRequest;
import io.github.kmipkit.GetConstraintsResponse;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.QueryResponse;
import io.github.kmipkit.SetConstraintsRequest;
import io.github.kmipkit.SetDefaultsRequest;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.Tag;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * What the server applies to every request without being asked: its
 * <em>Constraints</em> and its defaults. They change what a check gets, so they
 * are looked at before the first one, whatever the suites, and again at the
 * end: a run must not leave others, and whoever reads a failure must know that
 * it may be theirs. It only reads (docs/decisions/0082).
 *
 * <p>The counterpart of verifications/rust/src/settings.rs.
 */
public enum Settings {
    CONSTRAINTS("constraints", Tag.CONSTRAINT) {
        @Override
        Item read(Client client) {
            GetConstraintsResponse answer = client.getConstraints(new GetConstraintsRequest());
            return whole(answer.constraints(), answer.unreadAttributes());
        }

        // With none, they are taken away as the test cases TC-MD-22 to 24 do
        // (no Constraints) and, if a server refuses that, with an empty
        // Constraints (2.1 Table 325 has the field REQUIRED).
        @Override
        void write(Client client, Item item) {
            try {
                client.setConstraints(new SetConstraintsRequest().constraints(item));
            } catch (KmipException e) {
                if (item != null) {
                    throw e;
                }
                client.setConstraints(new SetConstraintsRequest().constraints(Item.structure(Tag.CONSTRAINTS)));
            }
        }
    },
    DEFAULTS("defaults", Tag.OBJECT_DEFAULTS) {
        @Override
        Item read(Client client) {
            QueryResponse answer =
                client.query(new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_DEFAULTS_INFORMATION)));
            return whole(answer.defaultsInformation(), answer.unreadAttributes());
        }

        @Override
        void write(Client client, Item item) {
            client.setDefaults(new SetDefaultsRequest().defaultsInformation(item));
        }
    };

    /** How the report names them. */
    final String what;
    /** The tag of one of them inside the structure that has them all. */
    private final int each;

    Settings(String what, int each) {
        this.what = what;
        this.each = each;
    }

    /** Those of the server; null if it has none. */
    abstract Item read(Client client);

    /** Sets these; null, none. */
    abstract void write(Client client, Item item);

    /**
     * What was read, null if it is empty, if nothing of the answer was left
     * unread: the flexible way keeps apart what it does not understand, and then
     * this is not all there is.
     */
    private static Item whole(Item item, List<Item> unread) {
        if (!unread.isEmpty()) {
            throw new KmipException(ErrorKind.INVALID_RESPONSE, "a part of the answer could not be read");
        }
        return item == null || item.count() == 0 ? null : item;
    }

    /** Reads them on a connection of its own. */
    Item readNow(Config config, Way way) {
        try (Client client = config.connect(way, Reach.RUN)) {
            return read(client);
        }
    }

    /** Writes them, on a connection of its own. */
    void writeNow(Config config, Way way, Item item) {
        try (Client client = config.connect(way, Reach.RUN)) {
            write(client, item);
        }
    }

    private enum Kind {
        /** The server says that it has none. */
        NONE,
        /** It has, and which. */
        SOME,
        /** It has no such function, or no version of the run has it. */
        NO_FUNCTION,
        /** Nobody knows, and why. */
        UNREADABLE
    }

    /**
     * What was found of a setting, at one moment.
     *
     * @param item whole, to be compared and never shown (SOME)
     * @param text in words, to be shown (SOME), or why (UNREADABLE)
     */
    private record Found(Kind kind, Item item, String text) {
        String inWords() {
            return switch (kind) {
                case NONE -> "none";
                case SOME -> text;
                case NO_FUNCTION -> "the server no longer says";
                case UNREADABLE -> "they could not be read (" + text + ")";
            };
        }

        /** Whether it says the same as another. */
        boolean same(Found other) {
            return kind == other.kind && (item == null ? other.item == null : item.equals(other.item));
        }
    }

    /**
     * What the screen and the report say of them.
     *
     * @param warnings what may change the results, or did change during the run
     * @param notes that they were looked at, and there is nothing to warn of
     */
    public record Told(List<String> warnings, List<String> notes) {
        /**
         * What goes next to the result of a suite with failures, if the server
         * has constraints or defaults of its own, or nobody knows.
         */
        String doubt(Report.Tally of) {
            return warnings.isEmpty() || of.fail() == 0 ? ""
                : " (see the WARNING: a failure may be of the server's settings)";
        }
    }

    /** The constraints and the defaults, at one moment. */
    static final class Now {
        private final List<Found> found = new ArrayList<>();

        /** Asks the server, in the newest version of the run that has each. */
        Now(List<Config> configs) {
            for (Settings setting : values()) {
                found.add(setting.look(configs));
            }
        }

        /** What is said of them before the checks. */
        Told before() {
            Told told = new Told(new ArrayList<>(), new ArrayList<>());
            for (Settings setting : values()) {
                Found one = found.get(setting.ordinal());
                switch (one.kind) {
                    case NONE -> told.notes.add("The server says that it has no " + setting.what
                        + " of its own: it was asked before the checks.");
                    case NO_FUNCTION -> told.notes.add("The server has no way to say its " + setting.what
                        + ": it was asked before the checks. If it has any, a failure may be theirs.");
                    case SOME -> told.warnings.add("The server has " + setting.what + " of its own: " + one.text
                        + ". They apply to what this program asks too: the server may refuse a request or fill it in, "
                        + "so a failure may be theirs.");
                    case UNREADABLE -> told.warnings.add("Nobody knows whether the server has " + setting.what
                        + " of its own: they could not be read (" + one.text
                        + "). If it has, a failure may be theirs.");
                }
            }
            return told;
        }

        /**
         * One warning for each that is not what it was before the checks. What
         * was not known before cannot be compared.
         */
        List<String> changed(Now now) {
            List<String> warnings = new ArrayList<>();
            for (Settings setting : values()) {
                Found before = found.get(setting.ordinal());
                Found after = now.found.get(setting.ordinal());
                if ((before.kind == Kind.NONE || before.kind == Kind.SOME) && !before.same(after)) {
                    warnings.add("The " + setting.what + " of the server are not those of before the run. Before: "
                        + before.inWords() + ". Now: " + after.inWords()
                        + ". If nobody else changed them, put them back by hand.");
                }
            }
            return warnings;
        }
    }

    private Found look(List<Config> configs) {
        // The newest version first, and the first transport of each.
        Set<KmipVersion> seen = new HashSet<>();
        List<Config> newest = configs.stream().filter(config -> seen.add(config.version()))
            .sorted(Comparator.comparing(Config::version).reversed()).toList();
        for (Config config : newest) {
            String why = null;
            for (Way way : Way.values()) {
                try {
                    Item item = readNow(config, way);
                    return item == null ? new Found(Kind.NONE, null, null) : new Found(Kind.SOME, item, words(item));
                } catch (KmipException e) {
                    if (e.kind() == ErrorKind.INVALID_REQUEST && e.isNotInVersion()) {
                        why = null;
                        break;
                    }
                    if (e.kind() == ErrorKind.SERVER && (e.resultReason() == ResultReason.OPERATION_NOT_SUPPORTED
                            || e.resultReason() == ResultReason.FEATURE_NOT_SUPPORTED)) {
                        return new Found(Kind.NO_FUNCTION, null, null);
                    }
                    why = e.getMessage() != null ? e.getMessage() : "no details";
                }
            }
            if (why != null) {
                return new Found(Kind.UNREADABLE, null, why);
            }
        }
        return new Found(Kind.NO_FUNCTION, null, null);
    }

    /**
     * The constraints, or the defaults, in words: the types of object and the
     * attributes. The names of the groups, and the values that may say
     * something of somebody, are not in them.
     */
    private String words(Item item) {
        List<String> all = new ArrayList<>();
        for (Item one : item.childrenWith(each)) {
            List<Item> types = new ArrayList<>(one.childrenWith(Tag.OBJECT_TYPE));
            Item more = one.child(Tag.OBJECT_TYPES);
            if (more != null) {
                types.addAll(more.childrenWith(Tag.OBJECT_TYPE));
            }
            String words = types.isEmpty() ? "every type of object"
                : String.join(", ", types.stream().map(Item::enumerationValue)
                    .map(type -> type == null ? "?" : Kit.enumName(Tag.OBJECT_TYPE, type)).toList());
            Item groups = one.child(Tag.OBJECT_GROUPS);
            if (groups != null) {
                words += " in " + groups.count() + " object groups";
            }
            Item attributes = one.child(Tag.ATTRIBUTES);
            if (attributes != null && attributes.count() > 0) {
                words += " (" + String.join(", ", attributes.children().stream().map(Settings::attributeWords).toList())
                    + ")";
            }
            all.add(words);
        }
        return String.join("; ", all);
    }

    /** An attribute, with its value only if it says nothing of anybody. */
    private static String attributeWords(Item attribute) {
        String name = Kit.tagLabel(attribute.tag());
        Object value = switch (attribute.tag()) {
            case Tag.CRYPTOGRAPHIC_ALGORITHM -> attribute.enumerationValue() == null ? null
                : Kit.enumName(attribute.tag(), attribute.enumerationValue());
            case Tag.CRYPTOGRAPHIC_LENGTH -> attribute.integerValue();
            case Tag.SENSITIVE, Tag.EXTRACTABLE -> attribute.booleanValue();
            default -> null;
        };
        return value != null ? name + " " + value : name + ", whose value is not shown";
    }
}
