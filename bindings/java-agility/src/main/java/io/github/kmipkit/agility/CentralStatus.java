package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * What a central server knows, read from the JSON of {@link CentralServer#status} or of its {@code status.json}
 * ({@link #of}). From 1.4.0 on.
 *
 * @param policies each policy published, by name
 * @param clients each program that listens or listened, and each refused
 * @param problems what is wrong now: files left out, assignments not put in force
 * @param hasTrouble whether something needs a person, as the library says it: a problem, a program that no
 *     line of {@code clients.yaml} names, a policy that a program refused, or a status written over 60
 *     seconds ago (from 1.6.0 on)
 * @param written when it was written: the server writes its file every 10 seconds; null in the file of a
 *     server older than 1.6.0
 */
public record CentralStatus(List<PolicyStatus> policies, List<ClientStatus> clients, List<String> problems,
        boolean hasTrouble, Instant written) {
    /**
     * A status that does not say when it was written.
     *
     * @param policies each policy published, by name
     * @param clients each program that listens or listened, and each refused
     * @param problems what is wrong now
     * @param hasTrouble whether something needs a person
     */
    public CentralStatus(List<PolicyStatus> policies, List<ClientStatus> clients, List<String> problems,
            boolean hasTrouble) {
        this(policies, clients, problems, hasTrouble, null);
    }

    /**
     * A policy published.
     *
     * @param name its name
     * @param version the <em>Unique Identifier</em> of the version published
     * @param serial its serial, unsigned
     * @param deprecated whether that version says {@code deprecated: true}
     * @param since when it was published
     */
    public record PolicyStatus(String name, String version, long serial, boolean deprecated, Instant since) {}

    /**
     * A program, as one of its connections shows it.
     *
     * @param number the number of the connection
     * @param identity the subject of its certificate
     * @param cn the Common Name of its certificate, or null
     * @param line the line of {@code clients.yaml} that decides for it, from 1; null if none matches: it is
     *     refused
     * @param connected whether the connection is open
     * @param since since when it is connected or, once it ended, since when it is gone
     * @param policies each policy it is given, or keeps, and where it stands
     */
    public record ClientStatus(long number, String identity, String cn, Long line, boolean connected,
        Instant since, List<PolicyStanding> policies) {}

    /**
     * Where a program stands with a policy.
     *
     * @param policy the name of the policy
     * @param state where it stands
     * @param why why, if it is {@link State#REFUSED} or {@link State#KEPT}; otherwise null. The program may have
     *     written it: escape its control characters before a terminal or a log sees it
     */
    public record PolicyStanding(String policy, State state, String why) {}

    /** Where a program stands with a policy. */
    public enum State {
        /** The version published is in force there. */
        APPLIED,
        /** The version published says {@code deprecated: true}, and the policy is no longer applied there. */
        DEPRECATED,
        /** It refused the version published. */
        REFUSED,
        /** It is no longer given it, and keeps it: signatures, or another policy needs it. */
        KEPT,
        /** It has not answered for the version published yet. */
        PENDING,
        /** A state of a newer library that this package does not know. */
        OTHER
    }

    /**
     * The status that {@code json} says.
     *
     * @param json what {@link CentralServer#status} gave, or the text of a {@code status.json}
     * @return the status
     * @throws AgilityException if it is not a status
     */
    public static CentralStatus of(String json) {
        boolean trouble;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(JAVA_BOOLEAN);
            Native.check(arena, error -> (int) Native.STATUS_HAS_TROUBLE.invokeExact(
                Native.c(arena, json), out, error));
            trouble = out.get(JAVA_BOOLEAN, 0);
        }
        Map<?, ?> status = (Map<?, ?>) Json.read(json);
        return new CentralStatus(
            maps(status.get("policies")).map(policy -> new PolicyStatus((String) policy.get("name"),
                (String) policy.get("version"), (Long) policy.get("serial"),
                "deprecated".equals(policy.get("state")), since(policy))).toList(),
            maps(status.get("clients")).map(client -> new ClientStatus((Long) client.get("number"),
                (String) client.get("identity"), (String) client.get("cn"), (Long) client.get("line"),
                (Boolean) client.get("connected"), since(client),
                maps(client.get("policies")).map(CentralStatus::standing).toList())).toList(),
            ((List<?>) status.get("problems")).stream().map(String.class::cast).toList(), trouble,
            status.get("written") instanceof Long at ? Instant.ofEpochSecond(at) : null);
    }

    private static Stream<Map<?, ?>> maps(Object list) {
        return ((List<?>) list).stream().map(each -> (Map<?, ?>) each);
    }

    private static Instant since(Map<?, ?> json) {
        return Instant.ofEpochSecond((Long) json.get("since"));
    }

    private static PolicyStanding standing(Map<?, ?> json) {
        State state = switch ((String) json.get("state")) {
            case "applied" -> State.APPLIED;
            case "deprecated" -> State.DEPRECATED;
            case "refused" -> State.REFUSED;
            case "kept" -> State.KEPT;
            case "pending" -> State.PENDING;
            default -> State.OTHER;
        };
        return new PolicyStanding((String) json.get("policy"), state, (String) json.get("why"));
    }
}
