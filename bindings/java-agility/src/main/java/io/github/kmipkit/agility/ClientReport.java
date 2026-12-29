package io.github.kmipkit.agility;

import java.util.List;
import java.util.Map;

/**
 * What a central server knows of a connection ({@link CentralServer#clients}).
 *
 * @param number the number of the connection, from 1, in the order they were accepted
 * @param identity the subject of the client's certificate ({@code CN=payments, O=Example})
 * @param address from where it connected, host and port; null if it is not known
 * @param connected whether the connection is open
 * @param listening whether new versions are pushed on it
 * @param policies the policies {@code clients.yaml} gives it; null if no line
 *     matches it: it is refused
 * @param deliveries the last version of each policy sent, and the answer
 */
public record ClientReport(long number, String identity, String address, boolean connected, boolean listening,
                           List<String> policies, List<Delivery> deliveries) {
    /** The reports the library's JSON says. */
    static List<ClientReport> all(String json) {
        return ((List<?>) Json.read(json)).stream().map(client -> of((Map<?, ?>) client)).toList();
    }

    private static ClientReport of(Map<?, ?> client) {
        List<?> policies = (List<?>) client.get("policies");
        return new ClientReport((Long) client.get("number"), (String) client.get("identity"),
            (String) client.get("address"), (boolean) client.get("connected"), (boolean) client.get("listening"),
            policies == null ? null : policies.stream().map(String.class::cast).toList(),
            ((List<?>) client.get("deliveries")).stream().map(each -> Delivery.of((Map<?, ?>) each)).toList());
    }

    /**
     * It as JSON: the document that every language gives (docs/agility.md, "The reports as JSON"). From 1.6.0 on.
     *
     * @return the JSON
     */
    public String json() {
        return Json.write(Json.object("number", number, "identity", identity, "address", address,
            "connected", connected, "listening", listening, "policies", policies,
            "deliveries", deliveries.stream().map(Delivery::written).toList()));
    }
}
