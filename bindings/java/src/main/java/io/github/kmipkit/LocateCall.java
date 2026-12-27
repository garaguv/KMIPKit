package io.github.kmipkit;

/**
 * The shortcut of <em>Locate</em>: what {@code locate()} returns. The
 * attributes given ({@link #name(String)}, {@link #attribute(Item)}) are what
 * the objects found must have; with none, every object is found. Rust:
 * {@code Call<LocateRequest>}.
 *
 * <pre>{@code
 * LocateResponse found = client.locate().name("backups").maximumItems(10).send();
 * }</pre>
 *
 * @param <T> what {@link #send()} returns: {@link LocateResponse}, or its future
 */
public final class LocateCall<T> extends NamedCall<LocateRequest, T, LocateCall<T>> {
    LocateCall(LocateRequest request, Via<LocateRequest, T> via) {
        super(request, via, LocateRequest::attributes, LocateRequest::attributes);
    }

    @Override
    LocateCall<T> self() {
        return this;
    }

    /**
     * Returns at most this many identifiers: <em>Maximum Items</em>. Rust:
     * {@code .maximum_items(n)}.
     *
     * @param maximum how many
     * @return this shortcut
     */
    public LocateCall<T> maximumItems(int maximum) {
        request().maximumItems(maximum);
        return this;
    }

    /**
     * Skips this many matches first: <em>Offset Items</em>. Rust:
     * {@code .offset_items(n)}.
     *
     * @param offset how many
     * @return this shortcut
     */
    public LocateCall<T> offsetItems(int offset) {
        request().offsetItems(offset);
        return this;
    }
}
