package io.github.kmipkit;

import java.util.function.BiConsumer;
import java.util.function.Function;

/**
 * What the shortcuts with attributes of one object have in common: its name.
 * {@link CreateKeyPairCall}, which makes two, takes a name for each.
 *
 * @param <Q> the request
 * @param <T> what {@link #send()} returns: the response, or its future
 * @param <S> the shortcut itself, which each method returns
 */
public abstract class NamedCall<Q extends Request<?>, T, S extends NamedCall<Q, T, S>>
        extends AttributesCall<Q, T, S> {
    NamedCall(Q request, Via<Q, T> via, Function<Q, Attributes> list, BiConsumer<Q, Attributes> setList) {
        super(request, via, list, setList);
    }

    /**
     * Adds the attribute <em>Name</em>, of type <em>Uninterpreted Text
     * String</em> ({@link Attributes#addName(String)}): the name of the new
     * object, or the name to look for. Rust: {@code .name(text)}.
     *
     * @param name the name
     * @return this shortcut
     */
    public S name(String name) {
        attributes().addName(name);
        return self();
    }
}
