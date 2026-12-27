package io.github.kmipkit.agility;

import io.github.kmipkit.Id;

/**
 * The key {@link Guard#createKey} or {@link Guard#rotate} made.
 *
 * @param uniqueIdentifier the <em>Unique Identifier</em> of the object made, as the server wrote it
 *     ({@link Id#reference} if as a <em>Reference</em> of KMIP 3.0); of a pair, of the private key
 * @param publicKey of a pair, the public key's; null otherwise
 */
public record Created(Id uniqueIdentifier, Id publicKey) {}
