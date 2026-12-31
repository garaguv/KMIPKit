/**
 * A KMIP client: connections, the shortcuts of the Rust client, one method
 * per operation, the requests and responses of every operation, and what a
 * server sends to a client.
 *
 * <pre>{@code
 * ClientOptions options = new ClientOptions()
 *     .host("kms.example.com")
 *     .caFile(Path.of("ca.pem"))                  // whom to trust
 *     .certificateFile(Path.of("client.pem"))     // who we are
 *     .keyFile(Path.of("client.key"));
 * try (Client client = Client.connect(options)) {
 *     // A shortcut, named as the Rust client's call (create_aes_key).
 *     Id key = client.createAesKey(256, KeyPurpose.ENCRYPT).name("backups").send().uniqueIdentifier();
 *     client.activate(key).send();
 *     // The request form: the same Create, field by field.
 *     Id other = client.create(new CreateRequest()
 *         .objectType(ObjectType.SYMMETRIC_KEY)
 *         .attributes(new Attributes()
 *             .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
 *             .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256))).uniqueIdentifier();
 * }
 * }</pre>
 *
 * <h2>Where to start</h2>
 *
 * <ul>
 *   <li><b>Connecting:</b> {@link ClientOptions} says everything about a
 *       connection; {@link Client#connect} opens one. A {@link Client} is
 *       {@link AutoCloseable}: open it in a try-with-resources.
 *   <li><b>Shortcuts:</b> the 24 requests programs write most start with a
 *       method named as the Rust client's call, of {@link Shortcuts}
 *       ({@link Client}) and {@link AsyncShortcuts} ({@link AsyncPool}):
 *       {@code client.createAesKey(256, KeyPurpose.ENCRYPT).name("k").send()}. What it returns
 *       ({@link CreateCall}, {@link GetCall}..., all a {@link Shortcut})
 *       refines the request, and sends, validates or previews it, or gives
 *       it to a batch ({@link Shortcut#request()}).
 *   <li><b>Operations:</b> every operation of KMIP is a method of
 *       {@link Operations}, which {@link Client} implements: it takes the
 *       request class of the operation ({@link CreateRequest}, fluent setters
 *       named as the fields of the specification) and returns its response
 *       record ({@link CreateResponse}).
 *   <li><b>What KMIP is made of:</b> an object's attributes are an
 *       {@link Attributes} list; any structure of KMIP that is not a field of
 *       a request is an {@link Item}; an identifier is an {@link Id}. The
 *       structures almost every program sends are built from named fields:
 *       {@link CryptographicParameters}, {@link Structures} (Name,
 *       Revocation Reason, Key Block and the objects of Register...) and
 *       {@link ProtocolVersion}. The numbers of the specification (tags,
 *       enumeration values, mask bits) are the {@code int} constants of
 *       {@link io.github.kmipkit.spec}.
 *   <li><b>Errors:</b> every failure is a {@link KmipException}, unchecked;
 *       {@link KmipException#kind()} says which {@link ErrorKind} it is, and
 *       {@link KmipException#hint()} what may fix it.
 *   <li><b>Threads:</b> a {@link Pool} lends clients to several threads; an
 *       {@link AsyncPool} returns a {@link java.util.concurrent.CompletableFuture}
 *       for every operation ({@link AsyncOperations}).
 *   <li><b>Several requests in one message:</b> {@link Client#batch()}
 *       ({@link Batch}, {@link Receipt}, {@link BatchResults}).
 *   <li><b>What a server sends:</b> a {@link Handler} answers <em>Put</em>,
 *       <em>Notify</em> and <em>Query</em>, on a {@link Connection} a server
 *       opened to a {@link Listener}, on the client's own connection
 *       ({@link Client#serve}), or message by message ({@link Kmip#respond});
 *       {@link Listener#close()} stops a listener from any thread.
 *   <li><b>Diagnostics:</b> {@link ClientOptions#trace} receives an
 *       {@link Event} for every exchange; {@link Client#previewRequest} and
 *       {@link Client#validateRequest} work without sending;
 *       {@link Client#sendRaw} gives the payload of a response the library
 *       will not read, as the server sent it.
 *   <li><b>Vendors:</b> {@link Vendor}, {@link Naming}, the constants of
 *       {@link io.github.kmipkit.vendors} and its structures
 *       ({@link io.github.kmipkit.vendors.Cosmian.CertificateAttributes}).
 *   <li><b>Servers that are not strict:</b> a server's {@link Profile}, and
 *       the settings of the connection ({@link ClientOptions#maskNames}...),
 *       of a {@link Call} and of a {@link Batch}, the most specific first
 *       ({@link MaskNames}, {@link EnumerationNames}, {@link TagNames}...).
 *   <li><b>A server there is no profile for:</b> {@link Probe} measures what
 *       it needs and writes its profile.
 * </ul>
 *
 * <h2>What it needs</h2>
 *
 * <p>Java 25 or later, the native library {@code kmipkit_c} of the jar's ABI
 * ({@link Abi#ABI_VERSION}: built from the same commit as this jar, or a
 * release of the C library of that ABI, the one the jar was generated
 * against or newer), and a JVM started with
 * {@code --enable-native-access=ALL-UNNAMED} (on the module path,
 * {@code --enable-native-access=io.github.kmipkit}). The library is found
 * through the system property {@code kmipkit.library.path} or the environment
 * variable {@code KMIPKIT_LIBRARY} (each names its file), then in this jar,
 * then where one may be installed on the system.
 *
 * <p>Everything a server sends is read by the native library, which talks TLS
 * with OpenSSL: {@code javax.net.ssl} and the JDK's trust store play no part.
 * A request waits in native code: it cannot be interrupted, and it pins a
 * virtual thread. {@code toString()} of a request, a response, an item or the
 * options never shows a key, data or a password.
 *
 * <p>The guide, with a task guide for each of these and every setting, error
 * and operation, is {@code docs/java.md} in the repository:
 * <a href="https://github.com/garaguv/KMIPKit/blob/main/docs/java.md">github.com/garaguv/KMIPKit</a>.
 */
package io.github.kmipkit;
