/*
 * Where the policies of the package of crypto-agility are kept: in the KMS, in
 * a folder and signed, and in a central server that this program starts on its
 * own machine, with a certificate made here, and stops when the check ends. What
 * is kept in the KMS has the prefix of the run, and is destroyed.
 *
 * The counterpart of verifications/runners/rust/src/checks/policy_places.rs: the same
 * checks, in the same order, with the same rows, variants and texts.
 */

/* nanosleep, clock_gettime, pthread_cond_timedwait, stat */
#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "checks.h"

/* How long a check waits for what goes through a connection of its own, in
 * seconds. */
#define WAIT 60

/* Opaque Data Type of a policy: of a vendor, since KMIP defines none. */
#define POLICY_DATA_TYPE 0x80000001u

/* The policy of the checks, with a name and a number of version; kept. */
static const char *version_of(session *s, const char *name, int serial, int length)
{
    static const char old[] = "name: interop";
    const char *text = policy_text(s, length);
    const char *at = strstr(text, old);
    return keep_format(s, "%.*sname: %s\nserial: %d%s", (int)(at - text), text, name, serial,
                       at + sizeof old - 1);
}

/* A key of the recipe `dek`, which must have `length` bits. */
static bool key_of(session *s, const kmip_agility_guard *guard, int length)
{
    const kmip_agility_created *made = NULL;
    return make_by_recipe(s, guard, "dek", new_name(s), &made) &&
           expect_length(s, made->unique_identifier.text, length);
}

static bool key_of_128(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)argument;
    return key_of(s, guard, 128);
}

static bool key_of_256(session *s, kmip_agility_guard *guard, const void *argument)
{
    (void)argument;
    return key_of(s, guard, 256);
}

static const char *change_name(uint32_t kind)
{
    static const char *const names[] = {"nothing",   "Applied",    "Invalid",   "Unavailable",
                                        "Available", "Deprecated", "Withdrawn", "Kept"};
    return kind < sizeof names / sizeof names[0] ? names[kind] : "something else";
}

/* What the store did with the one policy that changed. */
static bool refresh_says(session *s, const kmip_agility_store *store, uint32_t expected)
{
    kmip_agility_error *said = NULL;
    kmip_agility_changes *changes = NULL;
    if (!agility_settle(s, "the store", kmip_agility_store_refresh(store, &changes, &said),
                        said)) {
        return false;
    }
    const size_t count = kmip_agility_changes_count(changes);
    bool right = count == 1;
    text all = {0};
    text_add(&all, "");
    for (size_t i = 0; i < count; i++) {
        const kmip_agility_change *change = kmip_agility_changes_at(changes, i);
        right = right && change->kind == expected;
        text_addf(&all, "%s%s (%s)", i > 0 ? ", " : "", change_name(change->kind),
                  change->message != NULL ? change->message : "");
    }
    kmip_agility_changes_free(changes);
    ensure(s, right, "the store says [%s], not %s", all.data, change_name(expected));
    free(all.data);
    return right;
}

/* The connection of the run, for the package to open others. */
static bool connection_of_the_run(session *s, kmip_agility_connection *connection)
{
    kmip_agility_error *said = NULL;
    /* The package has its own list of profiles. */
    if (option("profile") != NULL && session_flexible(s) &&
        !agility_settle(s, "--profile",
                        kmip_agility_profile_load_file(option("profile"), &said), said)) {
        return false;
    }
    connecting *how = keep_new(s, sizeof *how);
    how_to_connect(how, s->config.transport, s->config.version, s->way, &s->reach);
    if (how->archive != NULL) {
        keep_memory(s, how->archive);
    }
    connection->options = &how->options;
    return true;
}

/* ---- In the KMS ------------------------------------------------------------------------ */

/* Keeps a policy in the server under exactly this name. */
static bool publish(session *s, const char *name, const char *policy, const char **id)
{
    kmip_item *object = keep_item(s, kmip_item_structure(KMIP_TAG_OPAQUE_OBJECT));
    kmip_item_add(object, kmip_item_enumeration(KMIP_TAG_OPAQUE_DATA_TYPE, POLICY_DATA_TYPE));
    kmip_item_add(object, kmip_item_bytes(KMIP_TAG_OPAQUE_DATA_VALUE, (const uint8_t *)policy,
                                          strlen(policy)));
    kmip_attributes *attributes = keep_attributes(s);
    kmip_attributes_add_name(attributes, name, 0);
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_OPAQUE_OBJECT;
    request.attributes = attributes;
    request.object = object;
    kmip_register_response made = KMIP_REGISTER_RESPONSE_INIT;
    if (!GO(s, "Register a policy", kmip_register, &request, &made)) {
        return false;
    }
    *id = made.unique_identifier.text;
    track(s, *id);
    return true;
}

static bool in_the_kms(session *s, const void *argument)
{
    (void)argument;
    const char *name = new_name(s), *first = NULL, *second = NULL;
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    kmip_agility_source *source = NULL;
    kmip_agility_store *store = NULL;
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *said = NULL;
    if (!publish(s, name, version_of(s, name, 1, 128), &first) ||
        !connection_of_the_run(s, &connection) ||
        !agility_settle(s, "the store",
                        kmip_agility_source_kmip(&connection, &name, 1, &source, &said), said) ||
        !new_store(s, source, NULL, &store, &guard) || !guarded(s, guard, key_of_128, NULL)) {
        return false;
    }
    /* A name is of one object: the old one goes before. */
    kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
    request.unique_identifier.text = first;
    kmip_destroy_response gone = KMIP_DESTROY_RESPONSE_INIT;
    return GO(s, "Destroy", kmip_destroy, &request, &gone) &&
           publish(s, name, version_of(s, name, 2, 256), &second) &&
           refresh_says(s, store, KMIP_AGILITY_CHANGE_APPLIED) &&
           guarded(s, guard, key_of_256, NULL);
}

/* ---- Signed ------------------------------------------------------------------------------ */

static void release_signing_key(void *key)
{
    kmip_agility_signing_key_free(key);
}

static void release_trusted_key(void *key)
{
    kmip_agility_trusted_key_free(key);
}

/* A policy of a folder, and the key that signs its versions. */
typedef struct signed_folder {
    const char *file;
    const kmip_agility_signing_key *key;
    const kmip_agility_store *store;
    const char *first;
} signed_folder;

static bool write_text(session *s, const char *path, const char *contents)
{
    return write_file(s, path, text_bytes(contents));
}

static bool sign_policy(session *s, const kmip_agility_signing_key *key, int serial, int length,
                        const char **out)
{
    char *signed_text = NULL;
    kmip_agility_error *said = NULL;
    if (!agility_settle(s, "signing the policy",
                        kmip_agility_signing_key_sign(
                            key, version_of(s, "interop", serial, length), &signed_text, &said),
                        said)) {
        return false;
    }
    *out = keep_agility_string(s, signed_text);
    return true;
}

static bool follows_the_signed(session *s, kmip_agility_guard *guard, const void *argument)
{
    const signed_folder *of = argument;
    if (!key_of(s, guard, 128)) {
        return false;
    }
    /* Changed by someone who has not the key. */
    static const char rule[] = "at_least: 128";
    const char *at = strstr(of->first, rule), *second = NULL;
    const char *changed = keep_format(s, "%.*sat_least: 64%s", (int)(at - of->first), of->first,
                                      at + sizeof rule - 1);
    return write_text(s, of->file, changed) &&
           refresh_says(s, of->store, KMIP_AGILITY_CHANGE_INVALID) &&
           sign_policy(s, of->key, 2, 256, &second) && write_text(s, of->file, second) &&
           refresh_says(s, of->store, KMIP_AGILITY_CHANGE_APPLIED) && key_of(s, guard, 256) &&
           /* The first one again: well signed, and older. */
           write_text(s, of->file, of->first) &&
           refresh_says(s, of->store, KMIP_AGILITY_CHANGE_INVALID) && key_of(s, guard, 256);
}

static bool signed_only(session *s, const void *argument)
{
    (void)argument;
    const char *folder = new_folder(s);
    kmip_bytes private_key, public_key;
    if (folder == NULL || !local_ok(s, local_ed25519_pem(s, &private_key, &public_key))) {
        return false;
    }
    signed_folder of = {.file = keep_format(s, "%s/interop.yaml", folder)};
    kmip_agility_error *said = NULL;
    kmip_agility_signing_key *key = NULL;
    kmip_agility_trusted_key *trusted = NULL;
    if (!agility_settle(
            s, "the key that signs",
            kmip_agility_signing_key_from_pem(private_key.data, private_key.len, &key, &said),
            said)) {
        return false;
    }
    keep_other(s, key, release_signing_key);
    of.key = key;
    if (!agility_settle(
            s, "the key trusted",
            kmip_agility_trusted_key_from_pem(public_key.data, public_key.len, &trusted, &said),
            said)) {
        return false;
    }
    keep_other(s, trusted, release_trusted_key);
    const kmip_agility_trusted_key *const signers[] = {trusted};
    /* Without every_ms it is read when the check says. */
    kmip_agility_store_options options = KMIP_AGILITY_STORE_OPTIONS_INIT;
    options.signed_by = signers;
    options.signed_by_count = 1;
    kmip_agility_source *source = NULL;
    kmip_agility_store *store = NULL;
    kmip_agility_guard *guard = NULL;
    if (!sign_policy(s, key, 1, 128, &of.first) || !write_text(s, of.file, of.first) ||
        !agility_settle(s, "the store", kmip_agility_source_folder(folder, &source, &said),
                        said) ||
        !new_store(s, source, &options, &store, &guard)) {
        return false;
    }
    of.store = store;
    return guarded(s, guard, follows_the_signed, &of);
}

/* A file of the user as a text, kept. */
static const char *text_of_file(session *s, const char *path)
{
    size_t length = 0;
    uint8_t *bytes = read_file(path, &length);
    if (!ensure(s, bytes != NULL, "%s cannot be read", path)) {
        return NULL;
    }
    keep_memory(s, bytes);
    return keep_format(s, "%.*s", (int)length, (const char *)bytes);
}

static void release_stored(void *stored)
{
    kmip_agility_stored_free(stored);
}

/* The policies of --policy, all of them signed with one of the keys. */
static bool are_signed(session *s, const char *path, const kmip_agility_trusted_key *const *signers,
                       size_t count)
{
    kmip_agility_error *said = NULL;
    struct stat what;
    if (stat(path, &what) != 0 || !S_ISDIR(what.st_mode)) {
        const char *policy = text_of_file(s, path);
        kmip_agility_policy *read = NULL;
        if (policy == NULL) {
            return false;
        }
        const kmip_status status =
            kmip_agility_policy_from_signed_yaml(policy, signers, count, &read, &said);
        kmip_agility_policy_free(read);
        return agility_settle(s, "the policy", status, said);
    }
    /* None signs nothing: a store that asks for no signature is not this check. */
    if (!ensure(s, count > 0, "--policy-signers has no public key")) {
        return false;
    }
    kmip_agility_store_options options = KMIP_AGILITY_STORE_OPTIONS_INIT;
    options.signed_by = signers;
    options.signed_by_count = count;
    kmip_agility_source *source = NULL;
    kmip_agility_store *store = NULL;
    kmip_agility_guard *guard = NULL;
    kmip_agility_stored *stored = NULL;
    if (!agility_settle(s, "the policies", kmip_agility_source_folder(path, &source, &said),
                        said) ||
        !new_store(s, source, &options, &store, &guard) ||
        !agility_settle(s, "the policies", kmip_agility_store_policies(store, &stored, &said),
                        said)) {
        return false;
    }
    keep_other(s, stored, release_stored);
    note(s, "%zu policies", kmip_agility_stored_count(stored));
    return true;
}

static bool signed_by_the_user(session *s, const void *argument)
{
    (void)argument;
    static const char begin[] = "-----BEGIN PUBLIC KEY-----";
    const char *pem = text_of_file(s, option("policy-signers"));
    if (pem == NULL) {
        return false;
    }
    size_t count = 0;
    for (const char *at = strstr(pem, begin); at != NULL; at = strstr(at + 1, begin)) {
        count++;
    }
    const kmip_agility_trusted_key **signers = keep_new(s, (count + 1) * sizeof *signers);
    const char *at = strstr(pem, begin);
    for (size_t i = 0; i < count; i++) {
        const char *next = strstr(at + 1, begin);
        const size_t length = next != NULL ? (size_t)(next - at) : strlen(at);
        kmip_agility_trusted_key *key = NULL;
        kmip_agility_error *said = NULL;
        if (!agility_settle(
                s, "a key of --policy-signers",
                kmip_agility_trusted_key_from_pem((const uint8_t *)at, length, &key, &said),
                said)) {
            return false;
        }
        keep_other(s, key, release_trusted_key);
        signers[i] = key;
        at = next;
    }
    return are_signed(s, option("policy"), signers, count);
}

/* ---- Central -------------------------------------------------------------------------------- */

/* The first change that a store tells of, for the check to wait for it. */
typedef struct first_change {
    pthread_mutex_t lock;
    pthread_cond_t more;
    bool any;
    uint32_t kind;
    char message[256];
} first_change;

static void on_change(void *user, const kmip_agility_change *change)
{
    first_change *to = user;
    pthread_mutex_lock(&to->lock);
    if (!to->any) {
        to->any = true;
        to->kind = change->kind;
        snprintf(to->message, sizeof to->message, "%s",
                 change->message != NULL ? change->message : "");
        pthread_cond_signal(&to->more);
    }
    pthread_mutex_unlock(&to->lock);
}

/* A central server of this program, on its own machine, and a store that
 * listens to it. */
typedef struct central {
    const char *folder;
    const char *file;
    kmip_agility_central *server;
    kmip_agility_store *store;
    kmip_agility_guard *guard;
    first_change *told;
} central;

static void release_central(void *server)
{
    kmip_agility_central_free(server);
}

/* What the server knows of its programs. */
typedef bool of_a_client(session *s, const char *client);

/* Waits for the server to say `done` of one of them. */
static bool wait_for(session *s, const kmip_agility_central *server, of_a_client *done,
                     const char *why)
{
    const struct timespec pause = {0, 50 * 1000000L};
    for (int i = 0; i < WAIT * 20; i++) {
        char *clients = NULL;
        kmip_agility_error *said = NULL;
        if (!agility_settle(s, "the central server",
                            kmip_agility_central_clients(server, &clients, &said), said)) {
            return false;
        }
        keep_agility_string(s, clients);
        for (const char *one = json_first(clients); one != NULL; one = json_next(one)) {
            if (done(s, one)) {
                return true;
            }
        }
        nanosleep(&pause, NULL);
    }
    return fail_wrong(s, "%s", why);
}

static bool listens(session *s, const char *client)
{
    return strcmp(json_text(s, json_member(client, "listening")), "true") == 0;
}

static bool applied(session *s, const char *client)
{
    for (const char *one = json_first(json_member(client, "deliveries")); one != NULL;
         one = json_next(one)) {
        if (strcmp(json_text(s, json_member(one, "answer")), "applied") == 0) {
            return true;
        }
    }
    return false;
}

static bool start_central(session *s, int length, central *of)
{
    kmip_bytes certificate, key;
    of->folder = new_folder(s);
    if (of->folder == NULL || !local_ok(s, local_of_this_machine(s, &certificate, &key))) {
        return false;
    }
    of->file = keep_format(s, "%s/interop.yaml", of->folder);
    of->told = keep_new(s, sizeof *of->told);
    pthread_mutex_init(&of->told->lock, NULL);
    pthread_cond_init(&of->told->more, NULL);
    if (!write_text(s, of->file, version_of(s, "interop", 1, length)) ||
        !write_text(s, keep_format(s, "%s/clients.yaml", of->folder),
                    "format: 1\nclients:\n  - cn: \"*\"\n    policies: [interop]\n")) {
        return false;
    }
    kmip_agility_error *said = NULL;
    kmip_agility_central_options server = KMIP_AGILITY_CENTRAL_OPTIONS_INIT;
    server.folder = of->folder;
    server.address = "127.0.0.1:0";
    server.every_ms = 200;
    server.certificate_pem = certificate;
    server.key_pem = key;
    server.ca_pem = certificate;
    if (!agility_settle(s, "the central server",
                        kmip_agility_central_start(&server, &of->server, &said), said)) {
        return false;
    }
    keep_other(s, of->server, release_central);
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "127.0.0.1";
    options.port = kmip_agility_central_port(of->server);
    options.ca_pem = certificate;
    options.certificate_pem = certificate;
    options.key_pem = key;
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.options = &options;
    kmip_agility_source *source = NULL;
    return agility_settle(s, "the store of the central server",
                          kmip_agility_source_central(&connection, &source, &said), said) &&
           /* The guard before the listener: the first version is no change. */
           new_store(s, source, NULL, &of->store, &of->guard) &&
           agility_settle(s, "the store of the central server",
                          kmip_agility_store_on_change(of->store, on_change, of->told, &said),
                          said) &&
           wait_for(s, of->server, listens, "the program does not listen to the central server");
}

/* The next change that the store tells of must be that the version is applied. */
static bool new_version_arrives(session *s, first_change *of)
{
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += WAIT;
    int waited = 0;
    pthread_mutex_lock(&of->lock);
    while (!of->any && waited == 0) {
        waited = pthread_cond_timedwait(&of->more, &of->lock, &until);
    }
    const bool any = of->any;
    const uint32_t kind = of->kind;
    pthread_mutex_unlock(&of->lock);
    return ensure(s, any, "the new version did not arrive: nothing in %d seconds", WAIT) &&
           ensure(s, kind == KMIP_AGILITY_CHANGE_APPLIED, "the store says [%s (%s)], not Applied",
                  change_name(kind), of->message);
}

static bool follows_the_central(session *s, kmip_agility_guard *guard, const void *argument)
{
    const central *of = argument;
    /* Whole at once: the server reads the folder by itself. */
    const char *new_one = keep_format(s, "%s/.interop.yaml.new", of->folder);
    return key_of(s, guard, 128) &&
           write_text(s, new_one, version_of(s, "interop", 2, 256)) &&
           ensure(s, rename(new_one, of->file) == 0, "a file of this program: %s cannot be written",
                  of->file) &&
           new_version_arrives(s, of->told) && key_of(s, guard, 256);
}

static bool reaches_the_program(session *s, const void *argument)
{
    (void)argument;
    central of = {0};
    return start_central(s, 128, &of) && guarded(s, of.guard, follows_the_central, &of) &&
           wait_for(s, of.server, applied, "the central server has no answer of the program");
}

static size_t json_count(const char *array)
{
    size_t count = 0;
    for (const char *one = json_first(array); one != NULL; one = json_next(one)) {
        count++;
    }
    return count;
}

static bool what_the_kms_can(session *s, const void *argument)
{
    (void)argument;
    central of = {0};
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    kmip_agility_error *said = NULL;
    char *json = NULL;
    if (!start_central(s, 256, &of) || !connection_of_the_run(s, &connection) ||
        !agility_settle(
            s, "the question",
            kmip_agility_store_check_with(of.store, "this server", &connection, &said), said) ||
        !agility_settle(s, "the question",
                        kmip_agility_central_check(of.server, version_of(s, "next", 1, 256), "*",
                                                   WAIT * 1000, &json, &said),
                        said)) {
        return false;
    }
    const char *answers = keep_agility_string(s, json);
    if (!ensure(s, json_count(answers) == 1, "%zu programs answer", json_count(answers))) {
        return false;
    }
    const char *answer = json_member(json_first(answers), "outcome");
    const char *state = json_text(s, json_member(answer, "state"));
    const char *why = json_text(s, json_member(answer, "why"));
    const char *connections = json_member(answer, "connections");
    if (!ensure(s, strcmp(state, "checked") == 0, "the program answers %s: %s", state,
                *why != '\0' ? why : "it does not say why") ||
        !ensure(s, json_count(connections) == 1, "%zu connections answer",
                json_count(connections))) {
        return false;
    }
    const char *report = json_first(connections);
    const char *recipes = json_member(report, "recipes");
    if (!ensure(s, *recipes != '\0', "the Query of the program: %s",
                json_text(s, json_member(report, "error")))) {
        return false;
    }
    for (const char *one = json_first(recipes); one != NULL; one = json_next(one)) {
        note(s, "%s: %s (%s)", json_text(s, json_member(one, "recipe")),
             json_text(s, json_member(one, "can")), json_text(s, json_member(one, "why")));
    }
    /* What it says of each is compared with the server in the row "Policy:
     * whether the server can make its keys". */
    return ensure(s, json_count(recipes) == 3, "it answers for %zu recipes, not 3",
                  json_count(recipes));
}

void checks_policy_places(session *s)
{
    static const char *const SIGNERS[] = {"--policy", "--policy-signers", NULL};
    /* [agility-store/a-policy-kept-in-the-kms-and-its-new]
     * A policy that is kept in the KMS is read from there by its name, and so is the one that takes
     * its place: each makes the keys it says.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Register"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="OpaqueObject"/>
     *     <Attributes>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *     </Attributes>
     *     <OpaqueObject>
     *       <OpaqueDataType type="Enumeration" value="0x80000001"/>
     *       <OpaqueDataValue type="ByteString" value="(bytes)"/>
     *     </OpaqueObject>
     *   </RequestPayload> */
    ours(s, AREA_STORE, "Store: a policy kept in the KMS, and its new version",
         "an Opaque Object, found by its Name",
         "Register (Opaque Object, Name); Locate and Get; Create (as the recipe says: AES-128); "
         "Destroy; Register (the new version); Locate and Get; Create (AES-256)",
         in_the_kms, NULL);
    /* [agility-store/signed-policies-only]
     * Only policies signed by who may are taken: one that was changed without the key is refused,
     * and so is one older than the last.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="128"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
     *         <ApplicationData type="TextString"
     *             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
     *       </ApplicationSpecificInformation>
     *       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
     *     </Attributes>
     *   </RequestPayload> */
    ours(s, AREA_STORE, "Store: signed policies only",
         "a folder; one changed without the key, and an older one, are refused",
         "Create (as the signed recipe says: AES-128); Create (as its new version says: AES-256)",
         signed_only, NULL);
    /* [agility-store/the-policies-of-policy-are-signed]
     * The policies of --policy are signed with a key of --policy-signers.
     * No message here: nothing is sent. */
    check_if(s, AREA_STORE, "Store: the policies of --policy are signed",
             "with a key of --policy-signers", "nothing", SIGNERS, signed_by_the_user, NULL);
    /* [agility-central/a-policy-and-its-new-version-reach]
     * A program that takes its policies from a central server makes its keys as they say, and as
     * the new version says when the server sends it.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Create"/>
     *   <RequestPayload>
     *     <ObjectType type="Enumeration" value="SymmetricKey"/>
     *     <Attributes>
     *       <CryptographicAlgorithm type="Enumeration" value="AES"/>
     *       <CryptographicLength type="Integer" value="128"/>
     *       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
     *       <Name>
     *         <NameValue type="TextString" value="$NAME_0"/>
     *         <NameType type="Enumeration" value="UninterpretedTextString"/>
     *       </Name>
     *       <ApplicationSpecificInformation>
     *         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
     *         <ApplicationData type="TextString"
     *             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
     *       </ApplicationSpecificInformation>
     *       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
     *     </Attributes>
     *   </RequestPayload> */
    ours(s, AREA_CENTRAL, "Central: a policy and its new version reach the program",
         "a central server on this machine, which pushes the version",
         "Create (as the recipe says: AES-128); Create (as the new version says: AES-256); the "
         "central server is not the KMS",
         reaches_the_program, NULL);
    /* [agility-central/what-the-kms-of-a-program-can-make]
     * The central server asks the program what its KMS can make, and has the answer for each
     * recipe.
     * It sends, in KMIP 2.1:
     *   <Operation type="Enumeration" value="Query"/>
     *   <RequestPayload>
     *     <QueryFunction type="Enumeration" value="QueryOperations"/>
     *     <QueryFunction type="Enumeration" value="QueryObjects"/>
     *     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
     *   </RequestPayload> */
    ours(s, AREA_CENTRAL, "Central: what the KMS of a program can make",
         "asked by a central server on this machine",
         "Query, sent by the program when the central server asks it", what_the_kms_can, NULL);
}
