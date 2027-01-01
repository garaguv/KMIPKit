/*
 * The common tests (common_cases.c) of post-quantum keys: those of the cases
 * `post_quantum_...` and `protected_...`. tests/c.rs says the environment, as
 * for common_shortcuts.c; without an OpenSSL that has these keys there is no
 * server `post-quantum`, and KMIP_TEST_POST_QUANTUM is not set.
 */

#include "cases.h"
#include "kmipkit.h"
#include "shortcuts.h"

static uint32_t number(const char *field) { return (uint32_t)strtoul(field, NULL, 10); }

static kmip_create_key_pair_response a_pair(kmip_client *client, uint32_t of, kmip_bytes seed,
                                            bool active)
{
    kmip_attributes *common = kmip_attributes_new(), *own = kmip_attributes_new(),
                    *open = kmip_attributes_new();
    kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    kmip_create_key_pair_response made = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    GOES(kmip_create_key_pair_request_set_algorithm_of(&request, common, own, open, of, &error));
    request.seed = seed;
    if (active) {
        kmip_attributes_add_active(common);
    }
    GOES(kmip_create_key_pair(client, &request, &made, &error));
    kmip_attributes_free(common);
    kmip_attributes_free(own);
    kmip_attributes_free(open);
    return made;
}

static const kmip_bytes NONE = {NULL, 0};

static kmip_item *to_sign(uint32_t of, kmip_bytes context)
{
    kmip_item *parameters = NULL;
    if (of == 88) {
        GOES(kmip_parameters_hash_ml_dsa(of, context, false, &parameters, &error));
    } else if (of < 63) {
        GOES(kmip_parameters_ml_dsa(of, context, false, &parameters, &error));
    } else {
        GOES(kmip_parameters_slh_dsa(of, context, false, &parameters, &error));
    }
    return parameters;
}

static void verifies(kmip_client *client, kmip_id key, uint32_t of, const char *text,
                     kmip_bytes signature, kmip_bytes context, uint32_t says)
{
    kmip_signature_verify_request request = KMIP_SIGNATURE_VERIFY_REQUEST_INIT;
    kmip_signature_verify_response said = KMIP_SIGNATURE_VERIFY_RESPONSE_INIT;
    kmip_item *parameters = to_sign(of, context);
    request.unique_identifier = key;
    request.cryptographic_parameters = parameters;
    request.data = (kmip_data){.data = (const uint8_t *)text, .len = strlen(text)};
    request.signature_data = signature;
    GOES(kmip_signature_verify(client, &request, &said, &error));
    CHECK(said.validity_indicator == says);
    kmip_response_free(&said);
    kmip_item_free(parameters);
}

static void signs(const row *row)
{
    static uint8_t with[FIELD], changed[1 << 16];
    kmip_client *client = on("post-quantum");
    kmip_create_key_pair_response pair = a_pair(client, number(row->field[0]), NONE, true);
    const uint32_t of = number(row->field[1]);
    const size_t with_len = unhex(row->field[2], with);
    const kmip_bytes context = {with, with_len}, other = {(const uint8_t *)"other", 5};
    kmip_sign_request request = KMIP_SIGN_REQUEST_INIT;
    kmip_sign_response made = KMIP_SIGN_RESPONSE_INIT;
    kmip_item *parameters = to_sign(of, context);
    request.unique_identifier = pair.private_key_unique_identifier;
    request.cryptographic_parameters = parameters;
    request.data = (kmip_data){.data = (const uint8_t *)"a text", .len = 6};
    GOES(kmip_sign(client, &request, &made, &error));
    CHECK(made.signature_data.len > 0 && made.signature_data.len <= sizeof changed);
    if (made.signature_data.len > 0 && made.signature_data.len <= sizeof changed) {
        memcpy(changed, made.signature_data.data, made.signature_data.len);
        changed[0] ^= 1;
        const kmip_id key = pair.public_key_unique_identifier;
        const kmip_bytes wrong = {changed, made.signature_data.len};
        const uint32_t invalid = KMIP_VALIDITY_INDICATOR_INVALID;
        verifies(client, key, of, "a text", made.signature_data, context,
                 KMIP_VALIDITY_INDICATOR_VALID);
        verifies(client, key, of, "a test", made.signature_data, context, invalid);
        verifies(client, key, of, "a text", wrong, context, invalid);
        verifies(client, key, of, "a text", made.signature_data, other, invalid);
    }
    kmip_response_free(&made);
    kmip_item_free(parameters);
    kmip_response_free(&pair);
    kmip_client_free(client);
}

/* The bytes of a key, in the format asked for, if there is one. */
static kmip_buffer key_in(kmip_client *client, kmip_id id, uint32_t format)
{
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    kmip_buffer bytes = KMIP_BUFFER_INIT;
    request.unique_identifier = id;
    request.key_format_type = format;
    GOES(kmip_get(client, &request, &got, &error));
    GOES(kmip_object_key_bytes(got.object, KMIP_VERSION_3_0, &bytes, &error));
    kmip_response_free(&got);
    return bytes;
}

static bool same(kmip_buffer one, kmip_buffer other)
{
    return one.len > 0 && one.len == other.len && memcmp(one.data, other.data, one.len) == 0;
}

static kmip_attributes *to_derive(void)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY);
    kmip_attributes_add_active(attributes);
    return attributes;
}

static kmip_buffer derived(kmip_client *client, kmip_id secret)
{
    kmip_derive_key_request request = KMIP_DERIVE_KEY_REQUEST_INIT;
    kmip_derive_key_response made = KMIP_DERIVE_KEY_RESPONSE_INIT;
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_item *parameters = NULL;
    GOES(kmip_derive_key_request_set_aes_hkdf(&request, attributes, &parameters, &secret, 256,
                                              KMIP_KEY_PURPOSE_ENCRYPT, NULL, 0,
                                              (const uint8_t *)"for two", 7, 0, &error));
    kmip_attributes_add_active(attributes);
    GOES(kmip_derive_key(client, &request, &made, &error));
    kmip_buffer key = key_in(client, made.unique_identifier, 0);
    kmip_response_free(&made);
    kmip_item_free(parameters);
    kmip_attributes_free(attributes);
    return key;
}

/* The key derived from what `data` opens; an empty one if the server refuses it. */
static kmip_buffer opened(kmip_client *client, kmip_id key, kmip_bytes data)
{
    kmip_decapsulate_request request = KMIP_DECAPSULATE_REQUEST_INIT;
    kmip_decapsulate_response made = KMIP_DECAPSULATE_RESPONSE_INIT;
    kmip_attributes *attributes = to_derive();
    kmip_buffer found = KMIP_BUFFER_INIT;
    kmip_error *error = NULL;
    request.unique_identifier = key;
    request.data = data;
    request.attributes = attributes;
    const kmip_status status = kmip_decapsulate(client, &request, &made, &error);
    if (status == KMIP_STATUS_OK) {
        found = derived(client, made.unique_identifier);
    }
    CHECK(status == KMIP_STATUS_OK || status == KMIP_STATUS_SERVER);
    kmip_error_free(error);
    kmip_response_free(&made);
    kmip_attributes_free(attributes);
    return found;
}

static void for_two(const row *row)
{
    if (strcmp(row->field[2], "not_in_fips") == 0 && kmip_copy_fips_state(NULL, NULL, NULL, NULL)) {
        return;
    }
    static uint8_t changed[4096];
    kmip_client *client = on("post-quantum");
    kmip_create_key_pair_response pair = a_pair(client, number(row->field[0]), NONE, true);
    kmip_encapsulate_request request = KMIP_ENCAPSULATE_REQUEST_INIT;
    kmip_encapsulate_response made = KMIP_ENCAPSULATE_RESPONSE_INIT;
    kmip_attributes *attributes = to_derive();
    request.unique_identifier = pair.public_key_unique_identifier;
    request.attributes = attributes;
    GOES(kmip_encapsulate(client, &request, &made, &error));
    CHECK(made.data.len == number(row->field[1]));
    if (made.data.len > 0 && made.data.len <= sizeof changed) {
        memcpy(changed, made.data.data, made.data.len);
        changed[0] ^= 1;
        const kmip_id key = pair.private_key_unique_identifier;
        kmip_buffer ours = derived(client, made.unique_identifier);
        kmip_buffer theirs = opened(client, key, made.data);
        kmip_buffer other = opened(client, key, (kmip_bytes){changed, made.data.len});
        CHECK(same(ours, theirs));
        CHECK(!same(ours, other));
        kmip_buffer_free(&ours);
        kmip_buffer_free(&theirs);
        kmip_buffer_free(&other);
    }
    kmip_response_free(&made);
    kmip_attributes_free(attributes);
    kmip_response_free(&pair);
    kmip_client_free(client);
}

/* The seed of a key; an empty one if the server gives none. */
static kmip_buffer seed_of(kmip_client *client, kmip_id key)
{
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    kmip_buffer seed = KMIP_BUFFER_INIT;
    GOES(kmip_get_request_set_private_key_seed(&request, &key, &error));
    GOES(kmip_get(client, &request, &got, &error));
    GOES(kmip_object_private_key_seed(got.object, &seed, &error));
    kmip_response_free(&got);
    return seed;
}

static void by_its_seed(const row *row)
{
    static uint8_t digits[FIELD], end[FIELD];
    const uint32_t of = number(row->field[0]), usage = number(row->field[2]);
    const size_t len = unhex(row->field[1], digits), end_len = unhex(row->field[3], end);
    kmip_client *client = on("post-quantum");
    kmip_create_key_pair_response pair = a_pair(client, of, (kmip_bytes){digits, len}, true);
    kmip_buffer file = key_in(client, pair.public_key_unique_identifier, KMIP_KEY_FORMAT_TYPE_X_509);
    CHECK(file.len > end_len && memcmp(file.data + file.len - end_len, end, end_len) == 0);
    kmip_buffer_free(&file);

    kmip_attributes *attributes = kmip_attributes_new(), *others = kmip_attributes_new();
    kmip_item *object = NULL, *again = NULL;
    kmip_register_request registers = KMIP_REGISTER_REQUEST_INIT;
    kmip_register_response registered = KMIP_REGISTER_RESPONSE_INIT;
    GOES(kmip_register_request_set_private_key_seed(&registers, attributes, &object, of, digits, len,
                                                    usage, &error));
    kmip_attributes_add_active(attributes);
    GOES(kmip_register(client, &registers, &registered, &error));
    kmip_import_request imports = KMIP_IMPORT_REQUEST_INIT;
    kmip_import_response imported = KMIP_IMPORT_RESPONSE_INIT;
    const kmip_id name = {.text = "seeded"};
    GOES(kmip_import_request_set_private_key_seed(&imports, others, &again, &name, of, digits, len,
                                                  usage, &error));
    kmip_attributes_add_active(others);
    GOES(kmip_import(client, &imports, &imported, &error));
    const kmip_id keys[] = {pair.private_key_unique_identifier, registered.unique_identifier,
                            imported.unique_identifier};
    for (int n = 0; n < 3; n++) {
        kmip_buffer seed = seed_of(client, keys[n]);
        CHECK(seed.len == len && memcmp(seed.data, digits, len) == 0);
        kmip_buffer_free(&seed);
    }
    kmip_response_free(&imported);
    kmip_response_free(&registered);
    kmip_item_free(object);
    kmip_item_free(again);
    kmip_attributes_free(attributes);
    kmip_attributes_free(others);
    kmip_response_free(&pair);
    kmip_client_free(client);
}

static void slh_dsa_by_its_seed(void)
{
    uint8_t digits[48];
    for (uint8_t at = 0; at < sizeof digits; at++) {
        digits[at] = at;
    }
    const kmip_bytes given = {digits, sizeof digits};
    const uint32_t of = KMIP_CRYPTOGRAPHIC_ALGORITHM_SLH_DSA_SHA2_128F;
    kmip_client *client = on("post-quantum");
    kmip_create_key_pair_response one = a_pair(client, of, given, false),
                                  other = a_pair(client, of, given, false);
    kmip_buffer first = key_in(client, one.public_key_unique_identifier, 0),
                second = key_in(client, other.public_key_unique_identifier, 0),
                seed = seed_of(client, one.private_key_unique_identifier);
    CHECK(same(first, second));
    CHECK(seed.data == NULL && seed.len == 0);
    kmip_buffer_free(&first);
    kmip_buffer_free(&second);
    kmip_buffer_free(&seed);
    kmip_response_free(&one);
    kmip_response_free(&other);
    kmip_client_free(client);
}

/* A pair from a seed that is refused. */
static void no_pair(kmip_client *client, uint32_t of, kmip_bytes seed, const char *words)
{
    kmip_attributes *common = kmip_attributes_new();
    kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    kmip_create_key_pair_response made = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    kmip_attributes_add_enumeration(common, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, of);
    request.common_attributes = common;
    request.seed = seed;
    REFUSED(kmip_create_key_pair(client, &request, &made, &error), KMIP_STATUS_INVALID_REQUEST,
            words);
    kmip_response_free(&made);
    kmip_attributes_free(common);
}

static void is_refused(const row *row)
{
    uint8_t digits[128];
    memset(digits, 171, sizeof digits);
    const uint32_t of = number(row->field[1]), usage = number(row->field[3]);
    const size_t len = number(row->field[2]);
    if (strcmp(row->field[0], "key") != 0) {
        kmip_client *client = on("3.0");
        no_pair(client, of, (kmip_bytes){digits, len}, row->field[4]);
        kmip_client_free(client);
    }
    if (strcmp(row->field[0], "pair") != 0) {
        kmip_attributes *attributes = kmip_attributes_new();
        kmip_item *object = NULL;
        kmip_register_request registers = KMIP_REGISTER_REQUEST_INIT;
        kmip_import_request imports = KMIP_IMPORT_REQUEST_INIT;
        const kmip_id name = {.text = "a"};
        REFUSED(kmip_register_request_set_private_key_seed(&registers, attributes, &object, of,
                                                           digits, len, usage, &error),
                KMIP_STATUS_INVALID_REQUEST, row->field[4]);
        REFUSED(kmip_import_request_set_private_key_seed(&imports, attributes, &object, &name, of,
                                                         digits, len, usage, &error),
                KMIP_STATUS_INVALID_REQUEST, row->field[4]);
        CHECK(object == NULL && kmip_attributes_count(attributes) == 0);
        kmip_attributes_free(attributes);
    }
}

static void common_post_quantum_seed_refused(void)
{
    uint8_t digits[32];
    memset(digits, 171, sizeof digits);
    rows("post_quantum_seed_refused", is_refused);
    kmip_client *client = on("plain");
    const uint32_t of = KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_65;
    const uint32_t usage = KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN;
    no_pair(client, of, (kmip_bytes){digits, sizeof digits}, "KMIP 2.1");
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_item *object = NULL;
    const kmip_id name = {.text = "a"};
    kmip_register_request registers = KMIP_REGISTER_REQUEST_INIT;
    kmip_register_response registered = KMIP_REGISTER_RESPONSE_INIT;
    GOES(kmip_register_request_set_private_key_seed(&registers, attributes, &object, of, digits,
                                                    sizeof digits, usage, &error));
    REFUSED(kmip_register(client, &registers, &registered, &error), KMIP_STATUS_INVALID_REQUEST,
            "KMIP 2.1");
    kmip_item_free(object);
    kmip_attributes_free(attributes);
    attributes = kmip_attributes_new();
    object = NULL;
    kmip_import_request imports = KMIP_IMPORT_REQUEST_INIT;
    kmip_import_response imported = KMIP_IMPORT_RESPONSE_INIT;
    GOES(kmip_import_request_set_private_key_seed(&imports, attributes, &object, &name, of, digits,
                                                  sizeof digits, usage, &error));
    REFUSED(kmip_import(client, &imports, &imported, &error), KMIP_STATUS_INVALID_REQUEST,
            "KMIP 2.1");
    kmip_item_free(object);
    kmip_attributes_free(attributes);
    kmip_get_request asks = KMIP_GET_REQUEST_INIT;
    kmip_get_response given = KMIP_GET_RESPONSE_INIT;
    asks.unique_identifier = name;
    asks.key_format_type = KMIP_KEY_FORMAT_TYPE_SEED_PRIVATE_KEY;
    REFUSED(kmip_get(client, &asks, &given, &error), KMIP_STATUS_INVALID_REQUEST,
            "KMIP 2.1");
    kmip_client_free(client);

    client = on("3.0,short-seed");
    attributes = kmip_attributes_new();
    object = NULL;
    GOES(kmip_register_request_set_private_key_seed(&registers, attributes, &object, of, digits,
                                                    sizeof digits, usage, &error));
    GOES(kmip_register(client, &registers, &registered, &error));
    asks.unique_identifier = registered.unique_identifier;
    GOES(kmip_get(client, &asks, &given, &error));
    kmip_buffer seed = KMIP_BUFFER_INIT;
    REFUSED(kmip_object_private_key_seed(given.object, &seed, &error), KMIP_STATUS_INVALID_RESPONSE,
            "has 32 bytes");
    CHECK(seed.data == NULL);
    kmip_response_free(&given);
    kmip_response_free(&registered);
    kmip_item_free(object);
    kmip_attributes_free(attributes);
    kmip_client_free(client);
}

static void has_algorithm(kmip_client *client, kmip_id id, uint32_t of)
{
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    kmip_get_attributes_response says = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    request.unique_identifier = id;
    GOES(kmip_get_attributes(client, &request, &says, &error));
    uint32_t own = 0;
    CHECK(kmip_item_get_enumeration(
              kmip_attributes_get(says.attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM), &own) &&
          own == of);
    kmip_response_free(&says);
}

static void in_a_file(const row *row)
{
    const uint32_t of = number(row->field[0]);
    kmip_client *client = on("post-quantum");
    kmip_create_key_pair_response pair = a_pair(client, of, NONE, false);
    const kmip_id public_key = pair.public_key_unique_identifier;
    kmip_buffer whole = key_in(client, public_key, KMIP_KEY_FORMAT_TYPE_X_509),
                secret = key_in(client, pair.private_key_unique_identifier,
                                KMIP_KEY_FORMAT_TYPE_PKCS_8),
                file = KMIP_BUFFER_INIT;
    kmip_get_request gets = KMIP_GET_REQUEST_INIT;
    kmip_get_response raw = KMIP_GET_RESPONSE_INIT;
    gets.unique_identifier = public_key;
    gets.key_format_type = KMIP_KEY_FORMAT_TYPE_RAW;
    GOES(kmip_get(client, &gets, &raw, &error));
    GOES(kmip_item_to_pem(raw.object, &file, &error));
    static const char start[] = "-----BEGIN PUBLIC KEY-----\n";
    CHECK(file.len > sizeof start && memcmp(file.data, start, sizeof start - 1) == 0);
    kmip_response_free(&raw);

    for (int own = 0; own < 2; own++) {
        kmip_attributes *attributes = kmip_attributes_new();
        kmip_item *object = NULL;
        kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
        kmip_register_response made = KMIP_REGISTER_RESPONSE_INIT;
        if (own) {
            GOES(kmip_register_request_set_private_key(&request, attributes, &object, secret.data,
                                                       secret.len, number(row->field[2]), NULL,
                                                       &error));
        } else {
            GOES(kmip_register_request_set_public_key(&request, attributes, &object, file.data,
                                                      file.len, number(row->field[1]), &error));
        }
        GOES(kmip_register(client, &request, &made, &error));
        has_algorithm(client, made.unique_identifier, of);
        if (!own) {
            kmip_buffer stored =
                key_in(client, made.unique_identifier, KMIP_KEY_FORMAT_TYPE_X_509);
            CHECK(same(stored, whole));
            kmip_buffer_free(&stored);
        }
        kmip_response_free(&made);
        kmip_item_free(object);
        kmip_attributes_free(attributes);
    }
    kmip_buffer_free(&whole);
    kmip_buffer_free(&secret);
    kmip_buffer_free(&file);
    kmip_response_free(&pair);
    kmip_client_free(client);
}

/* Creates a key that has to protect for `years` at `level`, and checks what the server keeps:
 * nothing, if `seconds` is 0. */
static void keeps(const char *words, int32_t years, uint32_t level, uint32_t seconds)
{
    const bool another = strcmp(words, "another-type") == 0;
    kmip_client *client = on(words);
    /* What cannot be read is told, and is no error. */
    kmip_settings settings = KMIP_SETTINGS_INIT;
    settings.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
    GOES(kmip_client_set_settings(client, &settings, &error));
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_create_response made = KMIP_CREATE_RESPONSE_INIT;
    GOES(kmip_create_request_set_aes_key(&request, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT,
                                             &error));
    kmip_attributes_add_active(attributes);
    GOES(kmip_attributes_add_protection(attributes, years, level, &error));
    if (strcmp(words, "refuses-protection") == 0) {
        REFUSED(kmip_create(client, &request, &made, &error), KMIP_STATUS_SERVER, "not so safe");
    } else {
        GOES(kmip_create(client, &request, &made, &error));
        kmip_get_attributes_request asks = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
        kmip_get_attributes_response says = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
        asks.unique_identifier = made.unique_identifier;
        GOES(kmip_get_attributes(client, &asks, &says, &error));
        uint32_t period = 0, of = 0;
        bool safe = false;
        const kmip_attributes *kept = says.attributes;
        const bool timed =
            kmip_item_get_interval(kmip_attributes_get(kept, KMIP_TAG_PROTECTION_PERIOD), &period);
        CHECK(says.unread_attributes.count == (another ? 1 : 0));
        CHECK(!another || (!timed && kmip_item_tag(says.unread_attributes.items[0]) ==
                                         KMIP_TAG_PROTECTION_PERIOD));
        const bool all =
            timed != another &&
            kmip_item_get_enumeration(kmip_attributes_get(kept, KMIP_TAG_PROTECTION_LEVEL), &of) &&
            kmip_item_get_boolean(kmip_attributes_get(kept, KMIP_TAG_QUANTUM_SAFE), &safe);
        CHECK(all == (seconds != 0));
        CHECK(seconds == 0 || ((another || period == seconds) && of == level && safe));
        kmip_response_free(&says);
    }
    kmip_response_free(&made);
    kmip_attributes_free(attributes);
    kmip_client_free(client);
}

static void for_years(const row *row)
{
    if (strcmp(row->field[0], "for") == 0) {
        keeps("plain", atoi(row->field[1]), number(row->field[2]), number(row->field[3]));
        return;
    }
    kmip_attributes *attributes = kmip_attributes_new();
    char words[64];
    const int32_t years = atoi(row->field[1]);
    snprintf(words, sizeof words, "1 to 136 years, and not for %d", years);
    REFUSED(kmip_attributes_add_protection(attributes, years,
                                           KMIP_PROTECTION_LEVEL_HIGH, &error),
            KMIP_STATUS_INVALID_REQUEST, words);
    CHECK(kmip_attributes_count(attributes) == 0);
    kmip_attributes_free(attributes);
}

static void common_protected_for_years(void)
{
    rows("protected_for_years", for_years);
    keeps("drops-protection", 13, KMIP_PROTECTION_LEVEL_HIGH, 0);
    keeps("another-type", 13, KMIP_PROTECTION_LEVEL_HIGH, 13 * 31557600);
    keeps("refuses-protection", 13, KMIP_PROTECTION_LEVEL_HIGH, 0);
    kmip_client *client = on("plain");
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_create_response made = KMIP_CREATE_RESPONSE_INIT;
    GOES(kmip_create_request_set_aes_key(&request, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT,
                                             &error));
    kmip_attributes_add_integer(attributes, KMIP_TAG_NIST_SECURITY_CATEGORY, 5);
    REFUSED(kmip_create(client, &request, &made, &error), KMIP_STATUS_INVALID_REQUEST, "KMIP 2.1");
    kmip_response_free(&made);
    kmip_attributes_free(attributes);
    kmip_client_free(client);
}

static void common_post_quantum_signatures(void) { rows("post_quantum_signatures", signs); }

static void common_post_quantum_secret_for_two(void)
{
    rows("post_quantum_secret_for_two", for_two);
}

static void common_post_quantum_key_by_its_seed(void)
{
    rows("post_quantum_key_by_its_seed", by_its_seed);
    slh_dsa_by_its_seed();
}

static void common_post_quantum_key_in_a_file(void)
{
    rows("post_quantum_key_in_a_file", in_a_file);
}

int main(void)
{
    if (getenv("KMIP_TEST_POST_QUANTUM") != NULL) {
        common_post_quantum_signatures();
        common_post_quantum_secret_for_two();
        common_post_quantum_key_by_its_seed();
        common_post_quantum_key_in_a_file();
    }
    common_post_quantum_seed_refused();
    common_protected_for_years();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
