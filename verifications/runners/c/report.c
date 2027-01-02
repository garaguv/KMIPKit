/*
 * Writes the results file: the claims next to what was measured, table by
 * table, and the detail of every check that did not pass.
 *
 * The document has the structure and the words of the one
 * verifications/runners/rust/src/report.rs writes, so that the two can be compared
 * line by line. Only the lines that say which program wrote it differ.
 */

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "verify.h"

/* The versions of the configurations, in their order, each once. */
static size_t versions_of(const config *configs, size_t count, uint32_t *versions)
{
    size_t found = 0;
    for (size_t i = 0; i < count; i++) {
        bool seen = false;
        for (size_t j = 0; j < found; j++) {
            seen = seen || versions[j] == configs[i].version;
        }
        if (!seen && found < VERSION_COUNT) {
            versions[found++] = configs[i].version;
        }
    }
    return found;
}

/* The mark of a table cell. */
typedef enum mark {
    MARK_YES,
    MARK_FLEXIBLE, /* every check passed, some of them only the flexible way */
    MARK_NO,
    MARK_PARTIAL,
    MARK_NOT_APPLICABLE,
    MARK_NOTHING /* no check ran, or none could: the report says why */
} mark;

static const char *mark_symbol(mark m)
{
    switch (m) {
    case MARK_YES:
        return "✅";
    case MARK_FLEXIBLE:
        return "🔧";
    case MARK_NO:
        return "❌";
    case MARK_PARTIAL:
        return "⚠️";
    case MARK_NOT_APPLICABLE:
        return "N/A";
    default:
        return "·";
    }
}

static const char *claim_symbol(claim c)
{
    switch (c) {
    case CLAIM_YES:
        return "✅";
    case CLAIM_NO:
        return "❌";
    case CLAIM_NOT_APPLICABLE:
        return "N/A";
    case CLAIM_NOT_COVERED:
        return "";
    default:
        return "—";
    }
}

/* Whether what was measured is not what the documentation says. Something
 * that works and is not documented counts: it is worth a marker. */
static bool disagrees(claim c, mark m)
{
    if (m == MARK_NOTHING || c == CLAIM_NOT_COVERED) {
        return false;
    }
    switch (c) {
    case CLAIM_YES:
        return m != MARK_YES;
    case CLAIM_NO:
        return m != MARK_NO;
    case CLAIM_NOT_APPLICABLE:
        return m != MARK_NOT_APPLICABLE;
    default:
        return !(m == MARK_NO || m == MARK_NOT_APPLICABLE);
    }
}

static bool is_uuid(const char *at)
{
    for (int n = 0; n < 36; n++) {
        if (at[n] == '\0') {
            return false;
        }
        bool hyphen = n == 8 || n == 13 || n == 18 || n == 23;
        if (hyphen ? at[n] != '-' : !isxdigit((unsigned char)at[n])) {
            return false;
        }
    }
    return true;
}

/* Replaces what changes from run to run (identifiers, the names of this
 * run's objects) so that equal outcomes compare equal and the file is
 * stable. The result is for the caller to free(). */
static char *stable(const char *source)
{
    static const char name[] = "kmipkit-interop-";
    size_t name_length = sizeof name - 1;
    text out = {0};
    text_add(&out, "");
    for (size_t i = 0; source[i] != '\0';) {
        if (is_uuid(source + i)) {
            text_add(&out, "<id>");
            i += 36;
            /* Cosmian KMS names the public key of a pair after the private
             * one. */
            if (strncmp(source + i, "_pk", 3) == 0) {
                i += 3;
            }
        } else if (strncmp(source + i, name, name_length) == 0 &&
                   isdigit((unsigned char)source[i + name_length])) {
            text_add(&out, "<name>");
            i += name_length;
            while (isalnum((unsigned char)source[i]) || source[i] == '-') {
                i++;
            }
        } else {
            text_add_bytes(&out, source + i, 1);
            i++;
        }
    }
    return out.data;
}

/* A text the server or the library wrote, as a table cell or a list line,
 * to free(): on one line, and shown as written. Markdown would take <id>
 * for an HTML tag and hide it, * for emphasis, &lt; for a character: each
 * such character is escaped with a backslash. With markdown, the text is
 * Markdown the claims file wrote (its source has links), or a text shown in
 * a code span: only | is escaped. */
static char *cell_of(const char *source, bool markdown)
{
    char *steady = markdown ? copy_text(source) : stable(source);
    text out = {0};
    text_add(&out, "");
    for (const char *c = steady; *c != '\0'; c++) {
        if (*c == '\r' || *c == '\n') {
            text_add(&out, " ");
        } else {
            if (*c == '|' || (!markdown && strchr("\\`*<>&", *c) != NULL)) {
                text_add(&out, "\\");
            }
            text_add_bytes(&out, c, 1);
        }
    }
    free(steady);
    return out.data;
}

static char *cell(const char *source)
{
    return cell_of(source, false);
}

static void add_cell(text *w, const char *source)
{
    char *shown = cell(source);
    text_add(w, shown);
    free(shown);
}

static void add_markdown_cell(text *w, const char *source)
{
    char *shown = cell_of(source, true);
    text_add(w, shown);
    free(shown);
}

/* A text the server wrote, as a code span in a table cell: on one line, |
 * escaped, and between fences of one backtick more than the longest run of
 * backticks in it, with a space inside each when it starts or ends with a
 * backtick or a space (CommonMark 6.1): no text ends the span early. */
static void add_code_span(text *w, const char *source)
{
    char *shown = cell_of(source, true);
    size_t longest = 0, run = 0, length = strlen(shown);
    for (size_t i = 0; i < length; i++) {
        run = shown[i] == '`' ? run + 1 : 0;
        if (run > longest) {
            longest = run;
        }
    }
    bool pad = length > 0 && (shown[0] == '`' || shown[0] == ' ' || shown[length - 1] == '`' ||
                              shown[length - 1] == ' ');
    for (size_t i = 0; i <= longest; i++) {
        text_add(w, "`");
    }
    text_add(w, pad ? " " : "");
    text_add(w, shown);
    text_add(w, pad ? " " : "");
    for (size_t i = 0; i <= longest; i++) {
        text_add(w, "`");
    }
    free(shown);
}

/* ---- The records of one row ------------------------------------------------- */

/* The records of one row with the same variant, in the order they ran. */
struct variant_records {
    const char *variant;
    const record **list;
    size_t count;
};

/* The records of one row, by variant in the order they ran. */
struct row_records {
    struct variant_records *variants;
    size_t count;
};

static struct row_records collect(const records *all, area a, const char *row)
{
    struct row_records found = {NULL, 0};
    for (size_t i = 0; i < all->count; i++) {
        const record *r = &all->items[i];
        if (r->area != a || strcmp(r->row, row) != 0) {
            continue;
        }
        struct variant_records *variant = NULL;
        for (size_t v = 0; v < found.count; v++) {
            if (strcmp(found.variants[v].variant, r->variant) == 0) {
                variant = &found.variants[v];
            }
        }
        if (variant == NULL) {
            found.variants = reallocate(found.variants, (found.count + 1) * sizeof *found.variants);
            variant = &found.variants[found.count++];
            variant->variant = r->variant;
            variant->list = NULL;
            variant->count = 0;
        }
        variant->list = reallocate(variant->list, (variant->count + 1) * sizeof *variant->list);
        variant->list[variant->count++] = r;
    }
    return found;
}

static void row_records_free(struct row_records *found)
{
    for (size_t v = 0; v < found->count; v++) {
        free(found->variants[v].list);
    }
    free(found->variants);
}

/* What the checks of a row say for a version, over one transport or (with
 * `any_transport`) over all. */
struct tally {
    size_t not_run;
    size_t not_there;  /* what the version does not have */
    size_t applicable; /* checks that ran */
    size_t passed;
    size_t standard;   /* passed the standard way */
};

static struct tally count_outcomes(const struct row_records *found, uint32_t version,
                                   bool any_transport, transport t)
{
    struct tally tally = {0, 0, 0, 0, 0};
    for (size_t v = 0; v < found->count; v++) {
        for (size_t i = 0; i < found->variants[v].count; i++) {
            const record *r = found->variants[v].list[i];
            if (r->config.version != version || (!any_transport && r->config.transport != t)) {
                continue;
            }
            if (!outcome_counts(&r->outcome)) {
                tally.not_run += r->outcome.kind == OUTCOME_NOT_RUN ? 1 : 0;
                tally.not_there += r->outcome.kind == OUTCOME_NOT_IN_VERSION ? 1 : 0;
                continue;
            }
            tally.applicable++;
            tally.passed += outcome_is_pass(&r->outcome) ? 1 : 0;
            tally.standard += outcome_is_standard_pass(&r->outcome) ? 1 : 0;
        }
    }
    return tally;
}

static mark mark_of(struct tally tally)
{
    if (tally.applicable == 0) {
        return tally.not_run == 0 && tally.not_there > 0 ? MARK_NOT_APPLICABLE : MARK_NOTHING;
    }
    if (tally.standard == tally.applicable) {
        return MARK_YES;
    }
    if (tally.passed == tally.applicable) {
        return MARK_FLEXIBLE;
    }
    return tally.passed == 0 ? MARK_NO : MARK_PARTIAL;
}

/* The mark for a version, and in `breakdown` (to free; NULL if they agree)
 * the marks by transport when they differ. */
static mark measured(const struct row_records *found, uint32_t version,
                     const transport *transports, size_t transport_count, char **breakdown)
{
    mark overall = mark_of(count_outcomes(found, version, true, TRANSPORT_TTLV_TLS));
    bool differ = false;
    text each = {0};
    text_add(&each, "");
    mark first = MARK_NOTHING;
    for (size_t i = 0; i < transport_count; i++) {
        mark m = mark_of(count_outcomes(found, version, false, transports[i]));
        if (i == 0) {
            first = m;
        }
        differ = differ || m != first;
        text_addf(&each, "%s%s %s", i > 0 ? ", " : "", transport_label(transports[i]),
                  mark_symbol(m));
    }
    if (differ) {
        *breakdown = each.data;
    } else {
        *breakdown = NULL;
        free(each.data);
    }
    return overall;
}

/* "3/3", or "3/3 (1 🔧)", to free. */
static char *passed_of(const struct row_records *found, uint32_t version)
{
    struct tally tally = count_outcomes(found, version, true, TRANSPORT_TTLV_TLS);
    if (tally.applicable == 0) {
        return copy_text("–");
    }
    size_t flexible = tally.passed - tally.standard;
    if (flexible == 0) {
        return format_text("%zu/%zu", tally.passed, tally.applicable);
    }
    return format_text("%zu/%zu (%zu 🔧)", tally.passed, tally.applicable, flexible);
}

/* Groups the configurations that had the same outcome: "KMIP 2.0, every
 * transport; KMIP 2.1 over TTLV/TLS". To free. */
static char *configurations(const config *some, size_t some_count, const config *all,
                            size_t all_count)
{
    if (some_count == all_count) {
        return copy_text("every configuration");
    }
    uint32_t versions[VERSION_COUNT];
    size_t version_count = versions_of(all, all_count, versions);
    text parts = {0};
    text_add(&parts, "");
    for (size_t v = 0; v < version_count; v++) {
        size_t total = 0, have = 0;
        for (size_t i = 0; i < all_count; i++) {
            total += all[i].version == versions[v] ? 1 : 0;
        }
        text transports = {0};
        text_add(&transports, "");
        for (size_t i = 0; i < some_count; i++) {
            if (some[i].version == versions[v]) {
                text_addf(&transports, "%s%s", have > 0 ? " and " : "",
                          transport_label(some[i].transport));
                have++;
            }
        }
        if (have > 0) {
            if (parts.length > 0) {
                text_add(&parts, "; ");
            }
            if (have == total) {
                text_addf(&parts, "KMIP %s, every transport", version_label(versions[v]));
            } else {
                text_addf(&parts, "KMIP %s over %s", version_label(versions[v]), transports.data);
            }
        }
        free(transports.data);
    }
    return parts.data;
}

/* The variants of one row. With `everything`, the ones that passed too. */
static void detail(text *w, const run *r, area a, const char *row, bool everything)
{
    struct row_records found = collect(r->records, a, row);
    if (found.count == 0) {
        if (everything) {
            text_addf(w, "- **%s**: nothing tried.\n", row);
        }
        row_records_free(&found);
        return;
    }
    text_addf(w, "- **%s**\n", row);
    for (size_t v = 0; v < found.count; v++) {
        const struct variant_records *variant = &found.variants[v];
        bool all_pass = true;
        for (size_t i = 0; i < variant->count; i++) {
            all_pass = all_pass && outcome_is_standard_pass(&variant->list[i]->outcome);
        }
        if (all_pass && !everything) {
            continue;
        }
        char *sent = cell(variant->list[0]->sent);
        if (all_pass) {
            text_addf(w, "    - *%s*: pass. Sent: %s.\n", variant->variant, sent);
        } else {
            text_addf(w, "    - *%s*. Sent: %s.\n", variant->variant, sent);
            /* The outcomes, grouped by equal outcome. */
            bool *done = allocate(variant->count * sizeof *done);
            config *same = allocate(variant->count * sizeof *same);
            for (size_t i = 0; i < variant->count; i++) {
                if (done[i]) {
                    continue;
                }
                char *outcome_text = stable(variant->list[i]->outcome.text);
                size_t same_count = 0;
                for (size_t j = i; j < variant->count; j++) {
                    char *other = stable(variant->list[j]->outcome.text);
                    if (!done[j] && strcmp(other, outcome_text) == 0) {
                        done[j] = true;
                        /* Two checks of a row may have the same variant. */
                        bool counted = false;
                        for (size_t k = 0; k < same_count; k++) {
                            counted = counted || config_equal(same[k], variant->list[j]->config);
                        }
                        if (!counted) {
                            same[same_count++] = variant->list[j]->config;
                        }
                    }
                    free(other);
                }
                char *where = configurations(same, same_count, r->configs, r->config_count);
                text_addf(w, "        - %s: ", where);
                add_cell(w, outcome_text);
                text_add(w, "\n");
                free(where);
                free(outcome_text);
            }
            free(done);
            free(same);
        }
        free(sent);
        if (everything) {
            strings notes = {NULL, 0};
            for (size_t i = 0; i < variant->count; i++) {
                for (size_t n = 0; n < variant->list[i]->notes.count; n++) {
                    char *steady = stable(variant->list[i]->notes.items[n]);
                    if (!strings_contain(&notes, steady)) {
                        strings_add(&notes, steady);
                    }
                    free(steady);
                }
            }
            for (size_t n = 0; n < notes.count; n++) {
                text_add(w, "        - noted: ");
                add_cell(w, notes.items[n]);
                text_add(w, "\n");
            }
            strings_free(&notes);
        }
    }
    row_records_free(&found);
}

/* Whether some check of the row did not pass the standard way. */
static bool row_fails(const records *all, area a, const char *row)
{
    for (size_t i = 0; i < all->count; i++) {
        const record *r = &all->items[i];
        if (r->area == a && strcmp(r->row, row) == 0 && r->outcome.kind != OUTCOME_NOT_RUN &&
            !outcome_is_standard_pass(&r->outcome)) {
            return true;
        }
    }
    return false;
}

/* Whether a record counts in a suite, in one configuration or in any (NULL):
 * post-quantum has those of others. */
static bool of_suite(const record *r, const suite *of, const config *only)
{
    return (only == NULL || config_equal(r->config, *only)) &&
           asks_in(of->key, table_of(r->area), r->row);
}

suite_tally tally_of(const records *all, const suite *of, const config *only)
{
    suite_tally tally = {0, 0, 0, 0};
    for (size_t i = 0; i < all->count; i++) {
        const outcome *o = &all->items[i].outcome;
        if (!of_suite(&all->items[i], of, only)) {
            continue;
        }
        if (!outcome_counts(o)) {
            tally.not_run++;
        } else if (outcome_is_pass(o)) {
            tally.pass++;
            tally.flexible += outcome_is_standard_pass(o) ? 0 : 1;
        } else {
            tally.fail++;
        }
    }
    return tally;
}

/* Whether a row counts in a suite the run was asked for. */
static bool asked_row(const table *t, const char *row)
{
    for (size_t i = 0; i < SUITE_COUNT; i++) {
        if (asks_in(SUITES[i].key, t, row)) {
            return true;
        }
    }
    return false;
}

static bool asked_table(const table *t)
{
    for (size_t i = 0; t->rows[i] != NULL; i++) {
        if (asked_row(t, t->rows[i])) {
            return true;
        }
    }
    return false;
}

/* The results of the suites, and then of each one in each configuration. */
static void add_results(text *w, const run *r)
{
    static const outcome_kind KINDS[] = {
        OUTCOME_PASS,  OUTCOME_FLEXIBLE,  OUTCOME_REFUSED,        OUTCOME_LIBRARY,
        OUTCOME_WRONG, OUTCOME_TRANSPORT, OUTCOME_NOT_IN_VERSION, OUTCOME_NOT_RUN,
    };
    text_add(w, "| Suite | Result | Pass | Flexible only | Fail | Not run |\n"
                "|---|---:|---:|---:|---:|---:|\n");
    for (size_t i = 0; i < SUITE_COUNT; i++) {
        if (!asks_suite(SUITES[i].key)) {
            continue;
        }
        suite_tally tally = tally_of(r->records, &SUITES[i], NULL);
        text_addf(w, "| `%s` | %zu of %zu%s | %zu | %zu | %zu | %zu |\n", SUITES[i].key,
                  tally.pass, tally.pass + tally.fail,
                  r->doubt && tally.fail > 0 ? MAY_BE_THEIRS : "", tally.pass - tally.flexible,
                  tally.flexible, tally.fail, tally.not_run);
    }
    for (size_t i = 0; i < SUITE_COUNT; i++) {
        if (!asks_suite(SUITES[i].key)) {
            continue;
        }
        text_addf(w,
                  "\n### `%s` in each configuration\n\n%s\n\n"
                  "| Configuration | Pass | Pass, flexible only | Server refuses | Library error | "
                  "Wrong result | Transport error | Not in this version | Not run |\n"
                  "|---|---:|---:|---:|---:|---:|---:|---:|---:|\n",
                  SUITES[i].key, SUITES[i].tries);
        for (size_t c = 0; c < r->config_count; c++) {
            char *label = config_label(r->configs[c]);
            text_addf(w, "| %s |", label);
            free(label);
            for (size_t k = 0; k < sizeof KINDS / sizeof KINDS[0]; k++) {
                size_t count = 0;
                for (size_t n = 0; n < r->records->count; n++) {
                    const record *one = &r->records->items[n];
                    count += one->outcome.kind == KINDS[k] &&
                                     of_suite(one, &SUITES[i], &r->configs[c])
                                 ? 1
                                 : 0;
                }
                text_addf(w, " %zu |", count);
            }
            text_add(w, "\n");
        }
    }
}

/* What was not run, by why. */
static void add_not_run(text *w, const records *all)
{
    static const char before[] = "not run: ";
    bool any = false;
    for (size_t i = 0; i < all->count; i++) {
        const char *why = all->items[i].outcome.text;
        bool said = all->items[i].outcome.kind != OUTCOME_NOT_RUN;
        for (size_t j = 0; j < i && !said; j++) {
            said = strcmp(all->items[j].outcome.text, why) == 0;
        }
        if (said) {
            continue;
        }
        strings rows = {NULL, 0};
        for (size_t j = i; j < all->count; j++) {
            if (strcmp(all->items[j].outcome.text, why) == 0 &&
                !strings_contain(&rows, all->items[j].row)) {
                strings_add(&rows, all->items[j].row);
            }
        }
        char *joined = strings_join(&rows, "; ");
        text_add(w, "- ");
        add_cell(w, why + strlen(before));
        text_addf(w, ": %s.\n", joined);
        free(joined);
        strings_free(&rows);
        any = true;
    }
    text_add(w, any ? "\n" : "None.\n\n");
}

/* " Claimed 2.0 | Claimed 2.1 |" */
static void add_columns(text *w, const char *name, const uint32_t *versions, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        text_addf(w, " %s %s |", name, version_label(versions[i]));
    }
}

/* The settings of a profile, as its file writes them: `mask_names: number`. */
static void add_profile(text *w, const kmip_profile *profile)
{
    text_addf(w, "the settings of the profile of %s %s (", kmip_profile_product(profile),
              kmip_profile_version(profile));
    size_t count = kmip_profile_entry_count(profile);
    if (count == 0) {
        text_add(w, "none");
    }
    for (size_t i = 0; i < count; i++) {
        const kmip_profile_entry *entry = kmip_profile_entry_at(profile, i);
        text_addf(w, "%s`%s: ", i > 0 ? ", " : "", entry->setting);
        /* The C ABI names the value as the library does ("ByName"); the file
         * writes it "by_name". */
        for (const char *c = entry->value_name; *c != '\0'; c++) {
            if (isupper((unsigned char)*c) && c != entry->value_name) {
                text_add(w, "_");
            }
            char lower = (char)tolower((unsigned char)*c);
            text_add_bytes(w, &lower, 1);
        }
        text_add(w, "`");
    }
    text_add(w, ")");
}

char *report_render(const run *r)
{
    text out = {0};
    text *w = &out;
    const records *all = r->records;
    const server_identity *server = r->server;
    uint32_t versions[VERSION_COUNT];
    size_t version_count = versions_of(r->configs, r->config_count, versions);
    transport transports[TRANSPORT_COUNT];
    size_t transport_count = 0;
    for (int t = 0; t < TRANSPORT_COUNT; t++) {
        for (size_t i = 0; i < r->config_count; i++) {
            if (r->configs[i].transport == (transport)t) {
                transports[transport_count++] = (transport)t;
                break;
            }
        }
    }

    char *title;
    if (server->name[0] == '\0') {
        title = copy_text("KMIP server");
    } else if (server->version[0] == '\0') {
        title = copy_text(server->name);
    } else {
        title = format_text("%s %s", server->name, server->version);
    }
    text_add(w, "# ");
    add_cell(w, title);
    text_add(w, ": KMIP interoperability results\n\n");
    free(title);

    char now[64] = "";
    time_t seconds = time(NULL);
    const struct tm *utc = gmtime(&seconds);
    if (utc != NULL) {
        strftime(now, sizeof now, "%Y-%m-%d %H:%M UTC", utc);
    }
    text_addf(w,
              "> **Generated file.** Written by `" VERIFY_PROGRAM "` (`verifications/" VERIFY_LANGUAGE
              "`), with "
              "KMIPKit %s, on %s. Do not edit it: run the verification again.\n\n",
              kmip_library_version(), now);
    for (size_t i = 0; i < r->settings->warnings.count; i++) {
        text_add(w, i == 0 ? "> [!WARNING]\n> " : "\n>\n> ");
        add_cell(w, r->settings->warnings.items[i]);
    }
    text_add(w, r->settings->warnings.count > 0 ? "\n\n" : "");
    for (size_t i = 0; i < r->settings->notes.count; i++) {
        add_cell(w, r->settings->notes.items[i]);
        text_add(w, "\n\n");
    }
    text_add(w, "| | |\n|---|---|\n");
    text_add(w, "| Server (from *Query*) | ");
    add_cell(w, server->name);
    text_add(w, " ");
    add_cell(w, server->version);
    text_add(w, ", vendor identification ");
    add_code_span(w, server->vendor);
    text_add(w, " |\n| KMIP versions the server offers (*Discover Versions*) | ");
    add_cell(w, server->versions);
    text_add(w, " |\n| Configurations run | ");
    for (size_t i = 0; i < r->config_count; i++) {
        char *label = config_label(r->configs[i]);
        text_addf(w, "%s%s", i > 0 ? "; " : "", label);
        free(label);
    }
    text_add(w, " |\n| Transports | ");
    for (size_t i = 0; i < transport_count; i++) {
        char *address = transport_address(transports[i]);
        text_addf(w, "%s%s (%s)", i > 0 ? "; " : "", transport_label(transports[i]), address);
        free(address);
    }
    text_add(w, " |\n");
    if (r->claims != NULL) {
        text_add(w, "| Claims compared against | ");
        add_markdown_cell(w, claims_product(r->claims));
        text_add(w, ": ");
        add_markdown_cell(w, claims_source(r->claims));
        text_add(w, " |\n");
    } else {
        text_add(w, "| Claims compared against | None: the tables show only what was measured |\n");
    }
    text_addf(w,
              "\nTo run it again (plus the options that say how to authenticate: `--ca`, `--cert`, "
              "`--key`...):\n\n"
              "```bash\n"
              VERIFY_PROGRAM " %s\n"
              "```\n\n",
              r->command);

    /* --- Summary ------------------------------------------------------------ */
    text_add(w, "## Summary\n\n");
    text_add(
        w,
        "A *check* is one thing tried in one configuration (KMIP version, transport and encoding). "
        "Its outcome is one of: **pass** (the server did it and the result was verified, with "
        "KMIPKit as it is by default: strictly what KMIP says); **pass, flexible only** (it did not "
        "pass that way, and passed with KMIPKit's options to adapt to a server turned on); "
        "**server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit "
        "could not write the request or read the response); **wrong result** (everything was "
        "exchanged, and the result is not what it must be); **not in this version** (KMIPKit says "
        "the request does not exist in that KMIP version, so nothing was sent); **transport error**; "
        "**not run** (it needs an option of the run or an operation of the server that is not "
        "there, and the report says which).\n\n"
        "Each suite has its own result, of the checks that were tried: what was not run, or is "
        "not in a version of KMIP, is no failure and is in no total. The results of the suites "
        "are not added: each says something else.\n\n");
    text_add(
        w,
        "Every check is tried **the standard way** first. If it does not pass, it is tried again, "
        "from the start, **the flexible way**: ");
    if (r->profile != NULL) {
        add_profile(w, r->profile);
    } else {
        text_add(
            w,
            "`EnumerationNames::Hexadecimal` (enumeration values "
            "written as numbers in JSON and XML, the other form the KMIP Profiles define), "
            "`MaskNames::Number` (masks written as their numbers instead of the names of their "
            "bits, the other form the Profiles define), `UnreadableAttributes::Keep` (a response "
            "is read without the attributes that are not as "
            "KMIP defines them, which are kept apart)");
        if (r->vendor != NULL) {
            text_addf(w, ", and the tags and values %s adds to KMIP declared and written by name",
                      r->vendor);
        }
    }
    text_add(
        w,
        ". Passing either way counts as "
        "compatible, and the outcome says which; a check fails only if both ways fail, and then "
        "the outcome shown is that of the flexible way, the furthest the check got, with the "
        "standard way's failure as a note (\"the standard way: ...\") when it was another.\n\n");
    add_results(w, r);
    text_add(
        w,
        "\nA check that is the evidence for two tables (for example, *Query Server Information* "
        "for the operation *Query* and for the base object *Server Information*) is counted in "
        "both, and one of `post-quantum` also in the suite it is of.\n\n");
    if (r->left_behind->count > 0) {
        char *left = strings_join(r->left_behind, ", ");
        text_addf(w, "**Objects the verification could not destroy:** %s\n\n", left);
        free(left);
    }

    text_add(w, "### How to read the tables\n\n");
    if (r->claims != NULL) {
        text_add(w,
                 "- **Claimed**: what the server's documentation says. ✅ supported, ❌ not implemented, "
                 "N/A not defined in that KMIP version, — not mentioned. An empty cell: the documentation "
                 "that was transcribed does not cover that KMIP version or that table, and nothing is "
                 "compared.\n");
    }
    text_add(
        w,
        "- **Measured**: ✅ every check of the row passed the standard way; 🔧 every check passed, "
        "some of them only the flexible way; ❌ none passed either way; ⚠️ some passed and some did "
        "not; N/A KMIPKit does not send it in that version because the standard does not define it "
        "there; · nothing was tried, or it was not run and the list at the end says why. When the "
        "transports disagree the cell lists them.\n"
        "- **Passed**: checks passed / checks run for that version, over every transport; in "
        "brackets, how many of them only the flexible way.\n");
    if (r->claims != NULL) {
        text_add(w,
                 "- **≠**: what was measured is not what is claimed (or works without being "
                 "documented). Every ≠, 🔧 and ⚠️ is explained in the detail list at the end.\n");
    } else {
        text_add(w,
                 "- **≠**: the transports disagree. Every ≠, 🔧, ❌ and ⚠️ is explained in the detail "
                 "list at the end.\n");
    }
    text_add(w, "\n");

    /* --- Tables ------------------------------------------------------------- */
    int number = 0;
    /* The rows that get a ≠, as "table index, row". */
    struct mismatch {
        size_t table;
        const char *row;
    } *mismatches = NULL;
    size_t mismatch_count = 0;
    for (size_t t = 0; t < TABLE_COUNT; t++) {
        const table *tb = &TABLES[t];
        if (!asked_table(tb)) {
            continue;
        }
        number++;
        text_addf(w, "## %d. %s\n\n", number, tb->title);
        const char *source = r->claims != NULL ? claims_source_of(r->claims, tb->area) : NULL;
        if (source != NULL) {
            text_addf(w, "Claims from: %s.\n\n", source);
        }
        text_addf(w, "| %s |", tb->heading);
        if (r->claims != NULL) {
            add_columns(w, "Claimed", versions, version_count);
        }
        add_columns(w, "Measured", versions, version_count);
        add_columns(w, "Passed", versions, version_count);
        text_add(w, " |\n|---|");
        size_t columns = version_count * (r->claims != NULL ? 3 : 2) + 1;
        for (size_t i = 0; i < columns; i++) {
            text_add(w, ":---:|");
        }
        text_add(w, "\n");
        bool any_remark = false;
        for (size_t i = 0; tb->rows[i] != NULL; i++) {
            const char *row = tb->rows[i];
            if (!asked_row(tb, row)) {
                continue;
            }
            struct row_records found = collect(all, tb->area, row);
            bool differs = false;
            text_addf(w, "| %s |", row);
            if (r->claims != NULL) {
                for (size_t v = 0; v < version_count; v++) {
                    text_addf(w, " %s |",
                              claim_symbol(claims_claim(r->claims, tb->area, row, versions[v])));
                }
            }
            for (size_t v = 0; v < version_count; v++) {
                char *breakdown = NULL;
                mark m = measured(&found, versions[v], transports, transport_count, &breakdown);
                if (r->claims != NULL
                        ? disagrees(claims_claim(r->claims, tb->area, row, versions[v]), m)
                        : breakdown != NULL) {
                    differs = true;
                }
                if (breakdown != NULL) {
                    text_addf(w, " %s (%s) |", mark_symbol(m), breakdown);
                } else {
                    text_addf(w, " %s |", mark_symbol(m));
                }
                free(breakdown);
            }
            for (size_t v = 0; v < version_count; v++) {
                char *passed = passed_of(&found, versions[v]);
                text_addf(w, " %s |", passed);
                free(passed);
            }
            text_addf(w, " %s |\n", differs ? "≠" : "");
            if (differs) {
                mismatches = reallocate(mismatches, (mismatch_count + 1) * sizeof *mismatches);
                mismatches[mismatch_count].table = t;
                mismatches[mismatch_count].row = row;
                mismatch_count++;
            }
            if (r->claims != NULL && claims_remark(r->claims, tb->area, row)[0] != '\0') {
                any_remark = true;
            }
            row_records_free(&found);
        }
        if (any_remark) {
            text_add(w, "\n");
            for (size_t i = 0; tb->rows[i] != NULL; i++) {
                const char *remark = claims_remark(r->claims, tb->area, tb->rows[i]);
                if (remark[0] != '\0' && asked_row(tb, tb->rows[i])) {
                    text_addf(w, "- **%s**: %s\n", tb->rows[i], remark);
                }
            }
        }
        text_add(w, "\n");
    }

    /* --- Detail ------------------------------------------------------------- */
    number++;
    if (r->claims != NULL) {
        text_addf(w, "## %d. Rows where measured and claimed differ\n\n", number);
    } else {
        text_addf(w, "## %d. Rows where the transports disagree\n\n", number);
    }
    if (mismatch_count == 0) {
        text_add(w, "None.\n\n");
    }
    for (size_t t = 0; t < TABLE_COUNT; t++) {
        bool titled = false;
        for (size_t m = 0; m < mismatch_count; m++) {
            if (mismatches[m].table != t) {
                continue;
            }
            if (!titled) {
                text_addf(w, "### %s\n\n", TABLES[t].title);
                titled = true;
            }
            /* A row that works against the documentation has no failure to
             * show: its passing checks are the evidence. */
            detail(w, r, TABLES[t].area, mismatches[m].row,
                   !row_fails(all, TABLES[t].area, mismatches[m].row));
        }
    }

    number++;
    text_addf(w, "## %d. Other checks that did not pass the standard way\n\n", number);
    if (r->claims != NULL) {
        text_add(w,
                 "Rows where the outcome is what the documentation says (not implemented, or not "
                 "mentioned and refused) or the documentation does not cover, for the record of what was "
                 "sent and what came back.\n\n");
    } else {
        text_add(w, "What was sent and what came back.\n\n");
    }
    for (size_t t = 0; t < TABLE_COUNT; t++) {
        bool titled = false;
        for (size_t i = 0; TABLES[t].rows[i] != NULL; i++) {
            const char *row = TABLES[t].rows[i];
            bool mismatched = false;
            for (size_t m = 0; m < mismatch_count; m++) {
                mismatched = mismatched || (mismatches[m].table == t && mismatches[m].row == row);
            }
            if (mismatched || !row_fails(all, TABLES[t].area, row)) {
                continue;
            }
            if (!titled) {
                text_addf(w, "### %s\n\n", TABLES[t].title);
                titled = true;
            }
            detail(w, r, TABLES[t].area, row, false);
        }
    }
    free(mismatches);

    number++;
    text_addf(w, "## %d. Other checks: those not run, and why\n\n", number);
    add_not_run(w, all);

    number++;
    text_addf(w,
              "## %d. Every check\n\n"
              "One line per check: what was sent and, when the check noted something, what the "
              "server answered. \"pass\" without more means every configuration passed the "
              "standard way.\n\n",
              number);
    for (size_t t = 0; t < TABLE_COUNT; t++) {
        if (!asked_table(&TABLES[t])) {
            continue;
        }
        text_addf(w, "### %s\n\n", TABLES[t].title);
        for (size_t i = 0; TABLES[t].rows[i] != NULL; i++) {
            if (asked_row(&TABLES[t], TABLES[t].rows[i])) {
                detail(w, r, TABLES[t].area, TABLES[t].rows[i], true);
            }
        }
    }

    /* Rows the checks name that no table has are a mistake in the suite. */
    bool orphans = false;
    for (size_t i = 0; i < all->count; i++) {
        bool known = false;
        for (size_t t = 0; t < TABLE_COUNT; t++) {
            known = known ||
                    (TABLES[t].area == all->items[i].area && table_has_row(&TABLES[t], all->items[i].row));
        }
        if (!known) {
            fprintf(stderr, VERIFY_PROGRAM ": a check for a row no table has: %s\n",
                    all->items[i].row);
            orphans = true;
        }
    }
    if (orphans) {
        exit(1);
    }
    return out.data;
}
