/*
 * What the server applies to every request without being asked: its
 * Constraints and its defaults. They change what a check gets, so they are
 * looked at before the first one, whatever the suites, and again at the end: a
 * run must not leave others, and whoever reads a failure must know that it may
 * be theirs. It only reads (docs/decisions/0082).
 */

#include <stdlib.h>
#include <string.h>

#include "verify.h"

const char *const SETTING_NAMES[SETTING_COUNT] = {"constraints", "defaults"};

void settings_free(settings *s)
{
    for (int i = 0; i < SETTING_COUNT; i++) {
        free(s->of[i].words);
        free(s->of[i].whole);
        s->of[i] = (found){FOUND_NO_FUNCTION, NULL, NULL};
    }
}

/* Asks in the newest version of the run that has it. */
static found look(const config *configs, size_t count, setting what)
{
    uint32_t below = UINT32_MAX;
    for (;;) {
        /* The first transport of the next version. */
        const config *newest = NULL;
        for (size_t i = 0; i < count; i++) {
            if (configs[i].version < below &&
                (newest == NULL || configs[i].version > newest->version)) {
                newest = &configs[i];
            }
        }
        if (newest == NULL) {
            return (found){FOUND_NO_FUNCTION, NULL, NULL};
        }
        below = newest->version;
        found last = {FOUND_UNREADABLE, NULL, NULL};
        for (int w = 0; w < 2 && last.kind == FOUND_UNREADABLE; w++) {
            static const way WAYS[] = {WAY_STANDARD, WAY_FLEXIBLE};
            void *client = NULL;
            char *problem = NULL;
            free(last.words);
            if (connection_open(newest->transport, newest->version, WAYS[w], NULL, &client,
                                &problem, NULL)) {
                last = connection_look(client, what);
                connection_close(client);
            } else {
                last.words = problem != NULL ? problem : copy_text("no details");
            }
        }
        if (last.kind != FOUND_NOT_IN_VERSION) {
            return last;
        }
    }
}

settings settings_look(const config *configs, size_t count)
{
    settings s;
    for (int i = 0; i < SETTING_COUNT; i++) {
        s.of[i] = look(configs, count, (setting)i);
    }
    return s;
}

/* Adds a text of format_text() to a list, and frees it. */
static void add(strings *list, char *made)
{
    strings_add(list, made);
    free(made);
}

told settings_before(const settings *s)
{
    told all = {{NULL, 0}, {NULL, 0}};
    for (int i = 0; i < SETTING_COUNT; i++) {
        const char *what = SETTING_NAMES[i];
        switch (s->of[i].kind) {
        case FOUND_NONE:
            add(&all.notes, format_text("The server says that it has no %s of its own: it was asked "
                                        "before the checks.",
                                        what));
            break;
        case FOUND_SOME:
            add(&all.warnings,
                format_text("The server has %s of its own: %s. They apply to what this program asks "
                            "too: the server may refuse a request or fill it in, so a failure may "
                            "be theirs.",
                            what, s->of[i].words));
            break;
        case FOUND_UNREADABLE:
            add(&all.warnings,
                format_text("Nobody knows whether the server has %s of its own: they could not be "
                            "read (%s). If it has, a failure may be theirs.",
                            what, s->of[i].words));
            break;
        default:
            add(&all.notes, format_text("The server has no way to say its %s: it was asked before "
                                        "the checks. If it has any, a failure may be theirs.",
                                        what));
        }
    }
    return all;
}

/* What was found, in words, to free. */
static char *in_words(const found *f)
{
    switch (f->kind) {
    case FOUND_SOME:
        return copy_text(f->words);
    case FOUND_NONE:
        return copy_text("none");
    case FOUND_UNREADABLE:
        return format_text("they could not be read (%s)", f->words);
    default:
        return copy_text("the server no longer says");
    }
}

void settings_changed(const settings *before, const settings *now, strings *warnings)
{
    for (int i = 0; i < SETTING_COUNT; i++) {
        const found *was = &before->of[i], *is = &now->of[i];
        bool known = was->kind == FOUND_NONE || was->kind == FOUND_SOME;
        bool same = was->kind == is->kind &&
                    (was->kind != FOUND_SOME || strcmp(was->whole, is->whole) == 0);
        if (!known || same) {
            continue;
        }
        char *had = in_words(was), *has = in_words(is);
        add(warnings, format_text("The %s of the server are not those of before the run. Before: "
                                  "%s. Now: %s. If nobody else changed them, put them back by hand.",
                                  SETTING_NAMES[i], had, has));
        free(had);
        free(has);
    }
}
