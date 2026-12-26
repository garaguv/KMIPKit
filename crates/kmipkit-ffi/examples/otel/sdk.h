/* What the example has in C++ (sdk.cpp). */
#ifndef SDK_H
#define SDK_H

#ifdef __cplusplus
extern "C" {
#endif

/* Installs the SDK, with exporters that print. */
void sdk_start(void);

/* Calls `work` with a new span of the program active. */
void sdk_in_span(const char *name, void (*work)(void *user), void *user);

/* Exports the metrics now. */
void sdk_flush(void);

#ifdef __cplusplus
}
#endif

#endif
