#ifndef SPIG_WATCHER_H
#define SPIG_WATCHER_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SPIG_SCHEMA_VERSION "1.0"

int watcher_run(const wchar_t *watched_directory);

#ifdef __cplusplus
}
#endif

#endif
