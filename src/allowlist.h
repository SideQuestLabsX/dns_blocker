#ifndef DNS_BLOCKER_ALLOWLIST_H
#define DNS_BLOCKER_ALLOWLIST_H

#include "arena.h"
#include "config.h"
#include "wire.h"

#include <stdbool.h>
#include <stddef.h>

/* Per-device allowlist, read once at boot into an arena slice and consulted
   only when a name hits the blocklist. Exact names match themselves; a leading
   wildcard `*.example.com` matches `example.com` and every name below it. */

typedef struct
{
    WireName name;
    bool     bSubtree;
} AllowEntry;

typedef struct
{
    AllowEntry *entries;
    size_t      count;
    size_t      capacity;
    size_t      rejected;
} Allowlist;

/* Carves CFG_ALLOWLIST_MAX entries and fills them from path. A missing file or
   NULL path is not an error: the list stays empty. Returns false only when the
   arena slice cannot hold the table. */
bool AllowlistLoad(Allowlist *list, Arena *arena, const char *path);

/* Parses one allowlist line into a wire name and subtree flag. Returns false
   for comments, blank lines or malformed entries. */
bool AllowlistParseLine(char *line, WireName *name, bool *bSubtree);

/* True when name matches an entry in the allowlist. NULL or empty returns
   false without scanning. */
bool AllowlistContains(const Allowlist *list, const WireName *name);

#endif
