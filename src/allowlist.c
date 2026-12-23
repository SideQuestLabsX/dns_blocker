#define _DEFAULT_SOURCE

#include "allowlist.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define ALLOWLIST_LINE_BYTES 512
#define ALLOWLIST_READ_BYTES 4096

static bool IsSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool AllowlistParseLine(char *line, WireName *name, bool *bSubtree)
{
    char *comment = strchr(line, '#');
    if(comment != NULL)
        *comment = '\0';

    char *field = line;
    while(*field != '\0' && IsSpace(*field))
        field++;

    if(*field == '\0')
        return false;

    char *end = field;
    while(*end != '\0' && !IsSpace(*end))
        end++;

    char *trail = end;
    while(*trail != '\0' && IsSpace(*trail))
        trail++;

    /* Reject extra tokens on the line so malformed rules fail visibly */
    if(*trail != '\0')
        return false;

    *end = '\0';

    bool subtree = false;
    if(field[0] == '*' && field[1] == '.')
    {
        subtree = true;
        field += 2;
    }

    if(*field == '\0' || strchr(field, '*') != NULL)
        return false;

    if(!WireEncodeName(field, name))
        return false;

    *bSubtree = subtree;
    return true;
}

static bool IsBlankOrComment(const char *line)
{
    while(*line != '\0' && IsSpace(*line))
        line++;

    return *line == '\0' || *line == '#';
}

static void AddLine(Allowlist *list, char *line)
{
    if(IsBlankOrComment(line))
        return;

    WireName name;
    bool     bSubtree = false;

    if(!AllowlistParseLine(line, &name, &bSubtree))
    {
        list->rejected++;
        return;
    }

    if(list->count == list->capacity)
    {
        list->rejected++;
        return;
    }

    AllowEntry *entry = &list->entries[list->count++];
    entry->name     = name;
    entry->bSubtree = bSubtree;
}

static void ReadFile(Allowlist *list, int fd)
{
    char    line[ALLOWLIST_LINE_BYTES];
    char    chunk[ALLOWLIST_READ_BYTES];
    size_t  at = 0;
    bool    bTooLong = false;
    ssize_t got;

    while((got = read(fd, chunk, sizeof chunk)) > 0)
    {
        for(ssize_t i = 0; i < got; i++)
        {
            if(chunk[i] != '\n')
            {
                if(at + 1 < sizeof line)
                    line[at++] = chunk[i];
                else
                    bTooLong = true;
                continue;
            }

            line[at] = '\0';
            if(bTooLong)
                list->rejected++;
            else
                AddLine(list, line);

            at = 0;
            bTooLong = false;
        }
    }

    if(at > 0)
    {
        if(bTooLong)
        {
            list->rejected++;
        }
        else
        {
            line[at] = '\0';
            AddLine(list, line);
        }
    }
}

bool AllowlistLoad(Allowlist *list, Arena *arena, const char *path)
{
    memset(list, 0, sizeof *list);

    list->entries = ARENA_ARRAY(arena, AllowEntry, CFG_ALLOWLIST_MAX);
    if(list->entries == NULL)
        return false;

    list->capacity = CFG_ALLOWLIST_MAX;

    if(path == NULL)
        return true;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if(fd < 0)
        return true;

    ReadFile(list, fd);
    close(fd);

    if(list->rejected != 0)
        fprintf(stderr, "allowlist: %s, %zu line(s) ignored\n",
                path, list->rejected);

    return true;
}

bool AllowlistContains(const Allowlist *list, const WireName *name)
{
    if(list == NULL || list->count == 0)
        return false;

    for(size_t i = 0; i < list->count; i++)
    {
        const AllowEntry *entry = &list->entries[i];

        if(entry->bSubtree)
        {
            if(WireNameInZone(name, &entry->name))
                return true;
        }
        else if(WireNameEqual(name, &entry->name))
        {
            return true;
        }
    }

    return false;
}
