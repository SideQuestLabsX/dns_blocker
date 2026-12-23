#define _POSIX_C_SOURCE 200809L

#include "allowlist.h"
#include "arena.h"
#include "wire.h"

#include "dnsbuild.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int G_FAILURES;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if(!(cond))                                                        \
        {                                                                  \
            printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);         \
            G_FAILURES++;                                                  \
        }                                                                  \
    } while(0)

static bool ParseOf(const char *text, WireName *name, bool *bSubtree)
{
    char line[512];

    snprintf(line, sizeof line, "%s", text);
    return AllowlistParseLine(line, name, bSubtree);
}

static void TestParseRules(void)
{
    WireName name;
    WireName want;
    bool     bSubtree = false;

    CHECK(ParseOf("turkiye.gov.tr", &name, &bSubtree));
    CHECK(!bSubtree);
    CHECK(NameOf("turkiye.gov.tr", &want));
    CHECK(WireNameEqual(&name, &want));

    CHECK(ParseOf("  *.GOV.TR.  # trailing comment", &name, &bSubtree));
    CHECK(bSubtree);
    CHECK(NameOf("gov.tr", &want));
    CHECK(WireNameEqual(&name, &want));

    CHECK(!ParseOf("", &name, &bSubtree));
    CHECK(!ParseOf("   \t  ", &name, &bSubtree));
    CHECK(!ParseOf("# comment only", &name, &bSubtree));
    CHECK(!ParseOf("a.example.com b.example.com", &name, &bSubtree));
    CHECK(!ParseOf("*", &name, &bSubtree));
    CHECK(!ParseOf("*.", &name, &bSubtree));
    CHECK(!ParseOf("*example.com", &name, &bSubtree));
    CHECK(!ParseOf("ads-*.example.com", &name, &bSubtree));
    CHECK(!ParseOf("*.*.example.com", &name, &bSubtree));
    CHECK(!ParseOf("..", &name, &bSubtree));
}

static void Load(Allowlist *list, Arena *arena, const char *text)
{
    char path[] = "/tmp/dns_blocker_allowlist_XXXXXX";
    int  fd = mkstemp(path);

    CHECK(fd >= 0);
    CHECK(write(fd, text, strlen(text)) == (ssize_t)strlen(text));
    close(fd);

    CHECK(AllowlistLoad(list, arena, path));
    unlink(path);
}

static void TestExactAndSubtreeMatching(void)
{
    Arena     arena;
    Allowlist list;
    WireName  name;

    static const char *const FILE_TEXT =
        "# local exceptions\n"
        "exact.example.com\n"
        "*.turkiye.gov.tr   # e-Devlet and its services\n"
        "\n"
        "bad extra token\n";

    CHECK(ArenaInit(&arena, ARENA_ALLOWLIST_BYTES));
    Load(&list, &arena, FILE_TEXT);
    CHECK(list.count == 2);
    CHECK(list.rejected == 1);

    /* Exact rule matches only itself (case-insensitive) */
    CHECK(NameOf("exact.example.com", &name));
    CHECK(AllowlistContains(&list, &name));
    CHECK(NameOf("EXACT.Example.COM", &name));
    CHECK(AllowlistContains(&list, &name));
    CHECK(NameOf("sub.exact.example.com", &name));
    CHECK(!AllowlistContains(&list, &name));

    /* Subtree rule matches the apex and every child on a label boundary */
    CHECK(NameOf("turkiye.gov.tr", &name));
    CHECK(AllowlistContains(&list, &name));
    CHECK(NameOf("analitik.turkiye.gov.tr", &name));
    CHECK(AllowlistContains(&list, &name));
    CHECK(NameOf("a.b.turkiye.gov.tr", &name));
    CHECK(AllowlistContains(&list, &name));
    CHECK(NameOf("evilturkiye.gov.tr", &name));
    CHECK(!AllowlistContains(&list, &name));
    CHECK(NameOf("other.example.com", &name));
    CHECK(!AllowlistContains(&list, &name));

    ArenaRelease(&arena);
}

static void TestCapacity(void)
{
    Arena     arena;
    Allowlist list;
    char      text[16 * 1024];
    size_t    at = 0;

    for(size_t i = 0; i < CFG_ALLOWLIST_MAX + 15; i++)
    {
        int written = snprintf(text + at, sizeof text - at,
                               "host%zu.example.com\n", i);
        if(written < 0)
            break;
        at += (size_t)written;
    }

    CHECK(ArenaInit(&arena, ARENA_ALLOWLIST_BYTES));
    Load(&list, &arena, text);
    CHECK(list.count == CFG_ALLOWLIST_MAX);
    CHECK(list.rejected == 15);

    ArenaRelease(&arena);
}

static void TestMissingAndNull(void)
{
    Arena     arena;
    Allowlist list;
    WireName  name;

    CHECK(NameOf("example.com", &name));
    CHECK(!AllowlistContains(NULL, &name));

    CHECK(ArenaInit(&arena, ARENA_ALLOWLIST_BYTES));
    CHECK(AllowlistLoad(&list, &arena, "/nonexistent/allowlist"));
    CHECK(list.count == 0);
    CHECK(!AllowlistContains(&list, &name));
    ArenaRelease(&arena);

    CHECK(ArenaInit(&arena, ARENA_ALLOWLIST_BYTES));
    CHECK(AllowlistLoad(&list, &arena, NULL));
    CHECK(list.count == 0);
    ArenaRelease(&arena);
}

static void TestSliceTooSmall(void)
{
    Arena     arena;
    Allowlist list;

    CHECK(ArenaInit(&arena, 128));
    CHECK(!AllowlistLoad(&list, &arena, NULL));
    ArenaRelease(&arena);
}

int main(void)
{
    TestParseRules();
    TestExactAndSubtreeMatching();
    TestCapacity();
    TestMissingAndNull();
    TestSliceTooSmall();

    if(G_FAILURES != 0)
    {
        printf("%d check(s) failed\n", G_FAILURES);
        return 1;
    }

    printf("allowlist: all checks passed\n");
    return 0;
}
