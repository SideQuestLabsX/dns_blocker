#define _GNU_SOURCE

#include "allowlist.h"
#include "arena.h"
#include "blocklist.h"
#include "cache.h"
#include "msg.h"
#include "server.h"
#include "upstream.h"
#include "wire.h"

#include "dnsbuild.h"
#include "trieimage.h"

#include "config.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int G_FAILURES;

/* The daemon under test writes its query log to stdout, so the harness keeps
   its own copy of the real one. Without this a FAIL line is buried in traffic. */
static FILE *G_OUT;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if(!(cond))                                                        \
        {                                                                  \
            fprintf(G_OUT, "FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);         \
            G_FAILURES++;                                                  \
        }                                                                  \
    } while(0)

#define SERVER_PORT    15353
#define UPSTREAM_PORT  15354
#define UPSTREAM_PORT2 15355

static const uint8_t G_PTR_PREFIX[4] = { 192, 168, 1, 0 };

/* A stand-in resolver. It echoes the question and answers with one A record,
   keeping whatever transaction ID the daemon chose, which is what lets the
   test prove the daemon rewrites it before replying to the client. */
typedef struct
{
    int         fd;
    uint32_t    answerTtl;
    int         padding;
    bool        bSilent;
    bool        bCompressOwner;
    const char *silentName;
    /* Answered over UDP with TC set, so the daemon has to come back over TCP */
    const char *truncateName;
    int         delayMs;
    int         tcpFd;
    /* 0 sends the real length. Anything else is written instead */
    int         tcpLength;
    int         tcpDelayMs;
    bool        bTcpSilent;
    volatile bool bStop;
    volatile int  served;
    volatile int  tcpServed;
} FakeUpstream;

/* The answer has to be owned by the name that was asked, or the daemon's
   bailiwick check rejects it, which is exactly what that check is for. */
static void PutAnswerFor(Builder *b, const WireQuestion *question, uint32_t ttl,
                         bool bCompressOwner)
{
    if(bCompressOwner)
        PutU16(b, 0xC00Cu);
    else
        PutBytes(b, question->name.wire, question->name.len);
    PutU16(b, WIRE_TYPE_A);
    PutU16(b, WIRE_CLASS_IN);
    PutU32(b, ttl);
    PutU16(b, 4);
    PutU8(b, 93);
    PutU8(b, 184);
    PutU8(b, 216);
    PutU8(b, 34);
}

static void *FakeUpstreamMain(void *arg)
{
    FakeUpstream *fake = arg;

    while(!fake->bStop)
    {
        uint8_t                 query[4096];
        uint8_t                 reply[8192];
        struct sockaddr_storage from;
        socklen_t               fromLen = sizeof from;

        ssize_t got = recvfrom(fake->fd, query, sizeof query, 0,
                               (struct sockaddr *)&from, &fromLen);
        if(got < (ssize_t)WIRE_HEADER_BYTES)
            continue;

        if(fake->bSilent)
        {
            fake->served++;
            continue;
        }

        Reader       reader;
        WireHeader   header;
        WireQuestion question;

        ReaderInit(&reader, query, (size_t)got);
        if(!WireParseHeader(&reader, &header)
           || !WireParseQuestion(&reader, &question))
            continue;

        /* One name the resolver never answers, so a test can hold a query open
           while other clients keep being served. */
        if(fake->silentName != NULL)
        {
            WireName quiet;
            if(NameOf(fake->silentName, &quiet)
               && WireNameEqual(&question.name, &quiet))
            {
                fake->served++;
                continue;
            }
        }

        if(fake->delayMs > 0)
        {
            struct timespec nap = {
                .tv_sec  = fake->delayMs / 1000,
                .tv_nsec = (long)(fake->delayMs % 1000) * 1000000L
            };
            nanosleep(&nap, NULL);
        }

        if(fake->truncateName != NULL)
        {
            WireName big;
            if(NameOf(fake->truncateName, &big)
               && WireNameEqual(&question.name, &big))
            {
                Builder t = { reply, sizeof reply, 0 };
                PutHeader(&t, header.id, 0x8380u, 1, 0, 0, 0);
                PutBytes(&t, query + WIRE_HEADER_BYTES,
                         reader.pos - WIRE_HEADER_BYTES);
                sendto(fake->fd, reply, t.len, 0, (struct sockaddr *)&from,
                       fromLen);
                fake->served++;
                continue;
            }
        }

        Builder b = { reply, sizeof reply, 0 };
        PutHeader(&b, header.id, 0x8180u, 1, 1, 0, 0);
        PutBytes(&b, query + WIRE_HEADER_BYTES,
                 reader.pos - WIRE_HEADER_BYTES);
        PutAnswerFor(&b, &question, fake->answerTtl, fake->bCompressOwner);

        /* Optional filler so the reply crosses the 512-byte UDP limit. */
        for(int i = 0; i < fake->padding; i++)
            PutAnswerFor(&b, &question, fake->answerTtl,
                         fake->bCompressOwner);

        if(fake->padding > 0)
        {
            reply[6] = (uint8_t)((1 + fake->padding) >> 8);
            reply[7] = (uint8_t)(1 + fake->padding);
        }

        sendto(fake->fd, reply, b.len, 0, (struct sockaddr *)&from, fromLen);
        fake->served++;
    }

    return NULL;
}

/* The same resolver reachable over TCP, which is where a truncated answer
   sends the daemon. One connection an exchange, as DNS over TCP allows. */
static void *FakeTcpMain(void *arg)
{
    FakeUpstream *fake = arg;

    while(!fake->bStop)
    {
        uint8_t query[4096];
        uint8_t reply[8192];

        int conn = accept(fake->tcpFd, NULL, NULL);
        if(conn < 0)
            continue;

        if(fake->bStop)
        {
            close(conn);
            break;
        }

        ssize_t got = recv(conn, query, sizeof query, 0);
        if(got < (ssize_t)(2 + WIRE_HEADER_BYTES))
        {
            close(conn);
            continue;
        }

        if(fake->bTcpSilent)
        {
            fake->tcpServed++;
            /* Held open and silent, so the daemon sees a live peer that never
               answers rather than a refused connection */
            while(!fake->bStop)
            {
                struct timespec nap = { .tv_sec = 0, .tv_nsec = 20000000L };
                nanosleep(&nap, NULL);
            }
            close(conn);
            continue;
        }

        if(fake->tcpDelayMs > 0)
        {
            struct timespec nap = {
                .tv_sec  = fake->tcpDelayMs / 1000,
                .tv_nsec = (long)(fake->tcpDelayMs % 1000) * 1000000L
            };
            nanosleep(&nap, NULL);
        }

        Reader       reader;
        WireHeader   header;
        WireQuestion question;

        ReaderInit(&reader, query + 2, (size_t)got - 2);
        if(!WireParseHeader(&reader, &header)
           || !WireParseQuestion(&reader, &question))
        {
            close(conn);
            continue;
        }

        Builder b = { reply + 2, sizeof reply - 2, 0 };
        PutHeader(&b, header.id, 0x8180u, 1, 1, 0, 0);
        PutBytes(&b, query + 2 + WIRE_HEADER_BYTES,
                 reader.pos - WIRE_HEADER_BYTES);
        PutAnswerFor(&b, &question, fake->answerTtl, false);

        size_t declared = (fake->tcpLength != 0) ? (size_t)fake->tcpLength
                                                 : b.len;
        reply[0] = (uint8_t)(declared >> 8);
        reply[1] = (uint8_t)declared;

        send(conn, reply, b.len + 2, 0);
        close(conn);
        fake->tcpServed++;
    }

    return NULL;
}

static int OpenLoopbackTcp(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    int one = 1;

    memset(&addr, 0, sizeof addr);
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if(fd < 0)
        return -1;

    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if(bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0
       || listen(fd, 4) != 0)
    {
        close(fd);
        return -1;
    }

    return fd;
}

static int OpenLoopbackUdp(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr;

    memset(&addr, 0, sizeof addr);
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if(fd >= 0 && bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0)
    {
        close(fd);
        return -1;
    }

    return fd;
}

static int ConnectLoopback(uint16_t port, int type)
{
    int fd = socket(AF_INET, type, 0);
    struct sockaddr_in addr;

    memset(&addr, 0, sizeof addr);
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if(fd >= 0 && connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0)
    {
        close(fd);
        return -1;
    }

    return fd;
}

/* A trie holding one name, so the server fixture can exercise the blocked
   path. Built by hand in the on-disk layout, the same as blocklist_test. */
static uint8_t *G_TRIE;

/* blocked.example.com, built with the encoder the generator uses */
static void TrieBuild(Blocklist *list)
{
    static const char *const names[] = { "blocked.example.com" };

    TrieImage build;
    size_t    size = 0;

    TrieImageInit(&build, CFG_MAX_NAME_BYTES);

    char *reversed = TrieReverse(names[0]);
    if(!TrieImageAdd(&build, reversed, ""))
        return;

    free(G_TRIE);
    G_TRIE = TrieImageFinish(&build, &size);
    TrieImageRelease(&build);
    free(reversed);

    memset(list, 0, sizeof *list);
    list->base   = G_TRIE;
    list->size   = size;
    list->source = BlocklistSource_Mapped;
    BlocklistParseHeader(list, list->base, list->size);
}

typedef struct
{
    Arena        arena;
    Arena        connArena;
    Arena        txArena;
    Arena        hostsArena;
    Arena        allowlistArena;
    Cache        cache;
    Blocklist    blocklist;
    Allowlist    allowlist;
    HostMap      hosts;
    UpstreamPool upstreams;
    UpstreamPool ptrRouter;
    Server       server;
    FakeUpstream fake;
    pthread_t    thread;
    bool         bThread;
    bool         bArenaReady;
    bool         bServerReady;

    /* Only the failover test needs a second resolver, and only then is it in
       the pool. */
    FakeUpstream fake2;
    pthread_t    thread2;
    bool         bThread2;

    pthread_t    tcpThread;
    bool         bTcpThread;
} Fixture;

static void FixtureDown(Fixture *fix);

static bool FixtureStart(Fixture *fix, uint32_t ttl, int padding, bool bSilent,
                         bool bPtrRoute, bool bCompressOwner)
{
    memset(fix, 0, sizeof *fix);
    fix->fake.fd     = -1;
    fix->fake.tcpFd  = -1;
    fix->fake2.fd    = -1;
    fix->fake2.tcpFd = -1;

    fix->fake.fd        = OpenLoopbackUdp(UPSTREAM_PORT);
    fix->fake.answerTtl      = ttl;
    fix->fake.padding        = padding;
    fix->fake.bSilent        = bSilent;
    fix->fake.bCompressOwner = bCompressOwner;

    if(fix->fake.fd < 0)
        goto fail;

    if(pthread_create(&fix->thread, NULL, FakeUpstreamMain, &fix->fake) != 0)
        goto fail;
    fix->bThread = true;

    UpstreamPoolInit(&fix->upstreams, ServerNowMilliseconds());

    if(bPtrRoute)
        UpstreamPoolInit(&fix->ptrRouter, ServerNowMilliseconds());

    if(!ArenaInit(&fix->arena, 2048u * 1024u))
        goto fail;
    fix->bArenaReady = true;

    if(!CacheInit(&fix->cache, &fix->arena)
       || !ArenaCarve(&fix->arena, &fix->connArena, ARENA_CONN_BYTES)
       || !ArenaCarve(&fix->arena, &fix->txArena, ARENA_TXTABLE_BYTES)
       || !ArenaCarve(&fix->arena, &fix->hostsArena, ARENA_HOSTS_BYTES)
       || !ArenaCarve(&fix->arena, &fix->allowlistArena, ARENA_ALLOWLIST_BYTES)
       || !HostsLoad(&fix->hosts, &fix->hostsArena, NULL)
       || !AllowlistLoad(&fix->allowlist, &fix->allowlistArena, NULL)
       || !UpstreamPoolAdd(&fix->upstreams, "127.0.0.1", UPSTREAM_PORT)
       || (bPtrRoute
           && !UpstreamPoolAdd(&fix->ptrRouter, "127.0.0.1", UPSTREAM_PORT)))
        goto fail;

    if(!ServerOpen(&fix->server, &fix->cache, &fix->upstreams,
                   &fix->blocklist, &fix->allowlist, &fix->hosts,
                   bPtrRoute ? &fix->ptrRouter : NULL,
                   bPtrRoute ? G_PTR_PREFIX : NULL,
                   bPtrRoute ? 24 : 0,
                   &fix->connArena, &fix->txArena, SERVER_PORT))
        goto fail;

    fix->bServerReady = true;
    return true;

fail:
    FixtureDown(fix);
    return false;
}

static bool FixtureUp(Fixture *fix, uint32_t ttl, int padding, bool bSilent)
{
    return FixtureStart(fix, ttl, padding, bSilent, false, false);
}

static bool FixturePtrRouteUp(Fixture *fix, uint32_t ttl)
{
    return FixtureStart(fix, ttl, 0, false, true, false);
}

static bool FixtureCompressedOwnerUp(Fixture *fix, uint32_t ttl)
{
    return FixtureStart(fix, ttl, 0, false, false, true);
}

/* A second resolver that always answers, behind a first one that never does,
   so a retry has somewhere to go. */
static bool FixturePairUp(Fixture *fix, uint32_t ttl)
{
    if(!FixtureUp(fix, ttl, 0, true))
        return false;

    fix->fake2.fd        = OpenLoopbackUdp(UPSTREAM_PORT2);
    fix->fake2.answerTtl = ttl;

    if(fix->fake2.fd < 0)
    {
        FixtureDown(fix);
        return false;
    }

    if(pthread_create(&fix->thread2, NULL, FakeUpstreamMain, &fix->fake2) != 0)
    {
        FixtureDown(fix);
        return false;
    }

    fix->bThread2 = true;
    if(!UpstreamPoolAdd(&fix->upstreams, "127.0.0.1", UPSTREAM_PORT2))
    {
        FixtureDown(fix);
        return false;
    }

    return true;
}

/* The thread is parked in recvfrom, so it only sees bStop after a datagram. */
static void StopFake(FakeUpstream *fake, pthread_t thread, uint16_t port)
{
    uint8_t poke = 0;
    struct sockaddr_in addr;

    fake->bStop = true;

    memset(&addr, 0, sizeof addr);
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int poker = socket(AF_INET, SOCK_DGRAM, 0);
    if(poker >= 0)
    {
        sendto(poker, &poke, 1, 0, (struct sockaddr *)&addr, sizeof addr);
        close(poker);
    }

    pthread_join(thread, NULL);
    close(fake->fd);
}

/* Brings the resolver's TCP side up beside the UDP one, on the same port */
static bool FixtureTcpUp(Fixture *fix)
{
    fix->fake.tcpFd = OpenLoopbackTcp(UPSTREAM_PORT);
    if(fix->fake.tcpFd < 0)
        return false;

    if(pthread_create(&fix->tcpThread, NULL, FakeTcpMain, &fix->fake) != 0)
    {
        close(fix->fake.tcpFd);
        fix->fake.tcpFd = -1;
        return false;
    }

    fix->bTcpThread = true;
    return true;
}

static void StopFakeTcp(Fixture *fix)
{
    fix->fake.bStop = true;

    /* Unblocks accept without racing the listener's teardown */
    int poker = ConnectLoopback(UPSTREAM_PORT, SOCK_STREAM);
    if(poker >= 0)
        close(poker);

    pthread_join(fix->tcpThread, NULL);
    close(fix->fake.tcpFd);
    fix->fake.tcpFd    = -1;
    fix->bTcpThread    = false;
}

static void FixtureDown(Fixture *fix)
{
    if(fix->bTcpThread)
        StopFakeTcp(fix);

    if(fix->bThread)
    {
        StopFake(&fix->fake, fix->thread, UPSTREAM_PORT);
        fix->bThread = false;
        fix->fake.fd = -1;
    }
    else if(fix->fake.fd >= 0)
    {
        close(fix->fake.fd);
        fix->fake.fd = -1;
    }

    if(fix->bThread2)
    {
        StopFake(&fix->fake2, fix->thread2, UPSTREAM_PORT2);
        fix->bThread2 = false;
        fix->fake2.fd = -1;
    }
    else if(fix->fake2.fd >= 0)
    {
        close(fix->fake2.fd);
        fix->fake2.fd = -1;
    }

    if(fix->bServerReady)
    {
        ServerClose(&fix->server);
        fix->bServerReady = false;
    }

    if(fix->bArenaReady)
    {
        ArenaRelease(&fix->arena);
        fix->bArenaReady = false;
    }
}

static void Pump(Server *server, int times)
{
    for(int i = 0; i < times; i++)
        ServerPoll(server, 200);
}

/* Short waits, so a whole sequence finishes inside one upstream timeout. */
static void PumpBriefly(Server *server, int times)
{
    for(int i = 0; i < times; i++)
        ServerPoll(server, 10);
}

static bool ReadQuestionAndOwner(const uint8_t *reply, size_t replyLen,
                                 WireQuestion *question, WireRecord *record,
                                 size_t *ownerAt)
{
    Reader     reader;
    WireHeader header;

    ReaderInit(&reader, reply, replyLen);
    if(!WireParseHeader(&reader, &header) || header.qdCount != 1
       || header.anCount == 0 || !WireParseQuestion(&reader, question))
        return false;

    if(ownerAt != NULL)
        *ownerAt = reader.pos;

    return WireReadRecord(&reader, record);
}

static bool ReplyNamesUseCase(const uint8_t *reply, size_t replyLen,
                              const char *name, size_t *ownerAt)
{
    WireName     original;
    WireQuestion answered;
    WireRecord   record;

    return NameOf(name, &original)
        && ReadQuestionAndOwner(reply, replyLen, &answered, &record, ownerAt)
        && WireNameEqualExact(&answered.name, &original)
        && WireNameEqualExact(&record.name, &original);
}

static void TestUdpQueryIsForwardedAndAnswered(void)
{
    Fixture  fix;
    uint8_t  query[512];
    uint8_t  reply[2048];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP udp: cannot bind test ports\n");
        return;
    }

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    size_t queryLen = BuildQuery(query, sizeof query, 0xBEEF,
                                 "FoRwArDeD.ExAmPlE.CoM", WIRE_TYPE_A);
    CHECK(send(client, query, queryLen, 0) == (ssize_t)queryLen);

    Pump(&fix.server, 6);

    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);

    if(got > 0)
    {
        /* The daemon sent its own random ID upstream, so this passing is the
           evidence that the reply was rewritten for this client. */
        CHECK(MsgId(reply, (size_t)got) == 0xBEEF);
        CHECK((MsgFlags(reply, (size_t)got) & MSG_FLAG_QR) != 0);
        CHECK(fix.server.forwarded == 1);
        CHECK(fix.server.hits == 0);

        CHECK(ReplyNamesUseCase(reply, (size_t)got,
                                "FoRwArDeD.ExAmPlE.CoM", NULL));
    }

    close(client);
    FixtureDown(&fix);
}

/* Puts a query into the table exactly as a deferral leaves it: owned by a real
   client, never sent anywhere, waiting for a channel. A plaintext pool has no
   channels to exhaust, so the state is built rather than provoked. */
static bool HoldQuery(Fixture *fix, int client, const uint8_t *query,
                      size_t queryLen, uint16_t id, uint32_t deadlineMs)
{
    struct sockaddr_in local;
    socklen_t          localLen = sizeof local;

    if(getsockname(client, (struct sockaddr *)&local, &localLen) != 0)
        return false;

    Transaction *tx = &fix->server.transactions[0];

    memset(tx, 0, sizeof *tx);
    /* A real deferral never reached a resolver, so it holds no descriptor.
       Zero is stdin, and leaving it there puts stdin in the daemon's poll set */
    tx->exchange.fd = -1;
    memcpy(tx->query, query, queryLen);
    tx->queryLen   = (uint16_t)queryLen;
    tx->pool       = &fix->upstreams;
    tx->clientId   = id;
    tx->advertised = CFG_UDP_MSG_BYTES;
    tx->attempts   = 1;
    tx->bActive    = true;
    tx->bWaiting   = true;
    tx->deadlineMs = deadlineMs;

    tx->client.bOverTcp = false;
    tx->client.listenFd = fix->server.fdUdp4;
    tx->client.fromLen  = localLen;
    memcpy(&tx->client.from, &local, localLen);

    fix->server.deferred++;
    return true;
}

/* Every encrypted channel busy is capacity, not failure. The query waits for a
   channel and is sent when one frees, because a client tolerates latency far
   better than SERVFAIL. */
static void TestHeldQueryIsSentWhenAChannelFrees(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP deferral: cannot bind test ports\n");
        return;
    }

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    size_t queryLen = BuildQuery(query, sizeof query, 0xD1CE,
                                 "a.example.com", WIRE_TYPE_A);
    CHECK(HoldQuery(&fix, client, query, queryLen, 0xD1CE,
                    ServerNowMilliseconds() + 5000));

    Pump(&fix.server, 6);

    CHECK(!fix.server.transactions[0].bWaiting);
    CHECK(fix.server.forwarded == 1);

    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
    {
        CHECK(MsgId(reply, (size_t)got) == 0xD1CE);
        CHECK((reply[3] & 0x0F) == MSG_RCODE_NOERROR);
    }

    close(client);
    FixtureDown(&fix);
}

/* A query that waited out its deadline without ever reaching a resolver gets
   SERVFAIL, and no resolver is marked for it. Blaming one would take a healthy
   upstream out of service because this box was busy. */
static void TestHeldQueryTimesOutWithoutBlamingAnUpstream(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP deferral timeout: cannot bind test ports\n");
        return;
    }

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    size_t queryLen = BuildQuery(query, sizeof query, 0xD00D,
                                 "a.example.com", WIRE_TYPE_A);
    uint64_t failuresBefore = fix.upstreams.members[0].failures;

    CHECK(HoldQuery(&fix, client, query, queryLen, 0xD00D,
                    ServerNowMilliseconds() - 1));

    Pump(&fix.server, 4);

    CHECK(!fix.server.transactions[0].bActive);
    CHECK(fix.upstreams.members[0].failures == failuresBefore);

    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
    {
        CHECK(MsgId(reply, (size_t)got) == 0xD00D);
        CHECK((reply[3] & 0x0F) == MSG_RCODE_SERVFAIL);
    }

    close(client);
    FixtureDown(&fix);
}

static void TestClientsRestoreCaseOnCacheHits(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP cache hit: cannot bind test ports\n");
        return;
    }

    int seeder  = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    int clientA = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    int clientB = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(seeder >= 0 && clientA >= 0 && clientB >= 0);

    size_t queryLen = BuildQuery(query, sizeof query, 0x1111,
                                 "cache.example.com", WIRE_TYPE_A);
    send(seeder, query, queryLen, 0);
    Pump(&fix.server, 6);
    recv(seeder, reply, sizeof reply, MSG_DONTWAIT);

    queryLen = BuildQuery(query, sizeof query, 0x2222,
                          "CaChE.Example.Com", WIRE_TYPE_A);
    send(clientA, query, queryLen, 0);
    Pump(&fix.server, 6);

    ssize_t got = recv(clientA, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
    {
        CHECK(ReplyNamesUseCase(reply, (size_t)got,
                                "CaChE.Example.Com", NULL));
    }

    queryLen = BuildQuery(query, sizeof query, 0x3333,
                          "cAcHe.eXAMPLE.cOM", WIRE_TYPE_A);
    send(clientB, query, queryLen, 0);
    Pump(&fix.server, 6);

    got = recv(clientB, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);

    if(got > 0)
    {
        /* A hit replays stored bytes whose ID belongs to the first exchange. */
        CHECK(MsgId(reply, (size_t)got) == 0x3333);
        CHECK(fix.server.hits == 2);
        CHECK(fix.server.forwarded == 1);
        CHECK(fix.fake.served == 1);

        CHECK(ReplyNamesUseCase(reply, (size_t)got,
                                "cAcHe.eXAMPLE.cOM", NULL));
    }

    close(seeder);
    close(clientA);
    close(clientB);
    FixtureDown(&fix);
}

static void TestCompressedOwnerTracksClientQuestionCase(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];

    if(!FixtureCompressedOwnerUp(&fix, 300))
    {
        fprintf(G_OUT, "SKIP compressed owner: cannot bind test ports\n");
        return;
    }

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    size_t queryLen = BuildQuery(query, sizeof query, 0xCA5E,
                                 "PoInTeR.Example.Com", WIRE_TYPE_A);
    CHECK(send(client, query, queryLen, 0) == (ssize_t)queryLen);
    Pump(&fix.server, 6);

    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
    {
        size_t ownerAt = 0;
        CHECK(ReplyNamesUseCase(reply, (size_t)got,
                                "PoInTeR.Example.Com", &ownerAt));
        CHECK(reply[ownerAt] == 0xC0u && reply[ownerAt + 1] == 0x0Cu);
    }

    close(client);
    FixtureDown(&fix);
}

static void TestTcpQuery(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t framed[514];
    uint8_t reply[2048];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP tcp: cannot bind test ports\n");
        return;
    }

    int client = ConnectLoopback(SERVER_PORT, SOCK_STREAM);
    CHECK(client >= 0);

    Pump(&fix.server, 2);

    size_t queryLen = BuildQuery(query, sizeof query, 0x7A7A,
                                 "a.example.com", WIRE_TYPE_A);
    framed[0] = (uint8_t)(queryLen >> 8);
    framed[1] = (uint8_t)queryLen;
    memcpy(framed + 2, query, queryLen);

    CHECK(send(client, framed, queryLen + 2, 0) == (ssize_t)(queryLen + 2));

    Pump(&fix.server, 8);

    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)(2 + WIRE_HEADER_BYTES));

    if(got > 2)
    {
        size_t declared = ((size_t)reply[0] << 8) | reply[1];
        CHECK(declared == (size_t)got - 2);
        CHECK(MsgId(reply + 2, declared) == 0x7A7A);
    }

    close(client);
    FixtureDown(&fix);
}

/* A truncated datagram is the only signal that the answer does not fit UDP.
   Without the TCP retry the client asks again over TCP and gets truncated
   again, with no path to the rest of the answer. */
static void TestTruncatedUdpAnswerRetriesOverTcp(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t framed[514];
    uint8_t reply[2048];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP tcp fallback: cannot bind test ports\n");
        return;
    }

    fix.fake.truncateName = "big.example.com";
    if(!FixtureTcpUp(&fix))
    {
        fprintf(G_OUT, "SKIP tcp fallback: cannot bind upstream TCP\n");
        FixtureDown(&fix);
        return;
    }

    int client = ConnectLoopback(SERVER_PORT, SOCK_STREAM);
    CHECK(client >= 0);
    Pump(&fix.server, 2);

    size_t queryLen = BuildQuery(query, sizeof query, 0x5151,
                                 "big.example.com", WIRE_TYPE_A);
    framed[0] = (uint8_t)(queryLen >> 8);
    framed[1] = (uint8_t)queryLen;
    memcpy(framed + 2, query, queryLen);
    CHECK(send(client, framed, queryLen + 2, 0) == (ssize_t)(queryLen + 2));

    Pump(&fix.server, 30);

    CHECK(fix.fake.served >= 1);
    CHECK(fix.fake.tcpServed == 1);
    CHECK(fix.upstreams.tcpFallbacks == 1);

    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)(2 + WIRE_HEADER_BYTES));

    if(got > 2)
    {
        size_t declared = ((size_t)reply[0] << 8) | reply[1];
        CHECK(declared == (size_t)got - 2);
        CHECK(MsgId(reply + 2, declared) == 0x5151);
        /* The complete answer, not the truncated one that started this */
        CHECK((MsgFlags(reply + 2, declared) & MSG_FLAG_TC) == 0);
        CHECK(reply[2 + 6] == 0 && reply[2 + 7] == 1);
    }

    /* The slot is handed back, or the next large answer never gets one */
    CHECK(!fix.upstreams.tcpSlot.bUsed);

    close(client);
    FixtureDown(&fix);
}

/* The length prefix arrives from the network and sizes a read */
static void TestInvalidTcpLengthIsRefused(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP tcp length: cannot bind test ports\n");
        return;
    }

    fix.fake.truncateName = "big.example.com";
    fix.fake.tcpLength    = CFG_TCP_MSG_BYTES + 1;
    if(!FixtureTcpUp(&fix))
    {
        fprintf(G_OUT, "SKIP tcp length: cannot bind upstream TCP\n");
        FixtureDown(&fix);
        return;
    }

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    size_t queryLen = BuildQuery(query, sizeof query, 0x5252,
                                 "big.example.com", WIRE_TYPE_A);
    send(client, query, queryLen, 0);

    Pump(&fix.server, 40);

    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
    {
        CHECK(MsgId(reply, (size_t)got) == 0x5252);
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_SERVFAIL);
    }

    CHECK(!fix.upstreams.tcpSlot.bUsed);

    close(client);
    FixtureDown(&fix);
}

/* A peer that accepts and says nothing is the timeout case, and it has to
   spend the retry budget and blame the resolver like any other transport */
static void TestSilentTcpFollowsRetryPolicy(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP tcp timeout: cannot bind test ports\n");
        return;
    }

    fix.fake.truncateName = "big.example.com";
    fix.fake.bTcpSilent   = true;
    if(!FixtureTcpUp(&fix))
    {
        fprintf(G_OUT, "SKIP tcp timeout: cannot bind upstream TCP\n");
        FixtureDown(&fix);
        return;
    }

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    size_t queryLen = BuildQuery(query, sizeof query, 0x5353,
                                 "big.example.com", WIRE_TYPE_A);
    send(client, query, queryLen, 0);

    Pump(&fix.server, 60);

    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
    {
        CHECK(MsgId(reply, (size_t)got) == 0x5353);
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_SERVFAIL);
    }

    CHECK(fix.server.retries > 0);
    CHECK(fix.upstreams.members[0].failures > 0);
    CHECK(!fix.upstreams.tcpSlot.bUsed);

    close(client);
    FixtureDown(&fix);
}

/* The fallback runs on the poll loop, so a slow one may not hold the box */
static void TestSlowTcpDoesNotDelayOtherClients(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP slow tcp: cannot bind test ports\n");
        return;
    }

    fix.fake.truncateName = "big.example.com";
    fix.fake.tcpDelayMs   = 400;
    if(!FixtureTcpUp(&fix))
    {
        fprintf(G_OUT, "SKIP slow tcp: cannot bind upstream TCP\n");
        FixtureDown(&fix);
        return;
    }

    int slow = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    int fast = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(slow >= 0 && fast >= 0);

    size_t queryLen = BuildQuery(query, sizeof query, 0x5454,
                                 "big.example.com", WIRE_TYPE_A);
    send(slow, query, queryLen, 0);
    PumpBriefly(&fix.server, 4);

    queryLen = BuildQuery(query, sizeof query, 0x5555,
                          "quick.example.com", WIRE_TYPE_A);
    send(fast, query, queryLen, 0);

    PumpBriefly(&fix.server, 12);

    /* Answered while the fallback is still waiting on its slow peer */
    ssize_t got = recv(fast, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
        CHECK(MsgId(reply, (size_t)got) == 0x5555);

    CHECK(recv(slow, reply, sizeof reply, MSG_DONTWAIT) < 0);

    Pump(&fix.server, 30);
    got = recv(slow, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);

    close(slow);
    close(fast);
    FixtureDown(&fix);
}

static void TestOversizedUdpAnswerSetsTruncated(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];

    /* No EDNS in the query, so the client's limit is 512 bytes and a padded
       answer must come back with TC rather than as a large datagram. */
    if(!FixtureUp(&fix, 300, 24, false))
    {
        fprintf(G_OUT, "SKIP truncation: cannot bind test ports\n");
        return;
    }

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    size_t queryLen = BuildQuery(query, sizeof query, 0x0F0F,
                                 "a.example.com", WIRE_TYPE_A);
    send(client, query, queryLen, 0);
    Pump(&fix.server, 6);

    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > 0);

    if(got > 0)
    {
        CHECK((MsgFlags(reply, (size_t)got) & MSG_FLAG_TC) != 0);
        CHECK(got <= 512);
        CHECK(MsgId(reply, (size_t)got) == 0x0F0F);
        CHECK(fix.server.truncated == 1);
    }

    close(client);
    FixtureDown(&fix);
}

static void TestUpstreamSilenceBecomesServfail(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];

    if(!FixtureUp(&fix, 300, 0, true))
    {
        fprintf(G_OUT, "SKIP servfail: cannot bind test ports\n");
        return;
    }

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    size_t queryLen = BuildQuery(query, sizeof query, 0x4242,
                                 "a.example.com", WIRE_TYPE_A);
    send(client, query, queryLen, 0);

    /* Three attempts at the two-second timeout. */
    Pump(&fix.server, 6);

    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);

    if(got > 0)
    {
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_SERVFAIL);
        CHECK(MsgId(reply, (size_t)got) == 0x4242);
        CHECK(fix.server.failures == 1);
    }

    close(client);
    FixtureDown(&fix);
}

/* A silent resolver must not become the client's problem while another one is
   configured. The retry has to change resolver, not repeat the question to the
   one that already ignored it. */
static void TestRetryMovesToTheSecondUpstream(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];

    if(!FixturePairUp(&fix, 300))
    {
        fprintf(G_OUT, "SKIP failover: cannot bind test ports\n");
        return;
    }

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    size_t queryLen = BuildQuery(query, sizeof query, 0x5151,
                                 "a.example.com", WIRE_TYPE_A);
    send(client, query, queryLen, 0);

    Pump(&fix.server, 6);

    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);

    if(got > 0)
    {
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_NOERROR);
        CHECK(MsgId(reply, (size_t)got) == 0x5151);
    }

    CHECK(fix.server.failures == 0);
    CHECK(fix.server.retries >= 1);
    CHECK(fix.fake.served >= 1);
    CHECK(fix.fake2.served >= 1);

    /* The failure is recorded against the resolver that earned it. */
    CHECK(fix.upstreams.members[0].failures >= 1);
    CHECK(fix.upstreams.members[1].failures == 0);

    /* And the answer is a measurement of the one that sent it. */
    CHECK(fix.upstreams.members[1].srttMs != UPSTREAM_RTT_NONE);
    CHECK(fix.upstreams.members[0].srttMs == UPSTREAM_RTT_NONE);

    close(client);
    FixtureDown(&fix);
}

static void TestStartFailureMovesToTheSecondUpstream(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];

    if(!FixturePairUp(&fix, 300))
    {
        fprintf(G_OUT, "SKIP start failover: cannot bind test ports\n");
        return;
    }

    fix.upstreams.members[0].addrLen = 0;
    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    size_t queryLen = BuildQuery(query, sizeof query, 0x4545,
                                 "a.example.com", WIRE_TYPE_A);
    CHECK(send(client, query, queryLen, 0) == (ssize_t)queryLen);
    Pump(&fix.server, 6);

    CHECK(recv(client, reply, sizeof reply, MSG_DONTWAIT)
          > (ssize_t)WIRE_HEADER_BYTES);
    CHECK(fix.server.retries == 1);
    CHECK(fix.upstreams.members[0].failures == 1);
    CHECK(fix.fake2.served >= 1);

    close(client);
    FixtureDown(&fix);
}

/* The probe is the only reason an upstream nobody is using ever gets a
   reading. It has to complete through the poll loop and leave a measurement,
   without going near a client query. */
static void TestProbeMeasuresAnUnselectedUpstream(void)
{
    Fixture fix;

    if(!FixturePairUp(&fix, 300))
    {
        fprintf(G_OUT, "SKIP probe: cannot bind test ports\n");
        return;
    }

    fix.upstreams.probeDeadlineMs = ServerNowMilliseconds();
    CHECK(UpstreamPoolProbeBegin(&fix.upstreams, ServerNowMilliseconds()));

    /* Nothing is measured yet, so the first address is selected and the probe
       goes to the other one. */
    CHECK(fix.upstreams.bProbing);
    CHECK(fix.upstreams.probe.index == 1);

    PumpBriefly(&fix.server, 8);

    CHECK(!fix.upstreams.bProbing);
    CHECK(fix.upstreams.probeFailures == 0);
    CHECK(fix.upstreams.members[1].srttMs != UPSTREAM_RTT_NONE);
    CHECK(fix.fake2.served >= 1);

    /* No client asked for any of this. */
    CHECK(fix.server.queries == 0);
    CHECK(fix.server.forwarded == 0);

    FixtureDown(&fix);
}

static void TestResponseSentToListenerIsIgnored(void)
{
    Fixture fix;
    uint8_t response[512];
    uint8_t reply[2048];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP loop guard: cannot bind test ports\n");
        return;
    }

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    /* Two resolvers pointed at each other would trade this forever. */
    size_t len = BuildPositive(response, sizeof response, "a.example.com", 300);
    send(client, response, len, 0);
    Pump(&fix.server, 6);

    CHECK(recv(client, reply, sizeof reply, MSG_DONTWAIT) < 0);
    CHECK(fix.server.malformed == 1);
    CHECK(fix.server.forwarded == 0);

    close(client);
    FixtureDown(&fix);
}


/* The reason the in-flight table exists. Before it, HandleQuery waited inside
   the poll loop, so one unanswered query stalled every other client for the
   whole timeout and retry budget. */
static void TestOneStalledQueryDoesNotBlockOthers(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP head of line: cannot bind test ports\n");
        return;
    }

    fix.fake.silentName = "slow.example.com";

    int stalled = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    int prompt  = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(stalled >= 0 && prompt >= 0);

    size_t slowLen = BuildQuery(query, sizeof query, 0xAAAA,
                                "slow.example.com", WIRE_TYPE_A);
    CHECK(send(stalled, query, slowLen, 0) == (ssize_t)slowLen);
    PumpBriefly(&fix.server, 2);

    size_t fastLen = BuildQuery(query, sizeof query, 0xBBBB,
                                "a.example.com", WIRE_TYPE_A);
    CHECK(send(prompt, query, fastLen, 0) == (ssize_t)fastLen);
    PumpBriefly(&fix.server, 6);

    /* The whole sequence fits inside one upstream timeout, so the first query
       is still waiting. The synchronous path would not have read the second
       query at all until the first gave up. */
    ssize_t served = recv(prompt, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(served > (ssize_t)WIRE_HEADER_BYTES);
    if(served > 0)
        CHECK(MsgId(reply, (size_t)served) == 0xBBBB);

    CHECK(recv(stalled, reply, sizeof reply, MSG_DONTWAIT) < 0);

    /* And it does eventually give up rather than leaking the slot. */
    Pump(&fix.server, 6);
    ssize_t late = recv(stalled, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(late > (ssize_t)WIRE_HEADER_BYTES);
    if(late > 0)
    {
        CHECK(MsgId(reply, (size_t)late) == 0xAAAA);
        CHECK((MsgFlags(reply, (size_t)late) & 0x000Fu) == MSG_RCODE_SERVFAIL);
    }

    close(stalled);
    close(prompt);
    FixtureDown(&fix);
}

/* At capacity the oldest slot is taken. The client that loses it gets an
   answer, so nothing is left waiting for a reply that never comes. */
static void TestTableFullEvictsOldest(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];
    int     clients[CFG_TX_SLOTS + 4];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP eviction: cannot bind test ports\n");
        return;
    }

    fix.fake.silentName = "slow.example.com";

    for(size_t i = 0; i < CFG_TX_SLOTS + 4; i++)
    {
        clients[i] = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
        size_t len = BuildQuery(query, sizeof query, (uint16_t)(0x100 + i),
                                "slow.example.com", WIRE_TYPE_A);
        send(clients[i], query, len, 0);
        PumpBriefly(&fix.server, 1);
    }

    PumpBriefly(&fix.server, 3);
    CHECK(fix.server.evictedTransactions >= 4);

    /* Counted before any upstream timeout can fire, so these answers can only
       have come from eviction. A table that silently reuses a slot leaves the
       displaced client waiting instead. */
    size_t answered = 0;
    for(size_t i = 0; i < CFG_TX_SLOTS + 4; i++)
    {
        if(recv(clients[i], reply, sizeof reply, MSG_DONTWAIT) > 0)
            answered++;

        close(clients[i]);
    }

    CHECK(answered >= 4);
    FixtureDown(&fix);
}

/* The daemon's own lookups run on a slot client traffic cannot reach, so a
   flood cannot starve the blocklist sync and the sync cannot evict a client. */
static void TestReservedSlotSurvivesAFlood(void)
{
    Fixture fix;
    uint8_t query[512];
    int     clients[CFG_TX_SLOTS + 8];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP reserved slot: cannot bind test ports\n");
        return;
    }

    fix.fake.silentName = "slow.example.com";

    for(size_t i = 0; i < CFG_TX_SLOTS + 8; i++)
    {
        clients[i] = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
        size_t len = BuildQuery(query, sizeof query, (uint16_t)(0x400 + i),
                                "slow.example.com", WIRE_TYPE_A);
        send(clients[i], query, len, 0);
        PumpBriefly(&fix.server, 1);
    }

    PumpBriefly(&fix.server, 3);

    /* The flood filled and evicted its way through the table, and never
       touched the slot held back for internal use */
    CHECK(fix.server.evictedTransactions > 0);
    CHECK(!fix.server.transactions[CFG_TX_INTERNAL_SLOT].bActive);

    /* Which is the whole point: a lookup still starts under that pressure */
    CHECK(ServerResolveCheck(&fix.server) == ServerResolve_Idle);
    CHECK(ServerResolveBegin(&fix.server, "github.com", WIRE_TYPE_A));
    CHECK(ServerResolveCheck(&fix.server) == ServerResolve_Waiting);
    CHECK(fix.server.transactions[CFG_TX_INTERNAL_SLOT].bActive);
    CHECK(fix.server.transactions[CFG_TX_INTERNAL_SLOT].bInternal);

    /* One at a time. A second start would take the answer of the first */
    CHECK(!ServerResolveBegin(&fix.server, "example.com", WIRE_TYPE_A));

    ServerResolveCancel(&fix.server);
    CHECK(ServerResolveCheck(&fix.server) == ServerResolve_Idle);
    CHECK(!fix.server.transactions[CFG_TX_INTERNAL_SLOT].bActive);

    for(size_t i = 0; i < CFG_TX_SLOTS + 8; i++)
        close(clients[i]);

    FixtureDown(&fix);
}

/* An internal answer goes to the resolve buffer. Writing it to a socket would
   send a client an answer to a question it never asked. */
static void TestInternalLookupAnswer(void)
{
    Fixture fix;
    uint8_t addr[16];
    uint8_t addrLen = 0;

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP internal lookup: cannot bind test ports\n");
        return;
    }

    CHECK(ServerResolveBegin(&fix.server, "a.example.com", WIRE_TYPE_A));
    PumpBriefly(&fix.server, 5);

    CHECK(ServerResolveCheck(&fix.server) == ServerResolve_Ready);
    CHECK(ServerResolveTake(&fix.server, addr, &addrLen));
    CHECK(addrLen == 4);
    CHECK(ServerResolveCheck(&fix.server) == ServerResolve_Idle);
    CHECK(!fix.server.transactions[CFG_TX_INTERNAL_SLOT].bActive);

    /* Taking twice is not a second answer */
    CHECK(!ServerResolveTake(&fix.server, addr, &addrLen));

    /* Nothing about the internal query reached a client */
    CHECK(fix.server.failures == 0);

    FixtureDown(&fix);
}

static void TestInternalLookupTimeoutFailsSoft(void)
{
    Fixture fix;
    uint8_t addr[16];
    uint8_t addrLen = 0;

    if(!FixtureUp(&fix, 120, 0, false))
    {
        fprintf(G_OUT, "SKIP internal timeout: cannot bind test ports\n");
        return;
    }

    fix.fake.silentName = "silent.example.com";

    CHECK(ServerResolveBegin(&fix.server, "silent.example.com", WIRE_TYPE_A));
    PumpBriefly(&fix.server, 40);

    /* A resolver that never answers must release the slot rather than hold it
       for the life of the process */
    CHECK(ServerResolveCheck(&fix.server) == ServerResolve_Failed);
    CHECK(!fix.server.transactions[CFG_TX_INTERNAL_SLOT].bActive);
    CHECK(!ServerResolveTake(&fix.server, addr, &addrLen));

    /* And the slot is reusable once the failure is acknowledged */
    ServerResolveCancel(&fix.server);
    CHECK(ServerResolveBegin(&fix.server, "a.example.com", WIRE_TYPE_A));

    FixtureDown(&fix);
}

#if defined(FEATURE_QUERY_LOG) && FEATURE_QUERY_LOG
/* The query stream is what an operator reads to see what is being blocked, so
   the outcome on each line has to be the one that actually happened. */
static void TestQueryLogLines(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];
    char    text[4096];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP query log: cannot bind test ports\n");
        return;
    }

    char path[] = "/tmp/dns_blocker_qlog_XXXXXX";
    int  sink   = mkstemp(path);
    CHECK(sink >= 0);

    fflush(stdout);
    int saved = dup(STDOUT_FILENO);
    CHECK(saved >= 0);
    CHECK(dup2(sink, STDOUT_FILENO) >= 0);

    TrieBuild(&fix.blocklist);

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);

    size_t len = BuildQuery(query, sizeof query, 0x900, "blocked.example.com",
                            WIRE_TYPE_A);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 5);
    (void)recv(client, reply, sizeof reply, MSG_DONTWAIT);

    len = BuildQuery(query, sizeof query, 0x901, "a.example.com", WIRE_TYPE_A);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 5);
    (void)recv(client, reply, sizeof reply, MSG_DONTWAIT);

    /* Same name again, so the second answer comes out of the cache */
    len = BuildQuery(query, sizeof query, 0x902, "a.example.com", WIRE_TYPE_A);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 5);
    (void)recv(client, reply, sizeof reply, MSG_DONTWAIT);

    fflush(stdout);
    CHECK(dup2(saved, STDOUT_FILENO) >= 0);
    close(saved);
    close(client);

    CHECK(lseek(sink, 0, SEEK_SET) == 0);
    ssize_t got = read(sink, text, sizeof text - 1);
    CHECK(got > 0);
    text[(got > 0) ? got : 0] = '\0';
    close(sink);
    unlink(path);

    CHECK(strstr(text, "query udp blocked.example.com A blocked NXDOMAIN") != NULL);
    CHECK(strstr(text, "query udp a.example.com A forwarded NOERROR") != NULL);
    CHECK(strstr(text, "query udp a.example.com A hit NOERROR") != NULL);

    /* A blocked name must never also appear as forwarded, which would mean the
       upstream saw it */
    CHECK(strstr(text, "blocked.example.com A forwarded") == NULL);

    FixtureDown(&fix);
}
#endif

/* A background transfer shares this poll loop rather than running its own, so
   the loop has to report a descriptor it knows nothing about. */
static void TestWatchedDescriptor(void)
{
    Fixture fix;
    int     pair[2];
    uint8_t query[512];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP watch: cannot bind test ports\n");
        return;
    }

    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);

    ServerWatch(&fix.server, pair[0], POLLIN);
    CHECK(!ServerWatchReady(&fix.server));

    /* Nothing written yet, so a poll that times out reports nothing ready */
    PumpBriefly(&fix.server, 1);
    CHECK(!ServerWatchReady(&fix.server));

    CHECK(write(pair[1], "x", 1) == 1);
    PumpBriefly(&fix.server, 1);
    CHECK(ServerWatchReady(&fix.server));

    /* Readiness is per poll, not sticky. A stale flag would spin the caller */
    char drained[4];
    CHECK(read(pair[0], drained, sizeof drained) == 1);
    PumpBriefly(&fix.server, 1);
    CHECK(!ServerWatchReady(&fix.server));

    /* Client traffic still flows while a descriptor is watched. The watch is
       left idle here on purpose: a descriptor that is always ready returns
       poll immediately every pass, which is the caller's job to consume. */
    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    size_t len = BuildQuery(query, sizeof query, 0x777, "a.example.com",
                            WIRE_TYPE_A);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 5);

    uint8_t reply[2048];
    CHECK(recv(client, reply, sizeof reply, MSG_DONTWAIT) > 0);
    CHECK(!ServerWatchReady(&fix.server));
    close(client);

    ServerWatch(&fix.server, -1, 0);
    CHECK(!ServerWatchReady(&fix.server));
    PumpBriefly(&fix.server, 1);
    CHECK(!ServerWatchReady(&fix.server));

    /* The server never closed it, because it does not own it */
    CHECK(write(pair[1], "z", 1) == 1);

    close(pair[0]);
    close(pair[1]);
    FixtureDown(&fix);
}

static void TestResolveRefusals(void)
{
    Fixture fix;
    uint8_t addr[16];
    uint8_t addrLen = 0;

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP resolve refusals: cannot bind test ports\n");
        return;
    }

    CHECK(!ServerResolveBegin(NULL, "a.example.com", WIRE_TYPE_A));
    CHECK(!ServerResolveBegin(&fix.server, NULL, WIRE_TYPE_A));
    CHECK(ServerResolveCheck(NULL) == ServerResolve_Failed);
    CHECK(!ServerResolveTake(NULL, addr, &addrLen));
    CHECK(!ServerResolveTake(&fix.server, addr, &addrLen));
    ServerResolveCancel(NULL);

    FixtureDown(&fix);
}

/* A client that hangs up while its query is in flight must not have the answer
   written into whatever now owns that connection slot. */
static void TestTcpClientVanishingMidQuery(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t framed[514];
    uint8_t reply[2048];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP tcp vanish: cannot bind test ports\n");
        return;
    }

    /* The answer arrives after the first client has gone, which is what puts
       a stale reply and a reused connection slot in the same moment. */
    fix.fake.delayMs = 40;

    int first = ConnectLoopback(SERVER_PORT, SOCK_STREAM);
    CHECK(first >= 0);
    PumpBriefly(&fix.server, 2);

    size_t len = BuildQuery(query, sizeof query, 0xCCCC,
                            "a.example.com", WIRE_TYPE_A);
    framed[0] = (uint8_t)(len >> 8);
    framed[1] = (uint8_t)len;
    memcpy(framed + 2, query, len);
    send(first, framed, len + 2, 0);
    PumpBriefly(&fix.server, 1);
    close(first);

    /* The server has to notice the hang-up and free the slot, or the second
       connection lands somewhere else and the reuse is never exercised. */
    PumpBriefly(&fix.server, 3);
    CHECK(fix.server.conns[0].fd < 0);

    /* A new connection takes the slot the first one just released. */
    int second = ConnectLoopback(SERVER_PORT, SOCK_STREAM);
    CHECK(second >= 0);
    PumpBriefly(&fix.server, 2);

    CHECK(fix.server.conns[0].fd >= 0);
    len = BuildQuery(query, sizeof query, 0xDDDD, "b.example.com", WIRE_TYPE_A);
    framed[0] = (uint8_t)(len >> 8);
    framed[1] = (uint8_t)len;
    memcpy(framed + 2, query, len);
    send(second, framed, len + 2, 0);

    Pump(&fix.server, 10);

    ssize_t got = recv(second, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)(2 + WIRE_HEADER_BYTES));

    if(got > 2)
    {
        /* The first client's answer must not land here. */
        size_t declared = ((size_t)reply[0] << 8) | reply[1];
        CHECK(MsgId(reply + 2, declared) == 0xDDDD);
    }

    close(second);
    FixtureDown(&fix);
}


/* A blocked name is answered here. It must never reach the upstream, and it
   must never take a cache slot. */
static void AddHost(HostMap *map, const char *dotted, const uint8_t *addr,
                    uint8_t addrLen)
{
    WireName name;

    if(!NameOf(dotted, &name) || map->count == map->capacity)
        return;

    map->entries[map->count].name    = name;
    map->entries[map->count].addrLen = addrLen;
    memcpy(map->entries[map->count].addr, addr, addrLen);
    map->count++;
}

/* The map answers before the blocklist, before the cache and without the
   upstream, in both directions. */
static void TestLocalNamesAreAnsweredHere(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];
    static const uint8_t phone[4] = { 192, 168, 1, 47 };

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP local: cannot bind test ports\n");
        return;
    }

    AddHost(&fix.hosts, "iphone.lan", phone, 4);

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    size_t len = BuildQuery(query, sizeof query, 0x6161, "iphone.lan",
                            WIRE_TYPE_A);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 4);

    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);

    if(got > 0)
    {
        CHECK(MsgId(reply, (size_t)got) == 0x6161);
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_NOERROR);

        /* One answer, and the address the file gave. */
        CHECK(reply[7] == 1);
        CHECK(memcmp(reply + (size_t)got - 4, phone, 4) == 0);
    }

    /* The name exists without an AAAA, which is NODATA rather than NXDOMAIN. */
    len = BuildQuery(query, sizeof query, 0x6262, "iphone.lan", WIRE_TYPE_AAAA);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 4);

    got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
    {
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_NOERROR);
        CHECK(reply[7] == 0);
    }

    len = BuildQuery(query, sizeof query, 0x6363, "47.1.168.192.in-addr.arpa",
                     WIRE_TYPE_PTR);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 4);

    got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
    {
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_NOERROR);
        CHECK(reply[7] == 1);
    }

    /* An address on the LAN that nothing claims is answered here as well, so
       the internal addressing never reaches the upstream. */
    len = BuildQuery(query, sizeof query, 0x6464, "99.1.168.192.in-addr.arpa",
                     WIRE_TYPE_PTR);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 4);

    got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_NXDOMAIN);

    CHECK(fix.server.local == 4);
    CHECK(fix.server.forwarded == 0);
    CHECK(fix.fake.served == 0);

    /* A name in the local domain that the map does not have stops here too,
       rather than handing a device name to a public resolver. */
    len = BuildQuery(query, sizeof query, 0x6666, "unknown.lan", WIRE_TYPE_A);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 4);

    got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_NXDOMAIN);

    CHECK(fix.server.local == 5);
    CHECK(fix.server.forwarded == 0);

    /* A public reverse name is none of our business and goes upstream. */
    len = BuildQuery(query, sizeof query, 0x6565, "9.113.0.203.in-addr.arpa",
                     WIRE_TYPE_PTR);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 6);
    CHECK(fix.server.local == 5);
    CHECK(fix.server.forwarded == 1);

    close(client);
    FixtureDown(&fix);
}

static void TestUnknownLocalPtrGoesToRouter(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];
    static const uint8_t phone[4] = { 192, 168, 1, 47 };

    if(!FixturePtrRouteUp(&fix, 300))
    {
        fprintf(G_OUT, "SKIP conditional PTR: cannot bind test ports\n");
        FixtureDown(&fix);
        return;
    }

    AddHost(&fix.hosts, "iphone.lan", phone, 4);

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    size_t len = BuildQuery(query, sizeof query, 0x7171,
                            "47.1.168.192.in-addr.arpa", WIRE_TYPE_PTR);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 4);
    CHECK(recv(client, reply, sizeof reply, MSG_DONTWAIT) > 0);
    CHECK(fix.server.local == 1);
    CHECK(fix.server.forwarded == 0);
    CHECK(fix.ptrRouter.members[0].queries == 0);

    len = BuildQuery(query, sizeof query, 0x7272,
                     "99.1.168.192.in-addr.arpa", WIRE_TYPE_PTR);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 6);

    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_NOERROR);

    CHECK(fix.server.local == 1);
    CHECK(fix.server.forwarded == 1);
    CHECK(fix.ptrRouter.members[0].queries == 1);
    CHECK(fix.upstreams.members[0].queries == 0);

    len = BuildQuery(query, sizeof query, 0x7273,
                     "99.1.168.192.in-addr.arpa", WIRE_TYPE_PTR);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 4);
    CHECK(recv(client, reply, sizeof reply, MSG_DONTWAIT) > 0);
    CHECK(fix.server.hits == 1);
    CHECK(fix.ptrRouter.members[0].queries == 1);
    CHECK(fix.upstreams.members[0].queries == 0);

    /* A private reverse name outside the configured LAN prefix stays local */
    len = BuildQuery(query, sizeof query, 0x7373,
                     "99.2.168.192.in-addr.arpa", WIRE_TYPE_PTR);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 4);

    got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_NXDOMAIN);

    CHECK(fix.server.local == 2);
    CHECK(fix.ptrRouter.members[0].queries == 1);
    CHECK(fix.upstreams.members[0].queries == 0);

    close(client);
    FixtureDown(&fix);
}

static void TestBlockedNameIsRefusedLocally(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP blocked: cannot bind test ports\n");
        return;
    }

    TrieBuild(&fix.blocklist);

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    size_t len = BuildQuery(query, sizeof query, 0x5151,
                            "blocked.example.com", WIRE_TYPE_A);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 4);

    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);

    if(got > 0)
    {
        CHECK(MsgId(reply, (size_t)got) == 0x5151);
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_NXDOMAIN);
    }

    CHECK(fix.server.blocked == 1);
    CHECK(fix.server.forwarded == 0);
    CHECK(fix.fake.served == 0);

    /* A subdomain of a blocked name goes the same way. */
    len = BuildQuery(query, sizeof query, 0x5252,
                     "ads.blocked.example.com", WIRE_TYPE_A);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 4);
    CHECK(recv(client, reply, sizeof reply, MSG_DONTWAIT) > 0);
    CHECK(fix.server.blocked == 2);
    CHECK(fix.server.forwarded == 0);

    /* A name outside the list is still forwarded. */
    len = BuildQuery(query, sizeof query, 0x5353, "a.example.com", WIRE_TYPE_A);
    send(client, query, len, 0);
    Pump(&fix.server, 6);
    CHECK(recv(client, reply, sizeof reply, MSG_DONTWAIT) > 0);
    CHECK(fix.server.blocked == 2);
    CHECK(fix.server.forwarded == 1);

    close(client);
    FixtureDown(&fix);
}

static void TestAllowlistOverridesBlocklist(void)
{
    Fixture fix;
    uint8_t query[512];
    uint8_t reply[2048];

    if(!FixtureUp(&fix, 300, 0, false))
    {
        fprintf(G_OUT, "SKIP allowlist: cannot bind test ports\n");
        return;
    }

    TrieBuild(&fix.blocklist);

    /* Exact match unblocks blocked.example.com, leaving subdomains blocked */
    CHECK(NameOf("blocked.example.com", &fix.allowlist.entries[0].name));
    fix.allowlist.entries[0].bSubtree = false;
    /* Subtree match unblocks ok.blocked.example.com and anything beneath it */
    CHECK(NameOf("ok.blocked.example.com", &fix.allowlist.entries[1].name));
    fix.allowlist.entries[1].bSubtree = true;
    fix.allowlist.count = 2;

    int client = ConnectLoopback(SERVER_PORT, SOCK_DGRAM);
    CHECK(client >= 0);

    size_t len = BuildQuery(query, sizeof query, 0x5401,
                            "blocked.example.com", WIRE_TYPE_A);
    send(client, query, len, 0);
    Pump(&fix.server, 6);
    ssize_t got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_NOERROR);
    CHECK(fix.server.blocked == 0);
    CHECK(fix.server.forwarded == 1);

    /* Unlisted subdomain stays blocked */
    len = BuildQuery(query, sizeof query, 0x5402,
                     "ads.blocked.example.com", WIRE_TYPE_A);
    send(client, query, len, 0);
    PumpBriefly(&fix.server, 4);
    got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_NXDOMAIN);
    CHECK(fix.server.blocked == 1);
    CHECK(fix.server.forwarded == 1);

    /* Subtree-allowed child is forwarded */
    len = BuildQuery(query, sizeof query, 0x5403,
                     "deep.ok.blocked.example.com", WIRE_TYPE_A);
    send(client, query, len, 0);
    Pump(&fix.server, 6);
    got = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    CHECK(got > (ssize_t)WIRE_HEADER_BYTES);
    if(got > 0)
        CHECK((MsgFlags(reply, (size_t)got) & 0x000Fu) == MSG_RCODE_NOERROR);
    CHECK(fix.server.blocked == 1);
    CHECK(fix.server.forwarded == 2);

    close(client);
    FixtureDown(&fix);
}

static void TestCloseCancelsActiveProbe(void)
{
    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

    UpstreamPool pool;
    UpstreamPoolInit(&pool, 0);
    pool.bProbing = true;
    pool.probe.fd = fds[0];
    pool.probe.transport = UpstreamTransport_Plaintext;

    Server server;
    memset(&server, 0, sizeof server);
    server.fdUdp4    = -1;
    server.fdUdp6    = -1;
    server.fdTcp4    = -1;
    server.fdTcp6    = -1;
    server.upstreams = &pool;

    ServerClose(&server);

    CHECK(!pool.bProbing);
    CHECK(pool.probe.fd == -1);
    CHECK(close(fds[0]) < 0);
    close(fds[1]);
}

int main(void)
{
    /* Hold the real stdout, then send the daemon's query log to /dev/null.
       TestQueryLogLines points it at a file of its own when it needs to read
       the lines back. */
    G_OUT = fdopen(dup(STDOUT_FILENO), "w");
    if(G_OUT == NULL)
        return 1;

    setvbuf(G_OUT, NULL, _IOLBF, 0);
    if(freopen("/dev/null", "w", stdout) == NULL)
        return 1;

    TestUdpQueryIsForwardedAndAnswered();
    TestHeldQueryIsSentWhenAChannelFrees();
    TestHeldQueryTimesOutWithoutBlamingAnUpstream();
    TestClientsRestoreCaseOnCacheHits();
    TestCompressedOwnerTracksClientQuestionCase();
    TestTcpQuery();
    TestTruncatedUdpAnswerRetriesOverTcp();
    TestInvalidTcpLengthIsRefused();
    TestSilentTcpFollowsRetryPolicy();
    TestSlowTcpDoesNotDelayOtherClients();
    TestOversizedUdpAnswerSetsTruncated();
    TestUpstreamSilenceBecomesServfail();
    TestRetryMovesToTheSecondUpstream();
    TestStartFailureMovesToTheSecondUpstream();
    TestProbeMeasuresAnUnselectedUpstream();
    TestResponseSentToListenerIsIgnored();
    TestOneStalledQueryDoesNotBlockOthers();
    TestTableFullEvictsOldest();
    TestReservedSlotSurvivesAFlood();
    TestInternalLookupAnswer();
    TestInternalLookupTimeoutFailsSoft();
    TestWatchedDescriptor();
    TestResolveRefusals();
#if defined(FEATURE_QUERY_LOG) && FEATURE_QUERY_LOG
    TestQueryLogLines();
#endif
    TestTcpClientVanishingMidQuery();
    TestBlockedNameIsRefusedLocally();
    TestAllowlistOverridesBlocklist();
    TestLocalNamesAreAnsweredHere();
    TestUnknownLocalPtrGoesToRouter();
    TestCloseCancelsActiveProbe();

    if(G_FAILURES != 0)
    {
        fprintf(G_OUT, "%d check(s) failed\n", G_FAILURES);
        return 1;
    }

    fprintf(G_OUT, "server: all checks passed\n");
    return 0;
}
