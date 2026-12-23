# dns_blocker

A DNS filtering and forwarding daemon for embedded Linux. The daemon reserves
one memory arena at start-up and does no heap allocation while it runs. Beside
that arena it maps three bounded files read-only: the TLS trust bundle, the
blocklist and the status segment. It uses no database engine and no scripting
runtime. It links static musl, and mbedTLS for the encrypted profile.

The daemon resolves names and filters them. It listens on UDP and TCP, parses
RFC 1035 messages, caches responses, blocks names from a compiled list and
forwards the rest through plaintext DNS, DNS-over-HTTPS or DNS-over-TLS. An
answer too large for a datagram sets `TC` toward the client, which retries over
TCP, and a plaintext resolver that answers with `TC` is asked again over TCP so
the complete answer is available to give.

## Setup

The device is a DNS addon behind an existing router. It is not a gateway.

```text
clients ──DNS(53)──> [dns_blocker] ──DoH──> upstream resolver
   │
   └──all other traffic──> router ──> internet
```

Set the router's DHCP to give this device as the LAN DNS server. The router
stays the DHCP authority.

Set the IPv6 resolver as well. If the router gives its own resolver through
Router Advertisement RDNSS, the clients go around this device, and the network
continues to look correct. Give this device for IPv6, or stop the IPv6 DNS
advertisement.

The daemon builds for the nine architectures in the table below. CI builds each
one and runs the static test subset on it, most of them under emulation. It is
developed against a Raspberry Pi Zero W. A prebuilt appliance image is planned
and does not exist yet, so every deployment today installs a binary onto an
existing Linux system.

## Behavior

| Area | Behavior |
|---|---|
| Listeners | UDP and TCP on port 53, IPv4 and IPv6, with EDNS0 support |
| Caching | Keeps each TTL and decrements it by the time that passed, negative caching to RFC 2308, CLOCK eviction |
| Upstream | Plaintext DNS in the minimal profile, DNS-over-HTTPS by default in the encrypted profile |
| Upstream choice | Each query goes to the fastest configured resolver, timed by the answers it gives and by an occasional probe to the others |
| Filtering | A reverse-label trie with exact and suffix matches, so one entry covers a whole subtree |
| Local names | A static host map serves `A`, `AAAA` and `PTR` for the LAN, before everything else |
| Local reverse | Unknown IPv4 `PTR` names in the configured LAN prefix go to the router, and other private reverse names get `NXDOMAIN` |
| Blocked answers | `NXDOMAIN`, given before the cache and before the upstream |
| Hardening | Random transaction IDs, random source ports, 0x20 case in the question, and a bailiwick check on every answer |

The daemon passes HTTPS and SVCB records through without change, so Encrypted
Client Hello continues to operate.

Every answered query writes one line to `stdout`:

```text
query udp doubleclick.net A blocked NXDOMAIN
query udp example.com A forwarded NOERROR
query tcp example.com A hit NOERROR
```

The fields are the transport, the name, the record type, the outcome and the
response code. The outcome is one of `local`, `blocked`, `hit`, `forwarded`,
`truncated` or `failed`. A name is printed with `\DDD` in place of any byte
that would otherwise split the line, because the name came from a client.

Keep the query stream off permanent storage. It is the largest output in the
system, frequent small appends are the worst write pattern for an SD card, and
the stream records every domain that each device on the network resolved. The
daemon writes only to `stdout`, so the supervisor makes this decision. With
systemd, set `StandardOutput=null`, or set journald `Storage=volatile`. If you
do not, the card receives every query.

To remove the stream from the binary, build with `FEATURE_QUERY_LOG=0`. That
deletes the call sites, so no configuration can turn it back on. `stderr`
carries the daemon's own faults and is never gated.

```sh
make FEATURES=-DFEATURE_QUERY_LOG=0
```

Arena sizes default in `src/config.h` and override with `-D` like every other
knob. Unspecified slices keep their defaults; `ARENA_SPARE_BYTES` absorbs the
slack. Sizes must sum to `ARENA_TOTAL_BYTES` and stay aligned to
`max_align_t`, or compilation fails:

```sh
make PROFILE=encrypted \
  FEATURES='-DARENA_TOTAL_BYTES=2785280u -DARENA_TLS_BYTES=786432u'
```

The daemon serves TCP on port 53. A response that is larger than the UDP
payload size gets the `TC` bit, and the client sends the query again over TCP.

## Profiles

| Profile | Contents |
|---|---|
| `minimal` | The core engine and plaintext upstream forwarding |
| `encrypted` | Adds mbedTLS, DoH and DoT upstream |

The default is `encrypted`. The build downloads
the pinned mbedTLS 3.6.8 release, verifies its SHA-256 digest and compiles it
with the fixed-buffer allocator enabled. It needs `curl`, `python3` and
`sha256sum`.

## Blocklists

`make tools` builds `mkblocklist`, which compiles domain lists into the file the
daemon maps. It reads a domain per line, a hosts-file line and a `*.example.com`
wildcard rule alike.

```sh
mkblocklist blocklist.trie list1.txt list2.txt
```

An entry blocks the name and every name below it, so `doubleclick.net` also
covers `ad.doubleclick.net`. The generator reloads its own output through the
daemon's lookup and fails if anything it inserted does not match.

A wildcard anywhere but the front, `ads-*.example.com`, is a rule the format
cannot hold, and those lines are dropped. `mkblocklist -s list...` counts what a
source offers and what it loses, by reason, and prints the first refusals of
that kind:

```sh
mkblocklist -s list1.txt list2.txt
```

The file is a succinct trie over the reversed names: nodes are numbered
breadth-first, each degree is written in unary and each character is packed into
as few bits as the list's alphabet needs. Nothing in it is an offset, which is
where the size goes.

Point `CFG_BLOCKLIST_PATH` at the result.

The weekly workflow publishes an immutable dated release. A one-line file on
the `blocklist-pointer` branch names the current release:

```text
https://raw.githubusercontent.com/SideQuestLabsX/dns_blocker/blocklist-pointer/latest
```

The daemon reads that file, validates its dated release tag and derives the
digest and trie URLs from the same tag. The workflow updates the pointer only
after GitHub reports the dated release as published and immutable.

A release carries one set of assets per tier. A tier is how much the list
blocks. `tools/build-blocklist-release.sh` declares the sources of each one.

A base tier decides how much is blocked by default:

| Base | Blocks |
|---|---|
| `compact` | The common ad and tracker names, and small enough to link into the binary |
| `standard` | A broader list, and is not expected to break a site. The default |
| `aggressive` | Every rung the publishers offer. Blocks more, breaks more |

A base is mostly advertising and tracking, but the publishers it draws on also
carry phishing, malware, scam and cryptojacking names, so a base blocks some of
those too. The categories below are the axes you choose deliberately. The more
aggressive tiers break more legitimate use cases.

Categories are independent of the base and of each other. Every combination of
these five categories is published against every base:

| Category | Adds |
|---|---|
| `nsfw` | Adult domains |
| `tif` | Malware, phishing and command-and-control domains from threat-intelligence feeds |
| `gambling` | Betting and casino domains |
| `piracy` | File sharing and streaming piracy domains |
| `bypass` | Public resolvers, VPNs, proxies and Tor entry points, which a client can otherwise use to go around this daemon |

The name is the base followed by the categories in that order, so
`standard-nsfw-tif-gambling` is a tier and so is `aggressive-piracy` and so is
plain `compact`. Three bases against thirty-two subsets is 96 published lists,
and you take the combination you want rather than a bundle somebody else chose.

| Asset | Contents |
|---|---|
| `dns_blocker-blocklist-<tier>.trie` | The compiled list the daemon maps, one a tier |
| `dns_blocker-blocklist.sources` | Every source with its URL, size, accepted-name count and digest, then the composition of every tier, then every allowlist removal with its reason |
| `dns_blocker-blocklist-sources.tar.gz` | The fetched lists themselves |
| `dns_blocker-blocklist.sha256` | A digest for every other asset in the release |
| `THIRD_PARTY_LICENSES.md` | The license terms the release carries |

### Rebind protection

An answer that gives a private address for a public name is refused, because it
points a client at something on its own network. That covers RFC 1918, loopback
and link local, and their IPv6 equivalents, on `A` and `AAAA` records in the
answer section.

Names under `CFG_LOCAL_DOMAIN` are exempt. If a public name of yours genuinely
resolves into RFC 1918, which is ordinary split-horizon DNS, put it in
`/etc/dns_blocker/hosts`: the daemon answers from there without asking an
upstream, so no second list is needed.

The refusal appears on the upstream line of `--status` as
`last refusal rebind`, so it does not read as a failing resolver. Build with
`CFG_REBIND_PROTECT=0` to remove the check, which is what an upstream that
sinkholes to `127.0.0.1` rather than `NXDOMAIN` needs.

### A name blocked by mistake

Publishers sometimes list a name that should not be blocked.
`tools/blocklist-removals.txt` is the reviewed allowlist, subtracted from every
tier when the release is compiled, so the correction reaches a unit through the
sync it already performs. Each line is a name and, after `#`, the reason. The
release manifest publishes both.

A removal takes the exact name and its `www.` form. It does not take the
subtree: removing `example.com` leaves `ads.example.com` blocked, because a
blocked subdomain of a legitimate parent is usually the entry the publisher
meant. To unblock a child, name the child.

This is a correction to the published list, not a per-device preference, and it
takes effect only when a new list publishes.

### Per-device allowlist

`CFG_ALLOWLIST_PATH` (default `/etc/dns_blocker/allowlist`) lists domains that
this device should never block, one rule per line, with `#` comments:

```text
analitik.turkiye.gov.tr
*.turkiye.gov.tr
```

A bare domain matches only that exact name. A leading `*.` matches the apex and
every subdomain below it on label boundaries. The file is read once at boot
into a fixed arena slice (`ARENA_ALLOWLIST_BYTES`, up to `CFG_ALLOWLIST_MAX`
rules) and consulted only when a name hits the blocklist. A missing file or
`CFG_ALLOWLIST_PATH=NULL` leaves the allowlist empty.

Test whether a name is blocked or allowed against the active trie and allowlist:

```sh
dns_blocker --check analitik.turkiye.gov.tr
```

`CFG_BLOCKLIST_TIER` selects the tier a build downloads. The same asset name is
used for the download and digest lookup, so a run cannot fetch one tier and
verify another. After selecting the digest, the daemon hashes the active mapped
trie and skips the asset transfer when the bytes match.

To change the tier without rebuilding, write the name into `/etc/dns_blocker/tier`
and restart:

```sh
echo aggressive-nsfw-tif-gambling > /etc/dns_blocker/tier
systemctl restart dns_blocker
```

If the file is absent, the daemon uses `CFG_BLOCKLIST_TIER`. An invalid value is
reported once on `stderr` and ignored. A valid tier with no published trie stops
the sync and leaves the current list in place. `dns_blocker --status` reports
the selected tier.

During an update, `/run` holds the live trie and a staging copy. Allow twice the
trie size, and keep each trie below `CFG_BLOCKLIST_MAX_BYTES`.
`CFG_FETCH_TIMEOUT_MS` gives each HTTPS transfer one deadline across redirects
and response-read retries, ten minutes by default. On expiry, the daemon removes
the staging copy and retries after `CFG_SYNC_RETRY_MS`, fifteen minutes by
default.

To install one by hand, download the trie and the digest into a staging
directory on the same tmpfs as `CFG_BLOCKLIST_PATH`, check that one line, then
rename it into place:

```sh
cd /run/dns_blocker/update
grep '  dns_blocker-blocklist-standard.trie$' dns_blocker-blocklist.sha256 \
  | sha256sum -c
mv dns_blocker-blocklist-standard.trie /run/dns_blocker/blocklist.trie
```

Rename the trie to `CFG_BLOCKLIST_PATH` only after verification. The rename
keeps a complete old file in place until the new file is ready. The daemon uses
the embedded list when the mapped file is absent or its header is invalid. It
bounds every lookup inside a mapped body, but checksum verification is what
rejects body corruption.

The binary can carry a list of its own, for a device that never syncs. This is
the immutable build: the compiled-in list is the whole policy and changing it
means writing a new image. The build compiles the list with `mkblocklist -c`,
which writes the trie as a C array and links that into `.rodata`.

`EMBED_TIER` picks a published tier. The build downloads that tier's compiled
trie, checks it against the release digest and wraps it, so what gets linked is
the exact asset the release published:

```sh
make EMBED_TIER=compact
```

`EMBED_LIST` points at a domain list instead and wins over `EMBED_TIER`. A
`.gz` is expanded:

```sh
make EMBED_LIST=my-list.txt
```

Any tier can be embedded. The `compact` base is the one sized for it.

Both knobs are empty by default: a unit that syncs takes its list from a
release, and a list small enough to link without thinking about it blocks too
little to be worth trusting.

`CFG_BLOCKLIST_PATH` decides what that list is for. With a path, the mapped file
wins whenever it is there, and the compiled-in list covers a boot that has no
file yet. Set the path to `NULL` and the daemon reads no file at all: the
compiled-in list is the whole policy, it changes only by re-flashing, and the
device needs nothing from the network to filter. Embed the full list for that
build rather than the small one.

An empty `EMBED_LIST` ships without an embedded list. If the mapped file is
missing or unreadable and there is no embedded list either, the daemon says so
and forwards without filtering, because a resolver that fails closed takes the
network down with it.

## Upstream resolvers

`CFG_UPSTREAM_ADDRS` lists them, up to `CFG_MAX_UPSTREAMS`, as literal addresses
in preference order.

```c
#define CFG_UPSTREAM_ADDRS { "1.1.1.1", "8.8.8.8" }
```

A query goes to one of them, the one answering fastest. Selection is by measured
round trip alone, so a resolver that is consistently fastest receives
essentially every query and the others see only the probe. Configuring two
resolvers buys failover, not a split of the query stream. The daemon times a
resolver from the answers it gives,
and sends one small probe every `CFG_UPSTREAM_PROBE_MS` to one of the others, so
a resolver it is not using still gets measured. It sends no probe while nothing
is querying it. The first address in the list serves until the first
measurement arrives.

A resolver that stops answering is passed over for `CFG_UPSTREAM_DOWN_MS` and a
query that timed out is retried against a different one. If all of them are
failing the daemon keeps forwarding to the best of them anyway.

The encrypted profile also needs one TLS authentication name for each address:

```c
#define CFG_UPSTREAM_ADDRS     { "1.1.1.1", "8.8.8.8" }
#define CFG_UPSTREAM_TLS_NAMES { "cloudflare-dns.com", "dns.google" }
#define CFG_UPSTREAM_DOH_PATHS { "/dns-query", "/dns-query" }
```

Those are the shipped defaults. **Every DoH endpoint has to answer HTTP/1.1**,
which is what this client speaks. Measured with `curl --http1.1`: Cloudflare,
Google and AdGuard return 200, Quad9 returns 505 because its DoH endpoint is
HTTP/2 only. Quad9 works as a DoT endpoint, so use it only with
`CFG_ENCRYPTED_USE_DOH` at 0. Verify a new endpoint against its real address
before making it a default: one that refuses the protocol fails every query it
is given.

The encrypted transport setting is:

| Setting | Transport |
|---|---|
| `CFG_ENCRYPTED_USE_DOH=1` | DoH on `CFG_DOH_PORT`, the default |
| `CFG_ENCRYPTED_USE_DOH=0` | DoT on `CFG_DOT_PORT` |

`CFG_TLS_CA_DER_PATH` names the DER trust bundle for the configured resolvers
and blocklist sync. The default sync connects to `raw.githubusercontent.com`,
`github.com`, `objects.githubusercontent.com` and
`release-assets.githubusercontent.com`. Build it with
`tools/make-trust-bundle.sh`, which collects only the roots those endpoints and
the configured resolvers chain to. The file is mapped read-only at startup and
must stay within `CFG_TLS_CA_MAX_BYTES`, which is 16 KiB by default against a
generated bundle of about 3 KB. DoH sends HTTP/1.1 POST requests
with a bounded response header. Client exchanges and blocklist fetches share six
TLS slots. A sync starts only when two slots are available and holds one until
the run ends. A query waits in its transaction slot when all six are busy and
gets `SERVFAIL` only if its deadline expires.

## Local names

The router hands out the leases, so this daemon never sees one. Give it the
names you care about instead, in the format `/etc/hosts` uses, at the path
`CFG_HOSTS_PATH` names:

```text
192.168.1.47   iPhone
192.168.1.10   nas printer
fd00::1        router
```

A name with no dot in it gets `CFG_LOCAL_DOMAIN` appended, so `iPhone` answers
as `iphone.lan`. The daemon serves `A`, `AAAA` and `PTR` from this file, before
the blocklist and before the cache.

Names in the local domain stay on the device. A name under `CFG_LOCAL_DOMAIN`
that the file does not list gets `NXDOMAIN` from the daemon rather than a query
to your upstream resolver. A known private reverse name is answered from the map.
An unknown IPv4 reverse name in `CFG_PTR_LOCAL_PREFIX_ADDR` with
`CFG_PTR_LOCAL_PREFIX_BITS` is sent to `CFG_PTR_ROUTER_ADDR`, which knows the
router's DHCP leases. Other private reverse names get `NXDOMAIN` here. Public
reverse names use the normal upstream route.

The conditional route is configured at build time:

```c
#define CFG_PTR_ROUTER_ADDR       "192.168.1.1"
#define CFG_PTR_ROUTER_PORT       53
#define CFG_PTR_LOCAL_PREFIX_ADDR "192.168.1.0"
#define CFG_PTR_LOCAL_PREFIX_BITS 24
```

Set `CFG_PTR_ROUTER_ADDR` to `NULL` to disable it.

## Build

The supported targets are:

| `ARCH` | Target |
|---|---|
| `x86_64` | 64-bit x86 |
| `x86` | 32-bit x86 |
| `aarch64` | 64-bit ARM |
| `armv7` | 32-bit ARMv7 with hard float |
| `armv6` | 32-bit ARMv6 with hard float |
| `riscv64` | 64-bit RISC-V |
| `loongarch64` | 64-bit LoongArch |
| `mips` | 32-bit big-endian MIPS32r2 |
| `mipsel` | 32-bit little-endian MIPS32r2 |

ARMv6 and ARMv7 are different targets.

```sh
make
make ARCH=armv6
make PROFILE=minimal
```

**A plain `make` is a development build, not a release one.** `CC` defaults to
`gcc`, so it links the host libc, which on most distributions is glibc. The
published binaries are static musl and come from the release workflow. To
reproduce one locally, name a musl compiler:

```sh
make CC=musl-gcc                        # static musl for the host
make ARCH=armv6 CC=arm-linux-musleabihf-gcc
```

Anything that depends on the libc has to be verified under musl before it is
claimed, because a glibc build can behave differently and does not ship.

A cross build also needs a native compiler, because the generator that compiles
the embedded list runs on the build host. `HOSTCC` names it and defaults to
`gcc`.

Every released target links static, and `-fstack-protector-strong` is always on.
`x86_64`, `x86` and `aarch64` also link position independent. ARMv7, ARMv6,
RISC-V, LoongArch and MIPS use static executables because their selected
toolchains do not produce a valid static PIE. The build reads the linked file
and stops if the result needs a loader.

The manually triggered `Binary release` workflow creates a dated tag such as
`binary-2026-08-09-31315414666-1` and publishes these assets:

| Asset | Contents |
|---|---|
| `dns_blocker-<arch>-<profile>.tar.gz` | Deployment package: daemon, probe, unit, installer, license files, and the trust tool of an encrypted build |
| `dns_blocker-<arch>-minimal` | Minimal profile daemon |
| `dns_blocker-<arch>-encrypted` | Encrypted profile daemon |
| `dns_blocker-<arch>.check` | Health probe |
| `dns_blocker.sha256` | SHA-256 digest for every asset above and the license files |
| `LICENSE` | This project's own terms |
| `THIRD_PARTY_LICENSES.md` | Terms of the code linked into the binaries |

Each binary is static musl. The release workflow builds and tests every
supported target, then unpacks and installs one package before it publishes the
release.

## Test

```sh
make test
```

This runs the unit tests and the end-to-end tests with AddressSanitizer and
UndefinedBehaviorSanitizer, then a short fuzz run against the message parser and
another against the compiled blocklist. `make fuzz` builds the libFuzzer targets
and needs clang.

`make test-static` builds a **subset** without sanitizers, using the shipped
flags so it cross-compiles: the wire, cache, message, verification, blocklist,
host-map, fetch, status and trust tests. The encrypted profile adds the DoH and
DoT state test and the real mbedTLS backend test. The rest of the suite, which
includes the server, arena, upstream and sync tests and the fuzz drivers, runs on
the host only.

`make live` runs two checks against the real network: the blocklist sync against
the published release, and DoH channel reuse against the configured resolvers.
Each one builds its own daemon, listens on port 15353 and keeps its files under
`build/live`. They need `dig` and outbound HTTPS, so they sit outside `make
test` and run weekly in CI.

CI runs the host and encrypted tests, links both profiles and fuzzes both
drivers on the host against a corpus that stays between runs. Alpine target
toolchains build six targets in containers. Zig builds LoongArch and both MIPS
byte orders. QEMU runs each non-x86 target on its own instruction set, so each
binary is known to execute and pass the static subset there, byte order on
big-endian MIPS included. That does not extend to exact CPU behaviour: generic
ARMv6 emulation does not reproduce ARM1176 alignment trapping, which still needs
a real board.

## Install

The daemon makes `/run/dns_blocker` at start-up when its account may write to
`/run`. The directory holds the synced list and the staging file that is renamed
onto it, and a tmpfs loses it at every boot.

### From a release package

Every binary release publishes `dns_blocker-<arch>-<profile>.tar.gz`. It holds
the daemon, the health probe, the systemd unit, an installer and both license
files. An encrypted package also carries the trust bundle tool and the
configuration that build was compiled against:

```sh
tar -xzf dns_blocker-armv6-encrypted.tar.gz
cd dns_blocker-armv6-encrypted
sha256sum -c SHA256SUMS
sudo sh install.sh
```

`install.sh` checks the digests itself and refuses a package that does not
match. It writes the daemon and the probe to `/usr/local/sbin`, the unit to
`/etc/systemd/system` and the license files to `/usr/local/lib/dns_blocker`,
then prints the commands that generate the trust bundle and start the service.
It starts nothing. `--destdir DIR` stages the same layout under another root,
and `INSTALL.md` inside the package covers the rest.

`make package` builds the same archive from a checkout.

### Under `init`

[`init`](https://github.com/SideQuestLabsX/init) runs the daemon as a generic
task. Install the binary as an `always` task, and the health probe beside it
under the name the supervisor expects:

```sh
install -Dm755 build/armv6-encrypted/dns_blocker /tasks/always/dns_blocker
install -Dm755 build/armv6-encrypted/dns_blocker.check /tasks/always/dns_blocker.check
install -dm755 /etc/dns_blocker
```

Port 53 and the query stream are per-task settings in `init`'s `config.h`:

```c
static const TaskRule TASK_RULES[] =
{
    /* bit 10 is CAP_NET_BIND_SERVICE */
    { .name = "dns_blocker", .uid = 65534, .capMask = CAP_BIT(10),
      .flags = RULE_CRITICAL, .outPolicy = LOGP_DROP },
    { .name = NULL },
};
```

`capMask` is retained across `execve`, so the daemon binds port 53 without
root. `outPolicy = LOGP_DROP` discards `stdout`, which carries one line per
answered query and names every domain every device resolved. `stderr` keeps the
shipped route and carries the operational messages. The probe runs with the
task's identity and capabilities, so it needs no entry of its own.

`RULE_CRITICAL` gates the hardware watchdog, so a device whose only purpose is
DNS reboots when this task stays unhealthy. Leave the flag out where the device
does other work.

A task rule with a `uid` also decides who owns the runtime directory. The
daemon creates `/run/dns_blocker` at start-up only where its own account may
write to `/run`, which for an unprivileged `uid` means a `boot` task creates it
first:

```sh
#!/bin/sh
mkdir -p /run/dns_blocker
chown 65534:65534 /run/dns_blocker
chmod 0750 /run/dns_blocker
```

Without the directory the daemon still resolves and filters. Only the blocklist
sync fails, and it says so on `stderr`.

### Under systemd

`deploy/dns_blocker.service` runs the daemon under systemd 247 or later. A
release package installs it. From a checkout, put the binary and the runtime
files where the unit expects them:

```sh
sudo install -Dm755 build/x86_64-encrypted/dns_blocker /usr/local/sbin/dns_blocker
sudo install -Dm644 deploy/dns_blocker.service /etc/systemd/system/dns_blocker.service
sudo install -dm755 /etc/dns_blocker
```

**Install the trust bundle before starting the unit.** The encrypted profile
refuses to start without it, and the unit restarts on failure, so the daemon
would fail several times a second until systemd gives up on it:

```sh
sh tools/make-trust-bundle.sh build/ca.der
sudo install -Dm644 build/ca.der /etc/dns_blocker/ca.der
sudo systemctl enable --now dns_blocker
```

The `minimal` profile needs no bundle and can be started straight away.

Local names go in `/etc/dns_blocker/hosts`, and the daemon starts without that
file.

#### The trust bundle

`tools/make-trust-bundle.sh` reads the resolvers out of `src/config.h`, adds the
hosts the blocklist sync downloads from, collects only the roots those endpoints
chain to and writes concatenated DER. It verifies every one of them against the
result before writing it, and refuses to write a bundle above
`CFG_TLS_CA_MAX_BYTES`.

Four roots and about 3 KB against a 16 KiB cap, on the shipped defaults. Do not
substitute a system CA store: those run past 180 KB and the daemon refuses them,
naming the size and the cap.

An encrypted release package carries the same tool at
`/usr/local/lib/dns_blocker/make-trust-bundle.sh`, with `trust-bundle.env`
beside it. The tool reads the cap and the host list from that file when there is
no `src/config.h`, so a packaged install needs no checkout.

**Roots rotate.** Regenerate the bundle after changing an upstream, and whenever
the blocklist sync and DoH begin failing together, because one stale bundle
breaks both and each reports only a TLS failure. Restart the daemon afterwards.

If the daemon exits at startup it names which of the four cases it hit:

| Message | Meaning |
|---|---|
| `no such file` | The bundle is not at `CFG_TLS_CA_DER_PATH` |
| `the file is empty` | It was created but never written |
| `is N bytes against a M byte cap` | A whole store, or too many hosts. Cut hosts or raise the cap and the TLS arena |
| `the file could not be read` | Wrong permissions, or the path is a directory |

| Question | Answer |
|---|---|
| Which account | `DynamicUser=yes`. There is no account to create |
| Port 53 without root | `AmbientCapabilities=CAP_NET_BIND_SERVICE` |
| Who makes `/run/dns_blocker` | `RuntimeDirectory=dns_blocker`, owned by the service |
| The synced list after a restart | Kept, through `RuntimeDirectoryPreserve=yes` |
| The synced list after a reboot | Gone with the tmpfs, so the embedded list filters until the next sync |

The unit sends `stdout` to `/dev/null`, because it carries one line per answered
query and names every domain every device resolved. Set
`StandardOutput=journal` to keep that stream, or build with
`FEATURE_QUERY_LOG=0` to remove it from the binary. `stderr` carries the
operational messages and goes to the journal either way.

To run the daemon by hand instead, create `/run/dns_blocker` yourself and give
the binary the capability once:

```sh
sudo setcap cap_net_bind_service=+ep /usr/local/sbin/dns_blocker
```

[`init`](https://github.com/SideQuestLabsX/init) supervises the daemon as a
generic task and needs none of this.

## Status

The daemon keeps its current state in a small file at `CFG_STATUS_PATH`, beside
the blocklist. Reading it needs no signal, no port and no restart:

```sh
sudo dns_blocker --status
```

The supplied unit runs under `DynamicUser=yes` with `RuntimeDirectoryMode=0750`
and `UMask=0077`, so the segment is readable only by the daemon's transient user
and by root. Drop `sudo` only if you have relaxed one of those.

```text
pid         941
uptime      2 s
queries     4, hits 1, blocked 0, local 0, forwarded 3, failed 0
refused     malformed 0, truncated 0, connections 0, evicted 0, retries 0
deferred    0, waited for a free encrypted channel
channels    opened 1, reused 2, stale 0
cache       hits 1, misses 3, inserts 3, evictions 0, refused 0
blocklist   mapped, 2717008 bytes, tier standard
sync        idle, next in 3600 s, installed 2717008 bytes, attempts 1, downloaded 2717344 bytes
latency     service, n 4, min 41 us, mean 6.85 ms, p50 52 us, p90 27.30 ms, p99 27.30 ms, max 27.30 ms
upstream    1.1.1.1:443 doh, 27 ms, queries 3, failures 0, rejected 0, probes 0
latency       round trip, n 3, min 24.00 ms, mean 27.00 ms, p50 26.62 ms, p90 29.00 ms, p99 29.00 ms, max 29.00 ms
upstream    8.8.8.8:443 doh, unmeasured, queries 0, failures 0, rejected 0, probes 0
latency       round trip, no samples
```

Pass a path to read a segment somewhere else: `dns_blocker --status /run/x`.

`blocklist` shows the active list and selected tier. `sync` gains the reason
when the last attempt failed, which is the only place to see it without the
daemon's `stderr`:

```text
sync        idle, next in 780 s, installed 2717008 bytes, attempts 4, downloaded 2717344 bytes, the digest did not match
```

`installed` is the size of the live list and says the same thing whether an
attempt downloaded it or skipped it. `attempts` and `downloaded` separate the
two: an attempt that finds the published digest already matching the live list
stops after the listing, so it adds a few hundred bytes rather than a whole
trie.

`latency` uses microseconds below one millisecond. The minimum, mean and maximum
are exact. Histogram percentiles have up to one part in eight of error.
`service` includes local, cached and forwarded answers.

The same binary reads and writes it, so a reader can never hold a stale idea of
the layout. It maps the file read-only and exits, which cannot disturb a running
daemon. The header carries a version, and a reader refuses a segment it does not
recognise instead of printing nonsense.

The daemon writes a snapshot every `CFG_STATUS_PERIOD_MS` and once more on the
way out, so the file also says how a stopped daemon left things. It is on a
tmpfs and a reboot takes it.

Log lines and this file answer different questions. `stdout` and `stderr` are a
stream of events for whatever drains them. This is the current state, and
nothing has to be kept or parsed to sample it.

The file follows the directory it lives in: an operator who can read
`/run/dns_blocker` can read the status.

### Sampling it over days

`tools/soak.sh` reads the segment on a timer and writes one row a sample:

```sh
sudo sh soak.sh --interval 300 --out /persist/soak.tsv
```

| Option | Meaning |
|---|---|
| `--binary PATH` | The daemon to read through. Default `dns_blocker` |
| `--status PATH` | A segment somewhere other than the compiled default |
| `--interval S` | Seconds between samples. Default 60 |
| `--duration S` | Stop after this long. Default runs until interrupted |
| `--out FILE` | The table. Default `soak.tsv`, with the full reports beside it |
| `--cap BYTES` | `CFG_BLOCKLIST_MAX_BYTES` of the build, for the trie margin |

Ending it with Ctrl-C still prints the summary: queries, channel reuse, cache
rate, trie size against the cap and resident memory, each as the change across
the run. The script sends the daemon nothing and writes nowhere the daemon
reads. Copy it to the device. The release package does not carry it.

Counters are cumulative since start-up, so a restart resets them. The summary
says when uptime went backwards, and when the pid in the segment has no process
behind it.

## Health probe

`make check` builds `dns_blocker.check`. This small companion program resolves
a known-good name against `127.0.0.1:53`, examines the response and exits 0 or
non-zero. It exercises the socket, the parser, the cache and the response path
together, so it also finds a hang in any one of them. Any supervisor that runs
an exec probe can use it.

## Scope

This daemon prevents DNS-layer interference, such as a hijacked or poisoned
resolver. Authenticated DoH or DoT protects traffic between this daemon and the
upstream resolver.

This daemon cannot prevent SNI-layer blocking, because no traffic other than
DNS reaches the device. If `dig @1.1.1.1 <site>` gives the correct address and
the site still fails to load, the block is at the TLS layer. Use a tool in the
forwarding path, such as [zapret](https://github.com/bol-van/zapret) on the
router.

## Related

[`init`](https://github.com/SideQuestLabsX/init) is a freestanding init system
that can supervise this daemon. The two repositories have no build dependency
on each other, and `dns_blocker` also runs under systemd or from a shell.

## License

The source in this repository is [The Unlicense](LICENSE), public domain.

The published artifacts also contain third party work.
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) holds the full text of every
license involved.
