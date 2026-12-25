# TorDNSEL: A Tor DNS-based Exit List

[![CI](https://github.com/mhatta/tordnsel/actions/workflows/ci.yml/badge.svg)](https://github.com/mhatta/tordnsel/actions/workflows/ci.yml)
[![Latest tag](https://img.shields.io/github/v/tag/mhatta/tordnsel?sort=semver&label=release)](https://github.com/mhatta/tordnsel/tags)
[![Debian unstable](https://img.shields.io/debian/v/tordnsel/unstable?label=debian%20unstable)](https://tracker.debian.org/pkg/tordnsel)
[![GHC](https://img.shields.io/badge/GHC-9.4%E2%80%939.14-5e5086?logo=haskell)](tordnsel.cabal)
[![License: public domain](https://img.shields.io/badge/license-public%20domain-blue)](LICENSE)

TorDNSEL answers, over DNS and HTTP, the question "which Tor exit nodes will
connect to me?" Rather than listing every Tor relay, it only lists the exits
whose exit policy actually permits connections to the service asking. The
design and its rationale are in [doc/torel-design.md](doc/torel-design.md);
the man page ([doc/tordnsel.8](doc/tordnsel.8)) documents every option.

## Queries

Assume our `ZoneOfAuthority` is `exitlist.example.com`. Addresses in names are
reversed, as in other DNSBLs. A listed name has an A record of `127.0.0.2` (and
a TXT record explaining why); an unlisted name is NXDOMAIN. Queries outside our
zone are REFUSED.

### Type 1, "ip-port"

```
{IP1}.{port}.{IP2}.ip-port.exitlist.example.com
```

Listed iff there is a Tor exit at IP1 that permits connections to port on IP2.
E.g. `1.0.0.10.80.4.3.2.1.ip-port.exitlist.example.com` asks whether 10.0.0.1
is a Tor exit that allows connections to 1.2.3.4:80. A service at
w.x.y.z:9999 would configure `9999.z.y.x.w.ip-port.exitlist.example.com` as
its DNSBL.

### Type 2, "list"

```
{IP}.{listname}.list.exitlist.example.com
```

Listed iff IP is a Tor exit permitting connections to any member of a list
defined by the operator, e.g.

```
ExitList examplenet 192.0.2.10:6667,6697 198.51.100.0/24:6660-6669
```

### "exit", the Tor Project's form

```
{IP}.exitlist.example.com
```

Listed iff IP is a Tor exit at all (its exit policy permits connections
somewhere). The TXT records give the fingerprints of the relays exiting from
IP. This is the form of the Tor Project's exit list service
(`dnsel.torproject.org`), so TorDNSEL can stand in for it.

### Type 3, "me"

```
{IP}.{port}.me.exitlist.example.com
```

Listed iff IP is a Tor exit permitting connections to port on the host that
sent the query (which is the recursive resolver, if one is used, unless it
passes on its client's network with the EDNS client subnet option, RFC 7871).
Answers are sent with a TTL of 0 so that resolvers don't share them.

`127.0.0.2` is always listed, for testing your setup (RFC 5782).

### IPv6

The addresses in these queries may also be IPv6 addresses, written as RFC 5782
says: 32 labels of one hex digit each, least significant first, as in
`ip6.arpa`. E.g. 2001:db8::14 is

```
4.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.exitlist.example.com
```

A relay is listed at the IPv6 address its descriptor advertises, and at those
[exit tests over IPv6](#configuring-tordnsel) showed it exiting from, if its IPv6
exit policy summary (`ipv6-policy`) accepts connections to the port asked
about (or to some port, for the "exit" form). An IPv6 exit address can only
reach IPv6 destinations, and relays summarise their IPv6 exit policies by port
only, so "ip-port" needs two IPv6 addresses, "me" needs an IPv6 client, and
there are no IPv6 "list" queries. `::ffff:7f00:2` is always listed.

### HTTP interface

The HTTP interface (enabled with `HTTPListenAddress`) serves the same data:

| Request | Answer |
| --- | --- |
| `GET /api/v1/ip-port?ip=IP1&port=PORT&dest=IP2` | Type 1 query |
| `GET /api/v1/list?ip=IP&list=NAME` | Type 2 query |
| `GET /api/v1/lists` | The configured lists |
| `GET /api/v1/me?ip=IP&port=PORT` | Type 3 query |
| `GET /api/v1/exit?ip=IP` | "exit" query, with the relays' fingerprints and where the address comes from |
| `GET /metrics` | Prometheus metrics, for `HTTPMetricsAllowFrom` clients |
| `GET /api/ip` | `{"IsTor":...,"IP":...}` like check.torproject.org |
| `GET /torbulkexitlist[?ip=IP[&port=PORT]][&family=4\|6\|any]` | Exit addresses, one per line (IPv4 unless `family` says otherwise) |
| `GET /exit-addresses[?family=4\|6\|any]` | Results of active exit tests (over IPv4 unless `family` says otherwise) |

The addresses may be IPv4 or IPv6, as for DNS. To serve DNS or HTTP over both
IPv4 and IPv6, give `DNSListenAddress` or `HTTPListenAddress` twice.

Behind a reverse proxy, set `HTTPTrustedProxy` to the proxy's address so that
`/api/ip` and `/api/v1/me` see the real client (from `X-Forwarded-For`), and
`HTTPPublicAddress` to its public address. Each client network may make 100
requests per second (`HTTPRateLimit`); more are answered 429.

## Building

TorDNSEL is written in Haskell. It builds with GHC 9.4 or newer (tested with
9.4.7 and 9.10.3; see [.github/workflows/ci.yml](.github/workflows/ci.yml) for
the CI matrix) and cabal-install 3.8 or newer:

```sh
cabal update
cabal build
cabal test
cabal install --installdir=/usr/local/bin
```

On Debian or Ubuntu you can also build with the distribution's packages only,
without Hackage access, using the Setup script:

```sh
apt-get install ghc libghc-network-dev libghc-conduit-dev \
  libghc-conduit-extra-dev libghc-cryptohash-sha256-dev libghc-hunit-dev \
  libghc-quickcheck2-dev
runhaskell Setup.hs configure --enable-tests
runhaskell Setup.hs build
runhaskell Setup.hs test
runhaskell Setup.hs copy        # installs to /usr/local by default
```

No C libraries beyond libc are needed (libcrypto is no longer used).

## Configuring Tor

TorDNSEL needs a Tor client (0.4.8 or newer is tested) with a control port
and, for active testing, a SOCKS port, e.g. in the torrc:

```
ControlPort 9051
CookieAuthentication 1
SocksPort 9050
```

The control port and the SOCKS port may also be Unix sockets
(`ControlSocket`, `SocksPort unix:`); TorDNSEL connects to them with
`TorControlAddress unix:/path` and `TorSocksAddress unix:/path`. Debian's
tor package offers both, readable by the `debian-tor` group, so with it no
change to the torrc is needed:

```
TorControlAddress unix:/run/tor/control
TorSocksAddress unix:/run/tor/socks
```

and run TorDNSEL in the `debian-tor` group (`SupplementaryGroups=debian-tor`
in the systemd unit).

The cookie file must be readable by the TorDNSEL user (or use
`HashedControlPassword` with TorDNSEL's `TorControlPassword`). TorDNSEL
authenticates with SAFECOOKIE, never sending the cookie itself, and refuses
to authenticate if Tor can't prove it knows the cookie too. (Password
authentication sends the password to whatever listens on the control port,
so prefer the cookie.) TorDNSEL turns
on `FetchUselessDescriptors` and `FetchDirInfoEarly` while it is connected, so
that Tor downloads every router descriptor, and `AllowNonRFC953Hostnames` if it
tests exits over IPv6 (Tor wouldn't let it choose the exit otherwise).

## Configuring TorDNSEL

Copy [config/tordnsel.conf.sample](config/tordnsel.conf.sample). At the very
least, you'll need to uncomment and modify `ZoneOfAuthority`, `DomainName`,
`SOARName`, `StateDirectory`, `RuntimeDirectory`, and probably
`DNSListenAddress`. Delegate the zone to the host running TorDNSEL with an NS
record in the parent zone. TorDNSEL answers over UDP and TCP on that address,
so let both through your firewall. `DNSRateLimit` (100 queries a second by
default) limits the UDP responses to each client network, against reflection
attacks, and ANY queries get a single record (RFC 8482); see the man page.

To run exit tests, you'll need to specify at least `EnableActiveTesting`,
`TestListenAddress`, and `TestDestinationAddress`. The test destination must
be reachable from the Internet; Tor exits connect to it. To test exits over IPv6
as well, give the last two twice, with an IPv4 and an IPv6 address:

```
TestListenAddress 192.0.2.1:80,443
TestListenAddress [2001:db8::1]:80,443
TestDestinationAddress 192.0.2.1:80,443
TestDestinationAddress [2001:db8::1]:80,443
```

Load a config file with the `-f` option. Options listed in
`tordnsel.conf.sample` can also be specified on the command line, where they
override the config file:

```sh
tordnsel -f /etc/tordnsel.conf --ZoneOfAuthority exitlist.example.com
```

Check a configuration with `--verify-config`; reload it with SIGHUP or, from
inside a chroot, with `tordnsel --reconfigure RUNTIMEDIR < tordnsel.conf`.

TorDNSEL needs an accurate system clock, so run an NTP client.

## Running TorDNSEL

With systemd, see [contrib/tordnsel.service](contrib/tordnsel.service). A SysV
init script is in
[contrib/tordnsel-init.d-script.sample](contrib/tordnsel-init.d-script.sample).
Either way:

```sh
cp config/tordnsel.conf.sample /etc/tordnsel.conf
$EDITOR /etc/tordnsel.conf
adduser --system --group --no-create-home --home /var/lib/tordnsel tordnsel
mkdir -p /var/lib/tordnsel
```

## Testing against a private Tor network

[tests/integration/](tests/integration/) contains a chutney network definition
and a script that starts it, runs TorDNSEL with active testing, and checks the
DNS and HTTP answers. See [tests/integration/README.md](tests/integration/README.md).

## Limitations

A relay's descriptor may advertise an IPv6 address that isn't the relay's, and
by default the relay is listed there, so take care when blocking by IPv6
answers. The directory authorities that have IPv6 connectivity check these
addresses; `RequireConsensusIPv6 True` lists only those that they confirm, at
the risk of leaving some exits out. An exit can also answer an exit test from
someone else's address: see `ExitTestIgnoreAddress` in the man page, and
[TODO.md](TODO.md).
