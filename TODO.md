# tordnsel wishlist

## Done in 0.2.0

See [ChangeLog](ChangeLog).

- [x] builds with current GHC (9.4 and newer) and libraries
- [x] works with current Tor (0.4.8/0.4.9): NEWCONSENSUS, controller-mapped
  `.exit` exit tests, current descriptor and policy syntax
- [x] query types 2 ("list") and 3 ("me") from
  [torel-design.md](doc/torel-design.md)
- [x] a web interface providing the same data as the DNS interface, including
  a check.torproject.org-style `/api/ip` and `/torbulkexitlist`
- [x] EDNS(0), TXT records, QNAME-minimisation-friendly empty non-terminals
- [x] more input validation on DNS queries
- [x] an end-to-end test against a chutney network

## Done in 0.2.2

- [x] SAFECOOKIE authentication to the control port
- [x] DNS over TCP (RFC 7766) and a per-client response rate limit for UDP
- [x] property tests for the parsers of untrusted input

## Done in 0.3.0

- [x] the Tor Project's form of query, `{IP}.{zone}` with fingerprints in TXT
- [x] honour X-Forwarded-For from a configured reverse proxy in the web
  interface
- [x] EDNS Client Subnet for "me" queries arriving through public resolvers
- [x] Prometheus-style metrics
- [x] fixes for the problems found in an audit of 0.2.2 (control port,
  exit test cookies, connection limits, file handling)

## Done in 0.4.0

- [x] Tor's control and SOCKS ports over Unix sockets (as Debian's tor
  offers them) and IPv6
- [x] fixes for the problems found in an audit of 0.3.0 (privilege dropping,
  exit test listener limits, DNS amplification, stored test results,
  statistics socket)

## Done in 0.4.1

- [x] fixes for the problems found in an audit of 0.4.0 (DNS decoding and
  exit policy evaluation costs, web connection limits, reconfigure socket)
- [x] Debian packaging (tordnsel on Salsa)

## Done in 0.4.2

- [x] fixes for the problems found in an audit of 0.4.1 (list queries'
  cost, masks that aren't prefixes, bulk lists worked out per request)
- [x] metrics for complex exit policies and relays per exit address

## Done in 0.5.0

- [x] answer UDP queries with several workers
- [x] tell descriptors' addresses from exit tests' in `/api/v1/exit`, and let
  the operator exclude addresses from exit tests (`ExitTestIgnoreAddress`)
- [x] optionally list only relays the consensus says are running
  (`RequireRunningFlag`)

## Done in 0.5.1

- [x] fixes from an audit of 0.5.0: keep answers to `/torbulkexitlist` with
  parameters; limit connections per network at several prefix lengths;
  rate-limit UDP before queueing; count TCP connections across
  reconfiguration; ignore descriptors from the future

## Done in 0.6.0

- [x] IPv6 from descriptors: list exits at the IPv6 addresses their
  descriptors advertise (the first `or-address`), by their `ipv6-policy` summaries
- [x] accept nibble-format IPv6 addresses in queries (RFC 5782), over DNS
  and HTTP
- [x] "me" queries and `/api/ip` from IPv6 hosts
- [x] listen on several addresses (IPv4 and IPv6) for DNS and HTTP
- [x] IPv6 networks in address patterns; wider rate limit buckets when the
  table is full; exit addresses by family in the metrics

## Still to do

- [ ] IPv6 exit tests (an IPv6 test listener and destination; SOCKS requests
  for IPv6 addresses; IPv6 lines in the stored results;
  `ExitTestIgnoreAddress` for IPv6). Check first that `.exit` mapping works
  for IPv6 destinations and how `SocksPort`'s `IPv6Traffic` defaults
- [ ] list a relay's IPv6 address only if the consensus has it (an "a" line):
  a descriptor can advertise any address, and only authorities with IPv6
  connectivity check it. Tell first how many authorities do, and what a relay
  without the line means then
- [ ] a per-client request rate limit for the web interface
- [ ] reserve enough file descriptors for every web and DNS over TCP
  connection when the limit is low (128 of each are allowed, 96 reserved)
- [ ] stop exit tests from listing addresses that aren't the exit's own
  (an exit chooses where a test is answered from, so this needs more than
  seeing an address twice; until then, `ExitTestIgnoreAddress` and the
  sources in `/api/v1/exit`)
- [ ] persist the network state (not only exit test results) across restarts,
  so that answers are available before Tor has delivered all descriptors
- [ ] don't trust the local running environment to be sane or safe
