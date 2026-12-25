#!/usr/bin/env bash
# End-to-end test of TorDNSEL against a private Tor network built with
# chutney: start the network, run TorDNSEL with active exit testing, and check
# the answers of the DNS and HTTP interfaces.
#
# usage: tests/integration/run.sh CHUTNEY_DIR TORDNSEL_BINARY
#
# Needs tor and tor-gencert, python3 with the modules chutney needs (see
# tests/integration/README.md), dig, curl and iproute2. The addresses
# 10.200.0.{1,11,12,13,99} are added to the loopback interface, which needs
# root; set SUDO=sudo to run just that step with sudo. Set KEEP=1 to keep the
# working directory (logs, Tor data) afterwards.
#
# If the host has IPv6 (even if only on the loopback interface), exit tests
# are made over IPv6 as well, with 2001:db8::{1,99} on that interface. Without,
# those checks are skipped, unless REQUIRE_IPV6=1 says that they mustn't be.

# -E makes the ERR trap below fire for failures inside functions too.
set -Eeuo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 CHUTNEY_DIR TORDNSEL_BINARY" >&2
  exit 64
fi

here=$(cd "$(dirname "$0")" && pwd)
chutney_src=$(cd "$1" && pwd)
tordnsel=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
work=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/tordnsel-it.XXXXXX")" && pwd -P)
dns_port=${DNS_PORT:-15353}
http_port=${HTTP_PORT:-18080}
zone=exitlist.example.com
td_pid=
failures=0

log() { printf '%s\n' "$*" >&2; }

cleanup() {
  [ -n "$td_pid" ] && kill "$td_pid" 2>/dev/null || true
  if [ -d "$work/chutney" ]; then
    (cd "$work/chutney" && chutney_cmd stop >/dev/null 2>&1) || true
  fi
  if [ "${KEEP:-0}" = 1 ]; then
    log "Kept $work"
  else
    rm -rf "$work"
  fi
}
trap cleanup EXIT
trap 'log "Failed at line $LINENO: $BASH_COMMAND"' ERR

# logged NAME COMMAND...: run COMMAND with its output appended to
# $work/NAME.log; if it fails, show the end of that log.
logged() {
  local name=$1
  shift
  if ! "$@" >>"$work/$name.log" 2>&1; then
    log "\"$*\" failed; the end of $work/$name.log:"
    tail -n 30 "$work/$name.log" | sed 's/^/      /' >&2
    return 1
  fi
}

# Tor won't bind a Unix socket whose path doesn't fit in sun_path (108 bytes
# on Linux, 104 on the BSDs, including the terminating NUL), and chutney puts
# each node's control socket deep inside our working directory. When the path
# is too long every tor fails to start with nothing but "exit 1" from chutney,
# so check before starting.
sock=$work/chutney/net/nodes.0000000000/000ea/control
if [ "${#sock}" -gt 103 ]; then
  log "The working directory $work is too long for Tor's control sockets"
  log "(e.g. $sock is ${#sock} bytes; at most 103 work everywhere)."
  log "Set TMPDIR to a directory with a shorter path, e.g. TMPDIR=/tmp."
  exit 69
fi

# wait_for DESCRIPTION SECONDS COMMAND...
wait_for() {
  local what=$1 secs=$2
  shift 2
  for _ in $(seq "$secs"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  log "Timed out waiting for $what."
  return 1
}

# check DESCRIPTION EXPECTED ACTUAL
check() {
  if [ "$2" = "$3" ]; then
    printf 'ok    %s\n' "$1"
  else
    printf 'FAIL  %s\n      expected: %s\n      got:      %s\n' "$1" "$2" "$3"
    failures=$((failures + 1))
  fi
}

dns() { # dns NAME [TYPE [DIG-OPTIONS...]] -> "STATUS answers..."
  local name=$1 type=${2:-A}
  shift; [ $# -gt 0 ] && shift
  dig +norec +time=2 +tries=2 "$@" -p "$dns_port" @127.0.0.1 "$name" "$type" |
    awk '/status:/ { s = $6; sub(",", "", s) }
         /^[^;].*IN[ \t]+(A|TXT)[ \t]/ { a = a " " $NF }
         END { print s a }'
}

# nibbles IPV6-ADDRESS -> the address as RFC 5782 (and ip6.arpa) writes it
nibbles() {
  python3 -c 'import ipaddress, sys
print(".".join(reversed(ipaddress.ip_address(sys.argv[1]).packed.hex())))' "$1"
}

# getconf_tor OPTION -> its value in the client's Tor
getconf_tor() {
  python3 - "$control_port" "$client/control_auth_cookie" "$1" <<'EOF'
import socket, sys
port, cookie, option = sys.argv[1:]
conn = socket.create_connection(("127.0.0.1", int(port))).makefile("rwb")
for command in ["AUTHENTICATE " + open(cookie, "rb").read().hex(), "GETCONF " + option]:
    conn.write(command.encode() + b"\r\n")
    conn.flush()
    reply = conn.readline().decode().strip()
print(reply.partition("=")[2])
EOF
}

http() { curl -s --noproxy '*' "http://127.0.0.1:$http_port$1"; }

log "Preparing chutney in $work."
cp -r "$chutney_src" "$work/chutney"
cd "$work/chutney"
# Add our network definition and torrc templates. In some versions of
# chutney networks/ and torrc_templates/ are symbolic links to directories
# elsewhere in the tree, so copy into wherever they really are (never into
# the original chutney clone).
for d in networks torrc_templates; do
  if [ -L "$d" ]; then
    target=$(readlink -f "$d")
    case "$target" in
      "$work"/*) ;;
      *) rm "$d"; cp -r "$target" "$d"; target=$PWD/$d ;;
    esac
  else
    target=$PWD/$d
  fi
  mkdir -p "$target"
  cp -r "$here/chutney/$d/." "$target/"
done
# Python 3.13 removed cgitb, which older chutney uses for nicer tracebacks.
# (grep finds nothing in newer chutney; with pipefail that must not stop us.)
for f in $(grep -rlx 'import cgitb' lib 2>/dev/null || true); do
  sed -i 's/^import cgitb$/try:\n    import cgitb\nexcept ImportError:\n    cgitb = None/;
          s/^cgitb.enable(format="plain")$/if cgitb: cgitb.enable(format="plain")/' "$f"
done
# Don't require IPv6 on the test host.
for f in torrc_templates/relay-non-dir.tmpl torrc_templates/relay-non-exit.tmpl; do
  if [ -f "$f" ]; then
    sed -i 's/^OrPort \$orport$/OrPort $orport IPv4Only/;
            s/^DirPort \$dirport$/DirPort $dirport IPv4Only/' "$f"
  fi
done

# Older chutney needs the asyncore/asynchat modules removed in Python 3.12.
if grep -rqE '^[[:space:]]*import (asyncore|asynchat)' lib 2>/dev/null &&
   ! python3 -c 'import asyncore, asynchat' 2>/dev/null; then
  log "chutney needs asyncore and asynchat; on Debian: apt install python3-pyasyncore python3-standard-asynchat"
  exit 69
fi

log "Adding test addresses to the loopback interface."
for a in 1 11 12 13 99; do
  ip -4 addr show dev lo | grep -q "inet 10\.200\.0\.$a/" ||
    ${SUDO:-} ip addr add "10.200.0.$a/32" dev lo
done

ipv6=1
for a in 1 99; do
  [ -e /proc/net/if_inet6 ] &&
    { ip -6 addr show dev lo | grep -q "inet6 2001:db8::$a/" ||
      ${SUDO:-} ip -6 addr add "2001:db8::$a/128" dev lo nodad; } || ipv6=0
done
if [ "$ipv6" = 0 ]; then
  log "This host has no IPv6; not testing exits over IPv6."
  if [ "${REQUIRE_IPV6:-0}" = 1 ]; then exit 69; fi
fi

export CHUTNEY_TOR=${CHUTNEY_TOR:-$(command -v tor)}
export CHUTNEY_TOR_GENCERT=${CHUTNEY_TOR_GENCERT:-$(command -v tor-gencert)}
export CHUTNEY_DATA_DIR=$work/chutney/net
# chutney's command line changed: older versions take the network file with
# every command, newer ones load it once with "init" and take --data-dir.
if ./chutney --help 2>/dev/null | grep -q -- '--data-dir'; then
  new_cli=1
  chutney_cmd() { ./chutney --data-dir "$CHUTNEY_DATA_DIR" "$@"; }
else
  new_cli=0
  chutney_cmd() { ./chutney "$@" networks/tordnsel; }
fi
mkdir -p "$CHUTNEY_DATA_DIR"
rm -rf "$CHUTNEY_DATA_DIR"/nodes*

# Our relays listen on 10.200.0.0/24; newer chutney only binds non-loopback
# addresses it is told to trust. Older chutney ignores these variables.
export CHUTNEY_TRUSTED_NETWORKS=10.200.0.0/24
export CHUTNEY_DISABLE_IPV6=1

log "Starting the Tor network."
if [ "$new_cli" = 1 ]; then
  logged chutney ./chutney --data-dir "$CHUTNEY_DATA_DIR" init \
    --net-from-script-path networks/tordnsel-nodeconfig
fi
logged chutney chutney_cmd configure
if ! logged chutney chutney_cmd start; then
  # chutney only reports that tor exited. Ask the first node's tor why.
  for n in "$CHUTNEY_DATA_DIR"/nodes/*/; do
    log "tor --verify-config for ${n%/}:"
    "$CHUTNEY_TOR" --verify-config -f "${n}torrc" 2>&1 |
      grep -E '\[(warn|err)\]' | tail -n 5 | sed 's/^/      /' >&2 || true
    break
  done
  exit 1
fi
nodes=$(readlink -f "$CHUTNEY_DATA_DIR/nodes")
# The client is the last node; its directory name ends in "c" (e.g. 007c).
client=$(ls -d "$nodes"/*c | tail -1)
control_port=$(awk 'tolower($1) == "controlport" { sub(/.*:/, "", $2); print $2; exit }' "$client/torrc")
socks_port=$(awk 'tolower($1) == "socksport" { sub(/.*:/, "", $2); print $2; exit }' "$client/torrc")
wait_for "the client to bootstrap" 300 grep -q "Bootstrapped 100%" "$client/notice.log"

log "Starting TorDNSEL."
mkdir -p "$work/state" "$work/run"
cat > "$work/tordnsel.conf" <<EOF
ZoneOfAuthority $zone
DomainName ns.$zone
SOARName hostmaster.example.com
StateDirectory $work/state
RuntimeDirectory $work/run
DNSListenAddress 127.0.0.1:$dns_port
TorControlAddress 127.0.0.1:$control_port
TorSocksAddress 127.0.0.1:$socks_port
Log info file $work/tordnsel.log
EnableActiveTesting True
TestListenAddress 10.200.0.1:6667,10080
TestDestinationAddress 10.200.0.1:6667,10080
ExitList ircnet 10.200.0.0/24:6667 192.0.2.10:6697
ExitList web 198.51.100.7:443
HTTPListenAddress 127.0.0.1:$http_port
HTTPMetricsAllowFrom 127.0.0.1
EOF
if [ "$ipv6" = 1 ]; then
  cat >> "$work/tordnsel.conf" <<EOF
TestListenAddress [2001:db8::1]:6667
TestDestinationAddress [2001:db8::1]:6667
EOF
fi
"$tordnsel" -f "$work/tordnsel.conf" --verify-config
"$tordnsel" -f "$work/tordnsel.conf" > "$work/tordnsel.out" 2>&1 &
td_pid=$!

tested() {
  [ "$(grep -o 'Exit test through router [0-9a-f]*' "$work/tordnsel.log" 2>/dev/null |
       sort -u | wc -l)" -ge 3 ]
}
wait_for "exit tests through all three exits" 600 tested
if [ "$ipv6" = 1 ]; then
  wait_for "an exit test over IPv6" 600 \
    grep -q 'Exit test through router .* accepted from 2001:db8::99' "$work/tordnsel.log"
fi
grep 'Exit test through router' "$work/tordnsel.log" | awk '!seen[$8]++ { print "      " $0 }' >&2

z=$zone
echo "DNS, query type 1 (ip-port)"
check "exit A, port 80"                     "NOERROR 127.0.0.2" "$(dns 11.0.200.10.80.7.100.51.198.ip-port.$z)"
check "exit B by its tested exit address"   "NOERROR 127.0.0.2" "$(dns 99.0.200.10.80.7.100.51.198.ip-port.$z)"
check "exit C, port 80 rejected"            "NXDOMAIN"          "$(dns 13.0.200.10.80.7.100.51.198.ip-port.$z)"
check "exit C, port 443"                    "NOERROR 127.0.0.2" "$(dns 13.0.200.10.443.7.100.51.198.ip-port.$z)"
check "exit C, 10.200.0.1:6667"             "NOERROR 127.0.0.2" "$(dns 13.0.200.10.6667.1.0.200.10.ip-port.$z)"
check "an authority (not an exit)"          "NXDOMAIN"          "$(dns 1.0.0.127.80.7.100.51.198.ip-port.$z)"
check "the RFC 5782 test address"           "NOERROR 127.0.0.2" "$(dns 2.0.0.127.80.7.100.51.198.ip-port.$z)"
check "empty non-terminal"                  "NOERROR"           "$(dns 7.100.51.198.ip-port.$z)"
check "TXT explanation" \
  'NOERROR 198.51.100.7:80"' "$(dns 11.0.200.10.80.7.100.51.198.ip-port.$z TXT)"

echo "DNS, \"exit\" ({IP}.zone, the Tor Project's form)"
check "exit B by its tested exit address"   "NOERROR 127.0.0.2" "$(dns 99.0.200.10.$z)"
check "an authority"                        "NXDOMAIN"          "$(dns 1.0.0.127.$z)"
check "TXT is one fingerprint" "1" \
  "$(dig +short -p "$dns_port" @127.0.0.1 11.0.200.10.$z TXT | tr -d '"' | grep -cE '^[0-9A-F]{40}$')"

echo "DNS, query type 2 (list)"
check "exit C, ircnet"                      "NOERROR 127.0.0.2" "$(dns 13.0.200.10.ircnet.list.$z)"
check "exit C, web"                         "NOERROR 127.0.0.2" "$(dns 13.0.200.10.web.list.$z)"
check "unknown list"                        "NXDOMAIN"          "$(dns 13.0.200.10.nosuch.list.$z)"

echo "DNS, query type 3 (me; the asker is 127.0.0.1)"
check "exit A, port 6667"                   "NOERROR 127.0.0.2" "$(dns 11.0.200.10.6667.me.$z)"
check "exit C, port 6667"                   "NXDOMAIN"          "$(dns 13.0.200.10.6667.me.$z)"
check "exit C, port 6667, client subnet 10.200.0.1/32" "NOERROR 127.0.0.2" \
  "$(dns 13.0.200.10.6667.me.$z A +subnet=10.200.0.1/32)"
check "TTL 0" "0" \
  "$(dig +noall +answer -p "$dns_port" @127.0.0.1 11.0.200.10.6667.me.$z | awk '{print $2}')"

echo "DNS, IPv6 (from the descriptors)"
exit_a6=$(nibbles 2001:db8::11) exit_c6=$(nibbles 2001:db8::13)
dest6=$(nibbles 2001:db8:ffff::7)
check "exit C"                              "NOERROR 127.0.0.2" "$(dns $exit_c6.$z)"
check "exit A, which doesn't exit to IPv6"  "NXDOMAIN"          "$(dns $exit_a6.$z)"
check "exit C, port 443"                    "NOERROR 127.0.0.2" "$(dns $exit_c6.443.$dest6.ip-port.$z)"
check "exit C, port 80 rejected"            "NXDOMAIN"          "$(dns $exit_c6.80.$dest6.ip-port.$z)"
check "exit C, to an IPv4 destination"      "NXDOMAIN"          "$(dns $exit_c6.443.7.100.51.198.ip-port.$z)"
check "the RFC 5782 test address"           "NOERROR 127.0.0.2" "$(dns $(nibbles ::ffff:127.0.0.2).$z)"
check "empty non-terminal, not NXDOMAIN"    "NOERROR"           "$(dns 1.0.0.2.$z)"

echo "DNS, misc"
check "outside our zone"                    "REFUSED"           "$(dns example.org)"
check "EDNS(0) is echoed" "udp: 1232" \
  "$(dig +norec -p "$dns_port" @127.0.0.1 $z SOA | grep -o 'udp: [0-9]*')"

echo "DNS over TCP"
check "exit A, port 80"                     "NOERROR 127.0.0.2" "$(dns 11.0.200.10.80.7.100.51.198.ip-port.$z A +tcp)"
check "exit C, port 80 rejected"            "NXDOMAIN"          "$(dns 13.0.200.10.80.7.100.51.198.ip-port.$z A +tcp)"
check "three queries on one connection" "3" \
  "$(dig +norec +tcp +keepopen -p "$dns_port" @127.0.0.1 \
       11.0.200.10.80.7.100.51.198.ip-port.$z A \
       13.0.200.10.ircnet.list.$z A \
       13.0.200.10.80.7.100.51.198.ip-port.$z A | grep -c 'status: [A-Z]*')"

echo "HTTP"
check "/api/v1/ip-port" \
  '{"query":"ip-port","ip":"10.200.0.99","dest":"198.51.100.7","port":80,"listed":true}' \
  "$(http '/api/v1/ip-port?ip=10.200.0.99&port=80&dest=198.51.100.7')"
check "/api/v1/list" \
  '{"query":"list","ip":"10.200.0.13","list":"ircnet","listed":true}' \
  "$(http '/api/v1/list?ip=10.200.0.13&list=ircnet')"
check "/torbulkexitlist" "10.200.0.11 10.200.0.12 10.200.0.99" \
  "$(http '/torbulkexitlist?ip=198.51.100.7&port=80' | tr '\n' ' ' | sed 's/ $//')"
if [ "$ipv6" = 1 ]; then tested6=" 2001:db8::99"; else tested6=; fi
check "/torbulkexitlist, family=6" "2001:db8::12 2001:db8::13$tested6" \
  "$(http '/torbulkexitlist?family=6' | tr '\n' ' ' | sed 's/ $//')"
check "/api/v1/ip-port, IPv6" '"listed":true' \
  "$(http '/api/v1/ip-port?ip=2001:db8::13&port=443&dest=2001:db8:ffff::7' | grep -o '"listed":true')"
check "/exit-addresses lists three exits" "3" \
  "$(http /exit-addresses | grep -c '^ExitNode')"
check "/api/v1/exit lists exit C" '"listed":true' \
  "$(http '/api/v1/exit?ip=10.200.0.13' | grep -o '"listed":true')"
check "/metrics: three running exits" "tordnsel_running_exits 3" \
  "$(http /metrics | grep '^tordnsel_running_exits ')"
check "/metrics: exits with an IPv6 address the consensus doesn't list" \
  'tordnsel_ipv6_exits{consensus="none"} 2' \
  "$(http /metrics | grep '^tordnsel_ipv6_exits{consensus="none"}')"
check "/api/ip, direct" '{"IsTor":false,"IP":"127.0.0.1"}' "$(http /api/ip)"

if [ "$ipv6" = 1 ]; then
  echo "Exit tests over IPv6"
  exit_b6=$(nibbles 2001:db8::99)
  check "exit B by its tested exit address"   "NOERROR 127.0.0.2" "$(dns $exit_b6.$z)"
  check "exit B, port 80"                     "NOERROR 127.0.0.2" "$(dns $exit_b6.80.$dest6.ip-port.$z)"
  check "/api/v1/exit says it's from a test" '"source":"exit-test"' \
    "$(http '/api/v1/exit?ip=2001:db8::99' | grep -o '"source":"[a-z-]*"')"
  check "/exit-addresses?family=6" "ExitAddress6 2001:db8::99" \
    "$(http '/exit-addresses?family=6' | grep '^ExitAddress' | cut -d ' ' -f 1,2)"
  check "/exit-addresses has none of it" "0" \
    "$(http /exit-addresses | grep -c ExitAddress6 || true)"
  # TorDNSEL needs this Tor option for these tests, and puts it back.
  check "AllowNonRFC953Hostnames, meanwhile" "1" "$(getconf_tor AllowNonRFC953Hostnames)"
  kill "$td_pid" && wait "$td_pid" || true
  td_pid=
  check "AllowNonRFC953Hostnames, afterwards" "0" "$(getconf_tor AllowNonRFC953Hostnames)"
fi

echo
if [ "$failures" -eq 0 ]; then
  echo "All checks passed."
else
  # What the relays were told about IPv6, and what they then advertised.
  echo "IPv6 in the exits' torrcs and descriptors:"
  for n in "$nodes"/*e[abc]; do
    grep -iE '^/?(AddressDisableIPv6|AssumeReachableIPv6|IPv6Exit|ORPort|ExitPolicy|ExitRelay)' \
      "$n/torrc" | sed "s/^/      ${n##*/}: /" || true
  done
  cat "$client"/cached-descriptors* 2>/dev/null |
    awk '/^router / { r = $2 }
         /^(or-address|ipv6-policy) / { print "      " r ": " $0 }' | sort -u || true
  echo "$failures check(s) failed. Logs: $work (rerun with KEEP=1 to keep them)."
  exit 1
fi
