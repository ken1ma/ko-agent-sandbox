#!/bin/sh
# Measures which SBPL spelling allows a TCP connect to the loopback proxy port, and whether the chosen spelling allows
# a dual-stack connect's v4-mapped address. The no-rule and wrong-port controls must stay denied for both address
# families. SeatbeltProfile's proxy rule encodes the answers.
#
# Run the script on macOS on each new macOS release, because a release can change how SBPL treats the spellings and the
# controls. The run takes about 10 seconds.
set -u
port=45071
python3 - "$port" <<'PY' &
import socket, sys, time
s = socket.socket()
# The listener closes each connection first, which leaves the port in TIME_WAIT for the next run.
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(5)
# Accepts, so that no row waits on a full backlog.
s.settimeout(1)
deadline = time.time() + 30
while time.time() < deadline:
    try:
        s.accept()[0].close()
    except socket.timeout:
        pass
PY
listener=$!
sleep 1
# Without a listener, every allowed row reports "Connection refused" and the table measures nothing.
kill -0 "$listener" 2>/dev/null || { echo "the listener on port $port did not start" >&2; exit 1; }

try() { # label rule [connect command...], by default bash's native AF_INET connect
    label=$1; rule=$2; shift 2
    [ $# -gt 0 ] || set -- /bin/bash -c "exec 3<>/dev/tcp/127.0.0.1/$port"
    cat > /tmp/loopback-rule.sb <<EOF
(version 1)
(deny default)
(allow process-exec* (subpath "/"))
(allow file-read* (subpath "/"))
$rule
EOF
    if /usr/bin/sandbox-exec -f /tmp/loopback-rule.sb "$@" 2>/tmp/loopback-rule.err
    then printf 'CONNECTS  %s\n' "$label"
    else printf 'denied    %-46s %s\n' "$label" "$(head -1 /tmp/loopback-rule.err | cut -c1-60)"; fi
}

# A python3 connect that prints the errno when it fails. With AF_INET6 and ::ffff:127.0.0.1 it is the connect of a
# dual-stack JVM: the JDK clears IPV6_V6ONLY and maps an IPv4 address (Net.c socket0, NET_InetAddressToSockaddr).
pyconnect() { # family address
    cat <<EOF
import socket, sys
s = socket.socket(socket.$1)
if s.family == socket.AF_INET6:
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
try:
    s.connect(("$2", $port))
except OSError as ex:
    sys.exit(f"{ex.errno} {ex.strerror}")
EOF
}

try "no rule (control: must stay denied)" ""
try '(remote tcp "localhost:PORT")' "(allow network-outbound (remote tcp \"localhost:$port\"))"
try '(remote ip "localhost:PORT")' "(allow network-outbound (remote ip \"localhost:$port\"))"
try '(remote tcp "127.0.0.1:PORT")' "(allow network-outbound (remote tcp \"127.0.0.1:$port\"))"
try '(remote ip "127.0.0.1:PORT")' "(allow network-outbound (remote ip \"127.0.0.1:$port\"))"
try '(remote ip "*:PORT")' "(allow network-outbound (remote ip \"*:$port\"))"
try 'wrong port (control: must stay denied)' '(allow network-outbound (remote tcp "localhost:1"))'
# SeatbeltProfile's rule against the connect that java.net.preferIPv4Stack avoids. The AF_INET row must connect;
# otherwise the profile denies python3 something else, and the mapped row shows nothing.
proxy_rule="(allow network-outbound (remote ip \"localhost:$port\"))"
try 'python3 AF_INET 127.0.0.1 (control: must connect)' "$proxy_rule" python3 -c "$(pyconnect AF_INET 127.0.0.1)"
try 'python3 AF_INET6 ::ffff:127.0.0.1' "$proxy_rule" python3 -c "$(pyconnect AF_INET6 ::ffff:127.0.0.1)"
# The mapped connect under the controls: a mapped connect that the port grant does not admit must stay denied.
mapped=$(pyconnect AF_INET6 ::ffff:127.0.0.1)
try 'mapped, no rule (control: must stay denied)' "" python3 -c "$mapped"
try 'mapped, wrong port (control: must stay denied)' \
    '(allow network-outbound (remote ip "localhost:1"))' python3 -c "$mapped"

kill "$listener" 2>/dev/null
