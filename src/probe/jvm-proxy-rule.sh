#!/bin/sh
# Measures whether a JVM under the generated profile reaches the build proxy through the standard proxy properties.
# Three rows separate the failures that the run-on-host checks cannot tell apart:
# - with the properties and a live proxy, the JVM must fetch;
# - without the properties, the profile must deny the direct path;
# - with the properties and no proxy, connect must fail with "connection refused", which proves that the profile
#   allows the port and that nothing listened.
# The two rows with the properties also set java.net.preferIPv4Stack, as a command's environment does
# (RunOnHostSandbox). A fourth row measures the fetch without it; its comment below gives the reason.
#
#   sh src/probe/jvm-proxy-rule.sh <the sbt.sb that SeatbeltCheck emits>
#
# SeatbeltCheck emits it into src/test/run-on-host/out-macos/seatbelt/emitted/.
#
# The emitted profile grants port 51234 (EmitRunOnHostProfile's constant), so the script binds the proxy there.
# Run the script on macOS from the repository root on each new macOS or JDK release, because either release can change
# the JVM's path to the proxy under the profile.
set -u
profile=${1:?usage: sh src/probe/jvm-proxy-rule.sh <sbt.sb>}
[ -f "$profile" ] || { echo "$profile does not exist" >&2; exit 2; }
JAVA="${JAVA_HOME:?JAVA_HOME must name the granted JDK}/bin/java"

# Work under the workspace, not /tmp: the profile grants reads here, and the JVM must read F.java through the
# profile. The java launcher silently treats an unreadable source path as a class name.
mkdir -p target/jvm-proxy-rule && work=$(mktemp -d target/jvm-proxy-rule/run.XXXXXX)
cat > "$work/F.java" <<'EOF'
public class F {
    public static void main(String[] args) throws Exception {
        var in = new java.net.URL("https://repo1.maven.org/maven2/").openStream();
        System.out.println("fetched " + in.readAllBytes().length + " bytes");
    }
}
EOF

dist=ko-agent-egress-proxy/app/target/dist/ko-agent-egress-proxy.jar
proxy_src=ko-agent-egress-proxy/app/src/main/scala/AgentEgressProxy.scala
if [ ! -f "$dist" ] || [ "$proxy_src" -nt "$dist" ]; then
    echo "building the proxy dist (sources are newer)"
    # --server keeps this build from starting a background sbt server (ko-agent-egress-proxy/Containerfile).
    ( cd ko-agent-egress-proxy/app && sbt --server dist ) >/tmp/jvm-proxy-dist.log 2>&1 \
        || { echo "proxy dist build failed:"; tail -20 /tmp/jvm-proxy-dist.log; exit 1; }
fi

proxy_pid=""
cleanup() { [ -n "$proxy_pid" ] && kill "$proxy_pid" 2>/dev/null; rm -rf "$work"; }
trap cleanup EXIT INT TERM

EGRESS_PROFILE=deny-unless-allowed EGRESS_RULE='deny defaults
allow https://repo1.maven.org/ read' EGRESS_BIND=127.0.0.1:51234 "$JAVA" -jar "$dist" 2>"$work/proxy.log" &
proxy_pid=$!
tries=0
until grep -q 'listening on :51234' "$work/proxy.log" 2>/dev/null; do
    tries=$((tries + 1))
    [ "$tries" -gt 30 ] && { echo "proxy did not start:"; cat "$work/proxy.log"; exit 1; }
    sleep 0.5
done

# A copy of session-recovery.sh's report: each probe is one file that runs alone.
pass=0; fail=0
report() { # PASS|FAIL|INFO label detail
    printf '%-4s  %-44s  %s\n' "$1" "$2" "$3"
    case "$1" in PASS) pass=$((pass + 1)) ;; FAIL) fail=$((fail + 1)) ;; esac
}

# `fetch` must exit 0. `deny` must fail, with any error. `refuse` must fail with "Connection refused". `measure`
# prints INFO, whatever the JVM does.
row() { # fetch|deny|refuse|measure label java-args...
    must=$1; label=$2; shift 2
    /usr/bin/sandbox-exec -f "$profile" "$JAVA" "$@" "$work/F.java" >"$work/row.log" 2>&1
    status=$?
    if [ "$status" -eq 0 ]; then detail=$(tail -1 "$work/row.log")
    else
        # sandbox-exec's own message, on the first line, is the only sign of a profile that it cannot compile.
        detail=$(grep -m1 -E 'Exception|Error' "$work/row.log" || head -1 "$work/row.log")
        detail=$(printf '%s' "${detail:-exit $status}" | cut -c1-100)
    fi
    if [ "$must" = measure ]; then report INFO "$label" "$detail"
    elif case "$must" in
        fetch) [ "$status" -eq 0 ] ;;
        deny) [ "$status" -ne 0 ] ;;
        refuse) [ "$status" -ne 0 ] && grep -q 'Connection refused' "$work/row.log" ;;
    esac
    then report PASS "$label" "$detail"
    else report FAIL "$label" "$detail"; fi
}

row fetch "with props, proxy live (must fetch)" \
    -Djava.net.preferIPv4Stack=true -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=51234
# Counted before the measurement below, which adds a CONNECT of its own whenever it reaches the proxy.
connects=$(grep -c 'allow repo1.maven.org CONNECT' "$work/proxy.log")
if [ "$connects" -eq 1 ]; then verdict=PASS; else verdict=FAIL; fi
report "$verdict" "proxy CONNECTs for that fetch (must be 1)" "$connects"
# Without preferIPv4Stack, Java connects through a dual-stack AF_INET6 socket and reaches 127.0.0.1 as the v4-mapped
# ::ffff:127.0.0.1. Where the "localhost" class covers only native 127.0.0.1 and ::1, this row dies with EPERM while
# the row above fetches (doc/seatbelt.md, "Network"), which is why a command's environment sets the property.
row measure "with props, no preferIPv4Stack, proxy live" \
    -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=51234
row deny "no props (control: direct must be denied)"
kill "$proxy_pid" 2>/dev/null; wait "$proxy_pid" 2>/dev/null; proxy_pid=""
row refuse "with props, proxy stopped (must be refused)" \
    -Djava.net.preferIPv4Stack=true -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=51234

echo
echo "PASS $pass  FAIL $fail"
[ "$fail" -eq 0 ]
