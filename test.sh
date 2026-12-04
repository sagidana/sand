#!/bin/bash
# Test suite for sand. Runs the binary next to this file (or $SAND) on
# small cases in a scratch directory and reports ok/FAIL per case.
#
#     make test          or     ./test.sh [NAME...]
#
# With names only matching tests run. Needs bash, python3 for the
# listener and terminal cases (skipped otherwise), and unprivileged
# user namespaces.

set -u
cd "$(dirname "$0")" || exit 1
SAND=${SAND:-$PWD/sand}
SAND=$(realpath "$SAND") || exit 1

T=$(mktemp -d) || exit 1
trap 'kill $LISTENER 2>/dev/null; rm -rf "$T"' EXIT
WORK=$T/work
mkdir -p "$WORK/sub" "$T/other" "$T/cfg/sand"
echo hello > "$WORK/file"
echo other > "$T/other/file"
export XDG_CONFIG_HOME=$T/cfg
export SAND_LOG=$T/sand.log

pass=0
fail=0
skip=0
only=("$@")

# Runs sand from $WORK, merging stderr into stdout; sets $out and $status.
# The log, emptied first, goes in front of the output when it got lines.
run() {
    local log
    : > "$SAND_LOG"
    out=$(cd "$WORK" && "$SAND" "$@" 2>&1)
    status=$?
    log=$(cat "$SAND_LOG")
    [ -n "$log" ] && out=$log$'\n'$out
}

selected() {
    local name=$1 n
    [ ${#only[@]} -eq 0 ] && return 0
    for n in "${only[@]}"; do
        [[ $name == *"$n"* ]] && return 0
    done
    return 1
}

ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; echo "     $2"; }
skipped() { skip=$((skip + 1)); echo "skip $1 ($2)"; }

# expect NAME STATUS PATTERN ARGS...: run sand with ARGS and check the
# exit status and that the output matches the glob PATTERN ("*" = any).
expect() {
    local name=$1 want=$2 pattern=$3
    shift 3
    selected "$name" || return 0
    run "$@"
    verify "$name" "$want" "$pattern"
}

# verify NAME STATUS PATTERN: check $status and $out from the last run.
verify() {
    local name=$1 want=$2 pattern=$3
    if [ "$status" != "$want" ]; then
        bad "$name" "exit $status, wanted $want; output: $out"
        return
    fi
    if [[ $out != $pattern ]]; then
        bad "$name" "output: $out; wanted: $pattern"
        return
    fi
    ok "$name"
}

profile() {
    printf '%s\n' "${@:2}" > "$T/cfg/sand/$1"
}

# --- filesystem -------------------------------------------------------

expect "cwd visible read-only" 1 "hello*Read-only file system" \
    sh -c 'cat file; touch new'
expect "--rw . makes cwd writable" 0 "written" \
    --rw . sh -c 'echo x > new && echo written'
expect "--rw subdir leaves parent read-only" 1 "sub ok*Read-only file system" \
    --rw sub sh -c 'touch sub/x && echo sub ok; touch top'
expect "--ro adds a path" 0 "other" \
    --ro "$T/other" cat "$T/other/file"
expect "--rw adds a writable path" 0 "ok" \
    --rw "$T/other" sh -c 'touch '"$T"'/other/x && echo ok'
expect "paths outside are absent" 1 "*No such file*" \
    cat "$T/other/file"
ln -s "$T/other/file" "$T/link"
ln -s other/file "$T/rel"
echo w > "$T/other/w"
ln -s "$T/other/w" "$T/wlink"
expect "--ro on a symlink shows the link and its target" 0 "other other $T/other/file" \
    --ro "$T/link" sh -c 'echo $(cat '"$T"'/link) $(cat '"$T"'/other/file) $(readlink '"$T"'/link)'
expect "--ro on a relative symlink" 0 "other" \
    --ro "$T/rel" cat "$T/rel"
expect "--rw on a symlink writes through it" 0 "ok" \
    --rw "$T/wlink" sh -c 'echo x >> '"$T"'/wlink && echo ok'
expect "--ro on a symlink and on its directory" 0 "other" \
    --ro "$T/link" --ro "$T" cat "$T/link"
expect "--hide empties a directory" 0 "0" \
    --ro "$T/other" --hide "$T/other" sh -c 'ls -A '"$T"'/other | wc -l'
expect "--hide empties a file" 0 "0" \
    --hide file sh -c 'wc -c < file'
expect "later path flag wins" 0 "ok" \
    --ro sub --rw sub sh -c 'touch sub/x && echo ok'
touch "$T/marker"
expect "/tmp is fresh and writable" 0 "ok" \
    sh -c 'test ! -e '"$T"'/marker && touch /tmp/x && echo ok'
expect "no /home or /var" 0 "gone" \
    sh -c 'test ! -e /home && test ! -e /var && echo gone'
expect "system dirs read-only" 1 "*Read-only file system" \
    sh -c 'touch /usr/x'
expect "refuses root cwd" 1 "*refusing*" \
    --rw / true

# --- environment and process ------------------------------------------

export SECRET=fromhost
expect "host env is dropped" 0 "SAND=1 SECRET=" \
    sh -c 'echo SAND=$SAND SECRET=$SECRET'
expect "--env NAME passes a value" 0 "fromhost" \
    --env SECRET sh -c 'echo $SECRET'
expect "--env NAME=VALUE sets one" 0 "set" \
    --env SECRET=set sh -c 'echo $SECRET'
expect "--env replaces a kept name, once" 0 "HOME=/elsewhere" \
    --env HOME=/elsewhere sh -c 'env | grep ^HOME='
expect "later --env replaces an earlier one" 0 "SECRET=two" \
    --env SECRET=one --env SECRET=two sh -c 'env | grep ^SECRET='
unset SECRET
expect "own pid namespace" 0 "small" \
    sh -c 'test $$ -lt 10 && echo small'
expect "no new privs" 0 "NoNewPrivs:*1" \
    grep NoNewPrivs /proc/self/status
expect "exit status passes through" 7 "" \
    sh -c 'exit 7'
expect "missing command gives 127" 127 "*No such file*" \
    no-such-command
mkdir -p "$T/bin"
printf '#!/bin/sh\necho hostonly\n' > "$T/bin/hostonly"
printf '#!/nowhere/sh\n' > "$T/bin/nointerp"
chmod +x "$T/bin/hostonly" "$T/bin/nointerp"
PATH=$T/bin:$PATH expect "missing command names where the host has it" 127 \
    "*No such file*on the host it is $T/bin/hostonly; pass --ro $T/bin/hostonly" \
    hostonly
PATH=$T/bin:$PATH expect "the named --ro then runs it" 0 "hostonly" \
    --ro "$T/bin/hostonly" hostonly
expect "missing command by absolute path names it" 127 "*pass --ro $T/bin/hostonly" \
    "$T/bin/hostonly"
PATH=$T/bin:$PATH expect "missing interpreter is told apart" 127 "*No such file*interpreter*" \
    --ro "$T/bin" nointerp
expect "unknown flag gives usage" 2 "usage:*" \
    --bogus true
expect "-- still separates the command" 0 "ok" \
    -- echo ok
expect "-- allows a command starting with -" 127 "*-weird*" \
    -- -weird
expect "flag after command belongs to it" 0 "--rw" \
    echo --rw

# Runs sand in the background without a terminal, sends it SIG after a
# moment, waits for it; sets $status and $survivors (processes left
# running the marker command).
signal_case() {
    local sig=$1 marker=$2
    shift 2
    (cd "$WORK" && exec "$SAND" "$@" sh -c "exec sleep $marker") </dev/null >/dev/null 2>&1 &
    local pid=$!
    sleep 0.5
    kill -"$sig" "$pid"
    wait "$pid" 2>/dev/null
    status=$?
    sleep 0.5
    survivors=$(pgrep -f "sleep $marker" | wc -l)
    pkill -f "sleep $marker" 2>/dev/null
}

if selected "SIGINT without a terminal reaches the command"; then
    signal_case INT 31338
    if [ "$status" = 130 ] && [ "$survivors" = 0 ]; then ok "SIGINT without a terminal reaches the command"
    else bad "SIGINT without a terminal reaches the command" "exit $status, $survivors process(es) survived"; fi
fi
if selected "SIGKILL on sand ends the sandbox"; then
    signal_case KILL 31337
    if [ "$survivors" = 0 ]; then ok "SIGKILL on sand ends the sandbox"
    else bad "SIGKILL on sand ends the sandbox" "$survivors process(es) survived"; fi
fi

# --- network ----------------------------------------------------------

expect "--net none has only loopback" 0 "lo" \
    sh -c 'cut -d: -f1 /proc/net/dev | tail -n +3 | tr -d " "'
expect "loopback is up" 0 "refused" \
    bash -c '{ exec 3<>/dev/tcp/127.0.0.1/1; } 2>&1 | grep -q refused && echo refused'
expect "rules need --net host" 1 "*need --net host*" \
    --allow :53 true
expect "bad rule" 1 "*bad port: 99999*" \
    --net host --allow :99999 true

LISTENER=
PORT=
if command -v python3 >/dev/null; then
    python3 -c '
import socket, sys
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen()
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
held = []
while True:
    c, _ = s.accept()
    held.append(c)
' "$T/port" &
    LISTENER=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        [ -s "$T/port" ] && break
        sleep 0.2
    done
    PORT=$(cat "$T/port" 2>/dev/null)
fi
if [ -n "${PORT:-}" ]; then
    connect="exec 3<>/dev/tcp/127.0.0.1/$PORT && echo connected"
    expect "--net host reaches a local port" 0 "connected" \
        --net host bash -c "$connect"
    expect "--block all blocks connect" 1 "*blocked connection to 127.0.0.1 port $PORT*unreachable*" \
        --net host --block all bash -c "$connect"
    expect "--allow one port lets it through" 0 "connected" \
        --net host --allow 127.0.0.1:$PORT bash -c "$connect"
    expect "--allow elsewhere blocks the rest" 1 "*unreachable*" \
        --net host --allow :1 bash -c "$connect"
    expect "later rule wins" 0 "connected" \
        --net host --block all --allow :$PORT bash -c "$connect"
    # A blocking send into a peer that never reads hangs in the broker;
    # a second socket must still be served meanwhile.
    cat > "$T/stall.py" <<'PY'
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
s.connect(("127.0.0.1", int(sys.argv[1])))
while True:
    s.sendmsg([b"x" * 65536])
PY
    expect "a blocking send does not stall the broker" 0 "connected" \
        --net host --block :1 --ro "$T/stall.py" bash -c "python3 $T/stall.py $PORT & sleep 1; timeout 5 bash -c '$connect'; kill \$!"
    expect "src: rule blocks bind" 1 "*ermission*" \
        --net host --block src:all python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0))'
    expect "src: rule blocks listen on an unbound socket" 1 "*blocked bind to 0.0.0.0 port 0*ermission*" \
        --net host --block src:all python3 -c 'import socket; s=socket.socket(); s.listen()'
    expect "src: allow elsewhere blocks an unbound listen" 1 "*ermission*" \
        --net host --allow src:127.0.0.1 python3 -c 'import socket; s=socket.socket(); s.listen()'
    expect "listen on an allowed bound socket passes" 0 "ok" \
        --net host --allow src:127.0.0.1 python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(); print("ok")'
    expect "0.0.0.0 as a destination counts as loopback" 1 "*blocked connection to 0.0.0.0*unreachable*" \
        --net host --block 127.0.0.0/8 bash -c "exec 3<>/dev/tcp/0.0.0.0/$PORT"
    expect "0.0.0.0 passes when loopback is allowed" 0 "connected" \
        --net host --allow 127.0.0.1:$PORT bash -c "exec 3<>/dev/tcp/0.0.0.0/$PORT && echo connected"
    expect "IPv4 mapped in IPv6 is judged as IPv4" 1 "*blocked connection to 127.0.0.1 port $PORT*unreachable*" \
        --net host --block 127.0.0.0/8 python3 -c "import socket; s=socket.socket(socket.AF_INET6); s.connect(('::ffff:127.0.0.1', $PORT))"
    expect "udp sendto is judged" 1 "*blocked connection to 127.0.0.1 port 9*unreachable*" \
        --net host --allow :$PORT python3 -c 'import socket; u=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.sendto(b"x", ("127.0.0.1", 9))'
    expect "udp sendto to an allowed port passes" 0 "1" \
        --net host --allow :$PORT python3 -c "import socket; u=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); print(u.sendto(b'x', ('127.0.0.1', $PORT)))"
    expect "sendmsg on a connected tcp socket passes" 0 "3" \
        --net host --allow :$PORT python3 -c "import socket; t=socket.socket(); t.connect(('127.0.0.1', $PORT)); print(t.sendmsg([b'abc']))"
    # Rules inside rules: the inner sand hands its rules to the outer
    # one's broker, and a call has to pass both. The inner log is the
    # same file here, so its lines show up in the output.
    inner=(--ro "$SAND" --rw "$T" --env SAND_LOG "$SAND" --net host)
    expect "rules inside rules: what both allow passes" 0 "connected" \
        --net host --allow :$PORT "${inner[@]}" --allow :$PORT bash -c "$connect"
    expect "rules inside rules: the inner ones narrow" 1 "*sand\[*\]: blocked connection to 127.0.0.1 port $PORT (no allow rule matches)*unreachable*" \
        --net host --allow :$PORT "${inner[@]}" --allow :1 bash -c "$connect"
    expect "rules inside rules: the inner ones cannot widen" 1 "*blocked connection to 127.0.0.1 port $PORT (block all)*unreachable*" \
        --net host --block all "${inner[@]}" --allow :$PORT bash -c "$connect"
    expect "rules inside rules: a block inside names its rule" 1 "*blocked connection to 127.0.0.1 port $PORT (block :$PORT)*" \
        --net host --allow :$PORT "${inner[@]}" --block :$PORT bash -c "$connect"
    expect "the inner rules end with the inner sandbox" 0 "connected" \
        --net host --allow :$PORT --ro "$SAND" bash -c "'$SAND' --net host --allow :1 true; $connect"
    expect "the inner rules do not reach the sandbox around" 0 "connected" \
        --net host --allow :$PORT --ro "$SAND" bash -c "'$SAND' --net host --allow :1 sleep 1 & sleep 0.3; $connect"
    expect "--learn net inside rules logs what passes them" 0 "*allowed connection to 127.0.0.1 port $PORT
connected" \
        --net host --allow :$PORT "${inner[@]:0:7}" --learn net bash -c "$connect"
    expect "--learn net inside rules does not pass what they block" 1 "*blocked connection to 127.0.0.1 port $PORT (block all)*" \
        --net host --block all "${inner[@]:0:7}" --learn net bash -c "$connect"
    expect "rules three deep" 1 "*blocked connection to 127.0.0.1 port $PORT (block :$PORT)*" \
        --net host --allow :$PORT "${inner[@]}" --allow 127.0.0.0/8 "${inner[@]}" --block :$PORT bash -c "$connect"
    expect "rules three deep, all allowing" 0 "connected" \
        --net host --allow :$PORT "${inner[@]}" --allow 127.0.0.0/8 "${inner[@]}" --allow :$PORT bash -c "$connect"
    expect "a layer of rules from what is no sandbox's init is refused" 0 "Operation not permitted" \
        --net host --allow :$PORT python3 -c 'import socket, struct
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
try: print(s.sendto(struct.pack("IIiiii", 0x73616e64, 428, 1, 2, 1, 0), "\0sand"))
except OSError as e: print(e.strerror)'
    expect "a malformed layer of rules is refused, and the sandbox goes on" 0 "Protocol error connected" \
        --net host --allow :$PORT python3 -c 'import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
try: s.sendto(b"x" * 5000, "\0sand")
except OSError as e: print(e.strerror, end=" ")
socket.create_connection(("127.0.0.1", int(sys.argv[1]))); print("connected")' $PORT
    # A network of its own is not the one the rules are about.
    expect "a private network inside rules is left alone" 0 "tcp udp abstract" \
        --net host --allow :1 --ro "$SAND" "$SAND" python3 -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen()
socket.create_connection(s.getsockname()); print("tcp", end=" ")
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", 0))
socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", u.getsockname()); u.recv(1); print("udp", end=" ")
a = socket.socket(socket.AF_UNIX); a.bind("\0own"); a.listen()
socket.socket(socket.AF_UNIX).connect("\0own"); print("abstract")'
    expect "and the host network beside it is still judged" 1 "*blocked connection to 127.0.0.1 port $PORT*unreachable*" \
        --net host --allow :1 --ro "$SAND" bash -c "'$SAND' true; $connect"
    expect "unfiltered inside filtered keeps outer rules" 1 "*unreachable*" \
        --net host --block all --ro "$SAND" "$SAND" --net host bash -c "$connect"
    profile pinned "net host" "allow 127.0.0.1:$PORT"
    expect "rules in a profile" 0 "connected" \
        -p pinned bash -c "$connect"
    expect "--net none after rules drops them" 1 "*refused*" \
        -p pinned --net none bash -c "$connect"
    expect "--learn net allows and logs the connection" 0 "*sand\[*\]: allowed connection to 127.0.0.1 port $PORT
connected" \
        --learn net bash -c "$connect"
    expect "--learn net logs each destination once" 0 "*allowed connection to 127.0.0.1 port $PORT
connected*again" \
        --learn net bash -c "$connect && exec 4<>/dev/tcp/127.0.0.1/$PORT && echo again"
    expect "--learn net logs a bind" 0 "*allowed bind to 127.0.0.1 port 0
ok" \
        --learn net python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print("ok")'
    expect "rules after --learn net are refused" 1 "*do not apply with --learn*" \
        --learn net --allow :1 true
    expect "--learn net after rules drops them" 0 "*allowed connection*
connected" \
        -p pinned --learn net bash -c "$connect"
    expect "--net none after --learn net turns it off" 1 "*refused*" \
        --learn net --net none bash -c "$connect"
    expect "--learn takes only net" 1 "*--learn: expected net*" \
        --learn fs true
    profile watch "learn net"
    expect "learn in a profile" 0 "*allowed connection*
connected" \
        -p watch bash -c "$connect"
    if selected "blocked lines go to the log, not the terminal"; then
        : > "$SAND_LOG"
        raw=$(cd "$WORK" && "$SAND" --net host --block all bash -c "$connect" 2>&1)
        if [[ $raw == *blocked* ]]; then
            bad "blocked lines go to the log, not the terminal" "terminal: $raw"
        elif ! grep -q "sand\[[0-9]*\]: blocked connection to 127.0.0.1 port $PORT (block all)" "$SAND_LOG"; then
            bad "blocked lines go to the log, not the terminal" "log: $(cat "$SAND_LOG")"
        else
            ok "blocked lines go to the log, not the terminal"
        fi
    fi
    expect "a run without a filter leaves the log alone" 0 "yes" \
        --net host bash -c "$connect >/dev/null; echo yes"

    # What the filter closes besides addresses.
    expect "io_uring is absent" 0 "Function not implemented" \
        --net host --block :1 python3 -c 'import ctypes, os; l = ctypes.CDLL(None, use_errno=True); l.syscall(425, 8, ctypes.c_void_p(0)); print(os.strerror(ctypes.get_errno()))'
    expect "unknown socket families are refused" 0 "vsock:Address family not supported by protocol sctp:Protocol not supported seqpacket:Socket type not supported raw:Socket type not supported netlink-generic:Protocol not supported socketpair-netlink:Address family not supported by protocol" \
        --net host --block :1 python3 -c '
import socket
out = []
for name, args in [("vsock", (40, 1, 0)), ("sctp", (2, 1, 132)), ("seqpacket", (2, 5, 0)), ("raw", (2, 3, 1)), ("netlink-generic", (16, 3, 16))]:
    try:
        socket.socket(*args)
        out.append(name + ":ok")
    except OSError as e:
        out.append(name + ":" + e.strerror)
try:
    socket.socketpair(16)
    out.append("socketpair-netlink:ok")
except OSError as e:
    out.append("socketpair-netlink:" + e.strerror)
print(" ".join(out))'
    expect "the usual sockets still open" 0 "ok" \
        --net host --block :1 python3 -c '
import socket
for a in [(1, 1, 0), (1, 2, 0), (2, 1, 0), (2, 2, 0), (10, 1, 0), (10, 2, 0), (16, 3, 0)]:
    socket.socket(*a)
try:
    socket.socket(2, 2, 1)
except PermissionError:
    pass                            # icmp needs the gid in net.ipv4.ping_group_range
socket.socketpair()
print("ok")'
    expect "abstract unix sockets are blocked" 1 "*blocked connection to abstract socket @nowhere*refused*" \
        --net host --block :1 python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect(b"\0nowhere")'
    expect "abstract unix bind is blocked" 1 "*blocked bind to abstract socket @sand-test*ermission*" \
        --net host --block :1 python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); s.bind(b"\0sand-test")'
    expect "unix paths work, relative to the command, with fd passing" 0 "b'hi' b'via-fd' b'stream' b'conn' 600" \
        --net host --rw . --block :1 python3 -c '
import socket, os, array
os.umask(0o177)
srv = socket.socket(socket.AF_UNIX); srv.bind("rel.sock"); srv.listen()
c = socket.socket(socket.AF_UNIX); c.connect("rel.sock"); a, _ = srv.accept()
d = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); d.bind("dg.sock")
e = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
r, w = os.pipe()
e.sendmsg([b"hi"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [w]))], 0, "dg.sock")
msg, anc, fl, ad = d.recvmsg(10, socket.CMSG_SPACE(4))
fd = array.array("i"); fd.frombytes(anc[0][2]); os.write(fd[0], b"via-fd"); got = os.read(r, 6)
c.sendmsg([b"stream"]); s = a.recv(6)
e.connect("dg.sock"); e.sendmsg([b"conn"]); k = d.recv(4)
mode = oct(os.stat("dg.sock").st_mode)[-3:]
os.unlink("rel.sock"); os.unlink("dg.sock")
print(msg, got, s, k, mode)'
    expect "fd passing to an ip socket is refused" 1 "*not supported*" \
        --net host --allow :$PORT python3 -c "import socket, array; t=socket.socket(); t.connect(('127.0.0.1', $PORT)); t.sendmsg([b'x'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [0]))])"

    # names: nothing here looks a name up, so a name rule learns nothing
    NS=$(awk '/^[[:space:]]*nameserver/ { print $2; exit }' /etc/resolv.conf)
    NS=${NS:-127.0.0.1}
    FAM=AF_INET
    [[ $NS == *:* ]] && FAM=AF_INET6
    expect "--learn net logs a lookup once" 0 "*allowed connection to $NS port 53
*lookup of example.com
ok" \
        --learn net python3 -c "import socket; u=socket.socket(socket.$FAM, socket.SOCK_DGRAM); q=b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'; u.sendto(q, ('$NS', 53)); u.sendto(q, ('$NS', 53)); print('ok')"
    nonblocking='import socket, select, sys; s=socket.socket(); s.setblocking(False); r=s.connect_ex(("127.0.0.1", int(sys.argv[1]))); print(r); select.select([], [s], [], 3); print(s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR))'
    expect "a name the command never looked up stays closed" 1 "*blocked connection to 127.0.0.1 port $PORT (no allow rule or allowed name matches)*unreachable*" \
        --net host --allow localhost:$PORT bash -c "$connect"
    expect "a name rule on another port blocks" 1 "*blocked connection to 127.0.0.1 port $PORT (no allow rule or allowed name matches)*unreachable*" \
        --net host --allow localhost:1 bash -c "$connect"
    expect "a block by name never looked up passes" 0 "connected" \
        --net host --block localhost bash -c "$connect"
    expect "a blocked address names the block rule" 1 "*blocked connection to 127.0.0.1 port $PORT (block 127.0.0.0/8)*" \
        --net host --block 127.0.0.0/8 bash -c "$connect"
    expect "a blocked address says no allow rule matched" 1 "*blocked connection to 127.0.0.1 port $PORT (no allow rule matches)*" \
        --net host --allow :1 bash -c "$connect"
    ask="import socket, sys; u=socket.socket(socket.$FAM, socket.SOCK_DGRAM); q=b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00' + b''.join(bytes([len(p)]) + p.encode() for p in sys.argv[1].split('.')) + b'\\x00\\x00\\x01\\x00\\x01'; print(u.sendto(q, ('$NS', 53)))"
    expect "a name rule lets a query for its name through to the nameservers" 0 "27" \
        --net host --allow localhost:1 python3 -c "$ask" localhost
    expect "and no query for another name" 1 "*refused lookup of example.com (no rule names it)*unreachable*" \
        --net host --allow localhost:1 python3 -c "$ask" example.com
    expect "and nothing that is not a query" 1 "*unreachable*" \
        --net host --allow localhost:1 python3 -c "import socket; u=socket.socket(socket.$FAM, socket.SOCK_DGRAM); print(u.sendto(b'x', ('$NS', 53)))"
    expect "--allow :53 beside a name rule lets any query through" 0 "*lookup of example.com matches no rule
29" \
        --net host --allow localhost:1 --allow :53 python3 -c "$ask" example.com
    expect "and to no other port" 1 "*blocked connection to $NS port 54*" \
        --net host --allow localhost:1 python3 -c "import socket; u=socket.socket(socket.$FAM, socket.SOCK_DGRAM); print(u.sendto(b'x', ('$NS', 54)))"
    expect "a non-blocking connect is blocked by name too" 0 "*blocked connection*101*" \
        --net host --allow localhost:1 python3 -c "$nonblocking" $PORT
    expect "src: rules take no names" 1 "*take addresses, not names*" \
        --net host --allow src:localhost true
    expect "bad name" 1 "*bad name: bad..name*" \
        --net host --allow bad..name true
    # --- ways around the rules ---
    # Calls made by hand, the way a program out to get past the broker
    # would make them: an address in a form the kernel takes and a
    # careless check does not, and lengths that do not add up.
    cat > "$T/esc.py" <<'PY'
import ctypes, os, socket, struct, sys

libc = ctypes.CDLL(None, use_errno=True)
what = sys.argv[1]
port = int(sys.argv[2]) if len(sys.argv) > 2 else 9

def result(r):
    print(os.strerror(ctypes.get_errno()) if r < 0 else "passed %d" % r)

def in6(text, port):
    return struct.pack("=H", socket.AF_INET6) + struct.pack("!HI", port, 0) + socket.inet_pton(socket.AF_INET6, text) + bytes(4)

def in4(family, text, port):
    return struct.pack("=H", family) + struct.pack("!H", port) + socket.inet_aton(text) + bytes(8)

class iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]

class msghdr(ctypes.Structure):
    _fields_ = [("name", ctypes.c_void_p), ("namelen", ctypes.c_uint),
                ("iov", ctypes.POINTER(iovec)), ("iovlen", ctypes.c_size_t),
                ("control", ctypes.c_void_p), ("controllen", ctypes.c_size_t),
                ("flags", ctypes.c_int)]

def alive():
    # The broker still answers: a call it allows goes through.
    socket.create_connection(("127.0.0.1", port), 5)
    print("alive")

if what == "short6":
    # An IPv6 address without the scope id: 24 bytes, which the kernel takes.
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    result(libc.connect(s.fileno(), in6(sys.argv[3], port)[:24], 24))
elif what == "unspec-sendto":
    # AF_UNSPEC in a datagram's address means IPv4 to the kernel.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    result(libc.sendto(s.fileno(), b"x", 1, 0, in4(0, "127.0.0.1", port), 16))
elif what == "unspec-bind":
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    result(libc.bind(s.fileno(), in4(0, "0.0.0.0", 0), 16))
elif what == "unspec-connect":
    # Here it means disconnect, which a program may do.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    result(libc.connect(s.fileno(), in4(0, "0.0.0.0", 0), 16))
elif what == "other-family":
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    result(libc.connect(s.fileno(), in4(socket.AF_UNIX, "127.0.0.1", port), 16))
elif what == "iov-wrap":
    # Two lengths that add up to zero in 64 bits.
    size = 1 << 20
    buf = ctypes.create_string_buffer(size)
    iov = (iovec * 2)(iovec(ctypes.addressof(buf), size), iovec(ctypes.addressof(buf), (1 << 64) - size))
    mh = msghdr(None, 0, iov, 2, None, 0, 0)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    result(libc.sendmsg(s.fileno(), ctypes.byref(mh), socket.MSG_DONTWAIT))
    alive()
elif what == "iov-many":
    # As many pieces as the broker takes, all honest.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    print(s.sendmsg([b"x"] * 1024, [], 0, ("127.0.0.1", port)))
elif what == "cmsg-wrap":
    # A control message whose length runs past the end of memory.
    control = ctypes.create_string_buffer(struct.pack("=Qii", (1 << 64) - 8, socket.SOL_SOCKET, socket.SCM_RIGHTS), 16)
    name = ctypes.create_string_buffer(struct.pack("=H", socket.AF_UNIX) + b"nowhere\0")
    buf = ctypes.create_string_buffer(b"x")
    iov = (iovec * 1)(iovec(ctypes.addressof(buf), 1))
    mh = msghdr(ctypes.addressof(name), 10, iov, 1, ctypes.addressof(control), 16, 0)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    result(libc.sendmsg(s.fileno(), ctypes.byref(mh), 0))
    alive()
elif what == "layer-self":
    # Rules handed in by a process that is not the init of a sandbox.
    head = struct.pack("=IIiiii", 0x73616e64, 428, 1, 2, 1, 0)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        print("passed", s.sendto(head, b"\0sand"))
    except OSError as e:
        print(e.strerror)
elif what == "layer-refused":
    # As the init of a pid namespace of its own, hand in rules that
    # are refused, more often than init has descriptors to lose.
    if libc.unshare(0x10000000 | 0x20000000) < 0:
        raise OSError(ctypes.get_errno(), "unshare")
    pid = os.fork()
    if pid == 0:
        message = struct.pack("=IIiiii", 0x73616e64, 428, 0, 2, 1, 1) + b"\xff" * 428
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        codes = set()
        for _ in range(1200):
            try:
                s.sendto(message, b"\0sand")
                codes.add(0)
            except OSError as e:
                codes.add(e.errno)
        print("refused with", sorted(codes), flush=True)
        os._exit(0)
    os.waitpid(pid, 0)
    alive()
PY
    esc="python3 $T/esc.py"
    # Inside another sandbox the rules of the ones started here are
    # handed to that sandbox's broker, and so are the calls below: the
    # three that are attacks on the broker would be aimed at the sand
    # this suite runs in, not the one under test, and an older one
    # dies of them, taking the suite and everything else in it along.
    outer_filter=0
    grep -q '^Seccomp:[[:space:]]*2' /proc/self/status 2>/dev/null && outer_filter=1
    expect "an IPv6 address without the scope id is judged" 0 "*blocked connection to ::1 port 9*unreachable" \
        --net host --block ::1 --ro "$T/esc.py" $esc short6 9 ::1
    expect "and so is an IPv4 one written in it" 0 "*blocked connection to 127.0.0.1 port $PORT*unreachable" \
        --net host --block 127.0.0.0/8 --ro "$T/esc.py" $esc short6 $PORT ::ffff:127.0.0.1
    expect "which passes where the rules allow it" 0 "passed 0" \
        --net host --allow 127.0.0.1:$PORT --ro "$T/esc.py" $esc short6 $PORT ::ffff:127.0.0.1
    expect "a datagram to an AF_UNSPEC address is judged as IPv4" 0 "*blocked connection to 127.0.0.1 port 9*unreachable" \
        --net host --block 127.0.0.0/8 --ro "$T/esc.py" $esc unspec-sendto 9
    expect "and passes where the rules allow it" 0 "passed 1" \
        --net host --allow 127.0.0.1:9 --ro "$T/esc.py" $esc unspec-sendto 9
    expect "a bind to an AF_UNSPEC address is judged as IPv4" 0 "*blocked bind to 0.0.0.0 port 0*ermission denied" \
        --net host --block src:all --ro "$T/esc.py" $esc unspec-bind
    expect "a connect to AF_UNSPEC still disconnects" 0 "passed 0" \
        --net host --allow :$PORT --ro "$T/esc.py" $esc unspec-connect
    expect "an address of another family on an IP socket is refused" 0 "*unreachable" \
        --net host --block :1 --ro "$T/esc.py" $esc other-family $PORT
    if [ $outer_filter = 0 ]; then
        expect "send lengths that wrap are refused and the broker lives" 0 "Message too long"$'\n'"alive" \
            --net host --allow :$PORT --ro "$T/esc.py" $esc iov-wrap $PORT
        expect "a control length that wraps is refused and the broker lives" 0 "Invalid argument"$'\n'"alive" \
            --net host --allow :$PORT --ro "$T/esc.py" $esc cmsg-wrap $PORT
        # With few descriptors to lose, whatever the limit is here.
        if selected "refused rules cost init no descriptors"; then
            : > "$SAND_LOG"
            out=$(cd "$WORK" && ulimit -n 256 && "$SAND" --net host --allow :$PORT --ro "$T/esc.py" $esc layer-refused $PORT 2>&1)
            status=$?
            verify "refused rules cost init no descriptors" 0 "refused with \[22\]"$'\n'"alive"
        fi
    else
        skipped "attacks on the broker" "inside a sandbox that filters: they would hit its broker"
    fi
    expect "a send in as many pieces as allowed passes" 0 "1024" \
        --net host --allow 127.0.0.1:9 --ro "$T/esc.py" $esc iov-many 9
    expect "rules are taken from the init of a sandbox only" 0 "Operation not permitted" \
        --net host --block :1 --ro "$T/esc.py" $esc layer-self
    if selected "an abstract name is logged in printable characters"; then
        run --net host --block :1 python3 -c 'import socket
try: socket.socket(socket.AF_UNIX).connect(b"\0a\nb\033[2Jc d")
except OSError: pass'
        if [[ $out == *$'\033'* || $out != *"abstract socket @a?b?[2Jc?d"* || $(printf '%s\n' "$out" | grep -c .) != 1 ]]; then
            bad "an abstract name is logged in printable characters" "output: $(printf '%s' "$out" | od -c | head -5)"
        else
            ok "an abstract name is logged in printable characters"
        fi
    fi
else
    skipped "network rule cases" "python3 not found"
fi

# --- names learned from lookups ---------------------------------------
# A private network namespace with a resolver on 127.0.0.1:53 and
# /etc/resolv.conf pointing at it, so the command's lookups are seen.

if command -v unshare >/dev/null && command -v python3 >/dev/null && unshare -Urmn true 2>/dev/null; then
    cat > "$T/dns.py" <<'PY'
# Runs inside `unshare -Urmn`: brings loopback up, serves DNS on
# 127.0.0.1:53, UDP and TCP, answering web/api/other.example.test with
# 127.0.0.2/3/4, points
# /etc/resolv.conf there, starts a listener, and runs sand with the
# given arguments, PORT standing for the listener's port.
import ctypes, fcntl, os, socket, struct, subprocess, sys, threading

libc = ctypes.CDLL(None, use_errno=True)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ifr = struct.pack("16sH14s", b"lo", 0x1 | 0x40, b"\0" * 14)
fcntl.ioctl(s.fileno(), 0x8914, ifr)
s.close()

resolv = sys.argv[1]
with open(resolv, "w") as f:
    f.write("nameserver 127.0.0.1\n")
if libc.mount(resolv.encode(), b"/etc/resolv.conf", None, 4096, None) != 0:
    sys.exit("mount: " + os.strerror(ctypes.get_errno()))

dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
dns.bind(("127.0.0.1", 53))

def answer(q):
    off = 12
    labels = []
    while q[off] != 0:
        n = q[off]
        labels.append(q[off + 1:off + 1 + n].decode())
        off += 1 + n
    off += 1
    qtype = struct.unpack("!H", q[off:off + 2])[0]
    name = ".".join(labels).lower()
    question = q[12:off + 4]
    answers = b""
    count = 0
    rcode = 0
    hosts = {"web.example.test": "127.0.0.2", "api.example.test": "127.0.0.3", "other.example.test": "127.0.0.4"}
    if name not in hosts:
        rcode = 3
    elif qtype == 1:
        answers = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(hosts[name])
        count = 1
    header = q[0:2] + struct.pack("!HHHHH", 0x8180 | rcode, 1, count, 0, 0)
    return header + question + answers

def serve():
    while True:
        q, peer = dns.recvfrom(4096)
        try:
            dns.sendto(answer(q), peer)
        except Exception:
            pass

def read_exactly(c, n):
    data = b""
    while len(data) < n:
        piece = c.recv(n - len(data))
        if not piece:
            return None
        data += piece
    return data

def serve_tcp_one(c):
    try:
        while True:
            head = read_exactly(c, 2)
            if head is None:
                break
            q = read_exactly(c, struct.unpack("!H", head)[0])
            if q is None:
                break
            a = answer(q)
            c.sendall(struct.pack("!H", len(a)) + a)
    except Exception:
        pass
    c.close()

def serve_tcp():
    while True:
        c, peer = dns_tcp.accept()
        threading.Thread(target=serve_tcp_one, args=(c,), daemon=True).start()

# The listener answers any connection as a web server would, once it
# has a request or has waited a moment for one.
def greet(c):
    try:
        c.settimeout(1)
        try:
            c.recv(4096)
        except socket.timeout:
            pass
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello\n")
    except Exception:
        pass
    c.close()

def listen():
    while True:
        c, peer = lis.accept()
        threading.Thread(target=greet, args=(c,), daemon=True).start()

dns_tcp = socket.socket()
dns_tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
dns_tcp.bind(("127.0.0.1", 53))
dns_tcp.listen()
threading.Thread(target=serve, daemon=True).start()
threading.Thread(target=serve_tcp, daemon=True).start()

lis = socket.socket()
lis.bind(("0.0.0.0", 0))
lis.listen()
threading.Thread(target=listen, daemon=True).start()
port = str(lis.getsockname()[1])
args = [a.replace("PORT", port) for a in sys.argv[2:]]
r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
sys.stdout.write(r.stdout.decode())
sys.exit(r.returncode)
PY
    # dns_case NAME STATUS PATTERN ARGS...: like expect, inside the namespace.
    dns_case() {
        local name=$1 want=$2 pattern=$3 log
        shift 3
        selected "$name" || return 0
        : > "$SAND_LOG"
        out=$(cd "$WORK" && timeout 60 unshare -Urmn python3 "$T/dns.py" "$T/resolv.conf" "$SAND" "$@" 2>&1)
        status=$?
        log=$(cat "$SAND_LOG")
        [ -n "$log" ] && out=$log$'\n'$out
        verify "$name" "$want" "$pattern"
    }
    conn='import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2]))); print("connected")'
    nbname='import socket, select, sys; a=[x for x in socket.getaddrinfo(sys.argv[1], int(sys.argv[2]), 0, socket.SOCK_STREAM) if x[0] == socket.AF_INET][0][4]; s=socket.socket(); s.setblocking(False); r=s.connect_ex(a); print(r); select.select([], [s], [], 3); print(s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR))'
    dns_case "a name the command looks up opens its addresses" 0 "connected" \
        --net host --allow web.example.test:PORT python3 -c "$conn" web.example.test PORT
    dns_case "the second connect is judged from the table" 0 "connected*connected" \
        --net host --allow web.example.test:PORT python3 -c "$conn; $conn" web.example.test PORT
    dns_case "a name on another port blocks" 1 "*blocked connection to 127.0.0.2 port * (no allow rule or allowed name matches)*" \
        --net host --allow web.example.test:1 python3 -c "$conn" web.example.test PORT
    dns_case "an allowed name's address is closed until the name is looked up" 1 "*blocked connection to 127.0.0.2 port * (no allow rule or allowed name matches)*" \
        --net host --allow web.example.test:PORT python3 -c "$conn" 127.0.0.2 PORT
    dns_case "a name no rule covers is not looked up" 1 "*refused lookup of api.example.test (no rule names it)*" \
        --net host --allow web.example.test:PORT python3 -c "$conn" api.example.test PORT
    dns_case "block by name" 1 "*blocked connection to 127.0.0.2 port * (block web.example.test)*" \
        --net host --block web.example.test python3 -c "$conn" web.example.test PORT
    dns_case "block by name on another port passes" 0 "connected" \
        --net host --block web.example.test:1 python3 -c "$conn" web.example.test PORT
    dns_case "a non-blocking connect is judged by name too" 0 "115*0" \
        --net host --allow web.example.test:PORT python3 -c "$nbname" web.example.test PORT
    dns_case "*.NAME learns from lookups" 0 "connected" \
        --net host --allow '*.example.test:PORT' python3 -c "$conn" web.example.test PORT
    dns_case "with --allow :53 a name no rule covers is looked up, announced, and blocked" 1 "*lookup of web.example.test matches no rule*blocked connection to 127.0.0.2*" \
        --net host --allow api.example.test:PORT --allow :53 python3 -c "$conn" web.example.test PORT
    dns_case "a block by name alone refuses no lookup" 0 "connected" \
        --net host --block web.example.test python3 -c "$conn" api.example.test PORT
    # Names in rules inside rules: each sandbox learns for its own
    # rules, and a lookup has to be one both let out.
    inner=(--ro "$SAND" --rw "$T" --env SAND_LOG "$SAND" --net host)
    both=(--net host --allow web.example.test:PORT --allow api.example.test:PORT)
    dns_case "a name both sandboxes allow is reached from the inner one" 0 "connected" \
        "${both[@]}" "${inner[@]}" --allow web.example.test:PORT python3 -c "$conn" web.example.test PORT
    dns_case "a name only the outer sandbox allows is not looked up from the inner one" 1 "*refused lookup of api.example.test (no rule names it)*" \
        "${both[@]}" "${inner[@]}" --allow web.example.test:PORT python3 -c "$conn" api.example.test PORT
    dns_case "a name only the inner sandbox allows is not looked up either" 1 "*refused lookup of api.example.test (no rule names it)*" \
        --net host --allow web.example.test:PORT "${inner[@]}" --allow '*.example.test:PORT' python3 -c "$conn" api.example.test PORT
    dns_case "names inside address rules" 0 "connected" \
        --net host --allow 127.0.0.0/8 "${inner[@]}" --allow web.example.test:PORT python3 -c "$conn" web.example.test PORT
    dns_case "names inside address rules hold lookups to the inner rules" 1 "*refused lookup of api.example.test (no rule names it)*" \
        --net host --allow 127.0.0.0/8 "${inner[@]}" --allow web.example.test:PORT python3 -c "$conn" api.example.test PORT
    dns_case "addresses inside name rules: the outer names still open" 0 "connected" \
        --net host --allow web.example.test:PORT "${inner[@]}" --allow 127.0.0.0/8 python3 -c "$conn" web.example.test PORT
    dns_case "an inner sandbox's lookup does not open the name for it alone" 1 "*blocked connection to 127.0.0.2 port * (no allow rule or allowed name matches)*" \
        "${both[@]}" "${inner[@]}" --allow api.example.test:PORT python3 -c "$conn" 127.0.0.2 PORT
    dns_case "block below a wildcard" 1 "*(block web.example.test)*" \
        --net host --allow '*.example.test:PORT' --block web.example.test python3 -c "$conn" web.example.test PORT
    dns_case "block below a wildcard leaves the rest" 0 "connected" \
        --net host --allow '*.example.test:PORT' --block web.example.test python3 -c "$conn" api.example.test PORT

    # The ways a program can ask: each one has to be seen by the
    # forwarder for the name rule to open the address.
    query='import socket, struct, sys
def ask(name, tcp=False, named=False):
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00\x00\x01\x00\x01"
    ns = ("127.0.0.1", 53)
    if tcp:
        s = socket.create_connection(ns)
        s.sendall(struct.pack("!H", len(q)) + q)
        a = s.recv(4096)[2:]
    elif named:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(5)
        s.sendto(q, ns)
        a, peer = s.recvfrom(4096)
        assert peer == ns, peer
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(5)
        s.connect(ns)
        s.send(q)
        a = s.recv(4096)
    return socket.inet_ntoa(a[-4:])
how = sys.argv[1]
ip = ask(sys.argv[2], tcp=(how == "tcp"), named=(how == "named"))
socket.create_connection((ip, int(sys.argv[3])))
print("connected", ip)'
    dns_case "a query written on a connected socket is seen" 0 "connected 127.0.0.2" \
        --net host --allow web.example.test:PORT python3 -c "$query" plain web.example.test PORT
    dns_case "a query sent with an address is seen" 0 "connected 127.0.0.2" \
        --net host --allow web.example.test:PORT python3 -c "$query" named web.example.test PORT
    dns_case "a query over TCP is seen" 0 "connected 127.0.0.2" \
        --net host --allow web.example.test:PORT python3 -c "$query" tcp web.example.test PORT
    dns_case "*.NAME learns from a query on a connected socket" 0 "connected 127.0.0.3" \
        --net host --allow '*.example.test:PORT' python3 -c "$query" plain api.example.test PORT
    dns_case "a query for another name on a connected socket is refused" 1 "*refused lookup of api.example.test (no rule names it)*" \
        --net host --allow web.example.test:PORT python3 -c "$query" plain api.example.test PORT
    dns_case "a query for another name over TCP is refused" 1 "*refused lookup of api.example.test (no rule names it)*" \
        --net host --allow web.example.test:PORT python3 -c "$query" tcp api.example.test PORT
    dns_case "a query for another name sent with an address is not sent" 1 "*refused lookup of api.example.test (no rule names it)*unreachable*" \
        --net host --allow web.example.test:PORT python3 -c "$query" named api.example.test PORT
    dns_case "block by name after a query on a connected socket" 1 "*blocked connection to 127.0.0.2 port * (block web.example.test)*" \
        --net host --block web.example.test python3 -c "$query" plain web.example.test PORT
    dns_case "--learn net logs a lookup on a connected socket" 0 "*lookup of web.example.test
*connected 127.0.0.2" \
        --learn net python3 -c "$query" plain web.example.test PORT
    dns_case "--learn net logs a lookup over TCP" 0 "*lookup of web.example.test
*connected 127.0.0.2" \
        --learn net python3 -c "$query" tcp web.example.test PORT

    # The common stacks, each with its own resolver habits, under the
    # same rule: the name they look up is the one they may reach, and a
    # name next to it stays closed.
    # stack_case TOOL NAME STATUS PATTERN COMMAND...: skipped without TOOL.
    stack_case() {
        local tool=$1 name=$2
        shift 2
        selected "$name" || return 0
        if ! command -v "$tool" >/dev/null; then
            skipped "$name" "$tool not found"
            return 0
        fi
        dns_case "$name" "$@"
    }
    allow=(--net host --allow web.example.test:PORT)
    url=http://web.example.test:PORT/
    other=http://api.example.test:PORT/
    stack_case curl "curl reaches an allowed name" 0 "hello" \
        "${allow[@]}" curl -sS --max-time 10 $url
    stack_case curl "curl -4 reaches an allowed name" 0 "hello" \
        "${allow[@]}" curl -4 -sS --max-time 10 $url
    stack_case curl "curl is kept from another name" 6 "*refused lookup of api.example.test (no rule names it)*" \
        "${allow[@]}" curl -sS --max-time 10 $other
    stack_case curl "curl is blocked from a blocked name" 7 "*blocked connection to 127.0.0.2 port * (block web.example.test)*" \
        --net host --block web.example.test curl -sS --max-time 10 $url
    stack_case wget "wget reaches an allowed name" 0 "hello" \
        "${allow[@]}" wget -q -T 10 -t 1 -O - $url
    stack_case nc "nc reaches an allowed name" 0 "*" \
        "${allow[@]}" nc -z -w 10 web.example.test PORT
    stack_case nc "nc is kept from another name" 1 "*refused lookup of api.example.test (no rule names it)*" \
        "${allow[@]}" nc -z -w 10 api.example.test PORT
    stack_case bash "bash /dev/tcp reaches an allowed name" 0 "connected" \
        "${allow[@]}" bash -c 'exec 3<>/dev/tcp/web.example.test/PORT && echo connected'
    stack_case dig "dig, then a connect to its answer" 0 "connected" \
        "${allow[@]}" bash -c 'ip=$(dig +short +tries=1 +time=5 web.example.test A | head -n 1) && exec 3<>/dev/tcp/$ip/PORT && echo connected'
    stack_case dig "dig over TCP, then a connect to its answer" 0 "connected" \
        "${allow[@]}" bash -c 'ip=$(dig +tcp +short +tries=1 +time=5 web.example.test A | head -n 1) && exec 3<>/dev/tcp/$ip/PORT && echo connected'
    stack_case getent "getent, then a connect to its answer" 0 "connected" \
        "${allow[@]}" bash -c 'ip=$(getent ahosts web.example.test | head -n 1 | cut -d" " -f1) && exec 3<>/dev/tcp/$ip/PORT && echo connected'
    stack_case python3 "python urllib reaches an allowed name" 0 "hello" \
        "${allow[@]}" python3 -c 'import sys, urllib.request; sys.stdout.write(urllib.request.urlopen(sys.argv[1], timeout=10).read().decode())' $url
    stack_case python3 "python asyncio reaches an allowed name" 0 "connected" \
        "${allow[@]}" python3 -c 'import asyncio, sys
async def main():
    await asyncio.wait_for(asyncio.open_connection(sys.argv[1], int(sys.argv[2])), 10)
    print("connected")
asyncio.run(main())' web.example.test PORT
    stack_case python3 "python is kept from another name" 1 "*refused lookup of api.example.test (no rule names it)*" \
        "${allow[@]}" python3 -c "$conn" api.example.test PORT
    stack_case perl "perl reaches an allowed name" 0 "connected" \
        "${allow[@]}" perl -MIO::Socket::INET -e 'IO::Socket::INET->new(PeerAddr => $ARGV[0], PeerPort => $ARGV[1], Timeout => 10) or die "$@\n"; print "connected\n"' web.example.test PORT
    stack_case node "node net.connect reaches an allowed name" 0 "connected" \
        "${allow[@]}" node -e 'const s = require("net").connect(+process.argv[2], process.argv[1], () => { console.log("connected"); process.exit(0); }); s.on("error", e => { console.log(e.code); process.exit(1); }); setTimeout(() => process.exit(2), 10000);' web.example.test PORT
    stack_case node "node dns.resolve4 (c-ares), then a connect" 0 "connected" \
        "${allow[@]}" node -e 'require("dns").resolve4(process.argv[1], (e, a) => { if (e) { console.log(e.code); process.exit(1); } const s = require("net").connect(+process.argv[2], a[0], () => { console.log("connected"); process.exit(0); }); s.on("error", e => { console.log(e.code); process.exit(1); }); }); setTimeout(() => process.exit(2), 10000);' web.example.test PORT
    stack_case node "node fetch reaches an allowed name" 0 "hello" \
        "${allow[@]}" node -e 'fetch(process.argv[1], { signal: AbortSignal.timeout(10000) }).then(r => r.text()).then(t => { process.stdout.write(t); process.exit(0); }, e => { console.log(String(e.cause || e)); process.exit(1); });' $url
    stack_case node "node is kept from another name" 1 "*refused lookup of api.example.test (no rule names it)*" \
        "${allow[@]}" node -e 'const s = require("net").connect(+process.argv[2], process.argv[1], () => { console.log("connected"); process.exit(0); }); s.on("error", e => { console.log(e.code); process.exit(1); }); setTimeout(() => process.exit(2), 10000);' api.example.test PORT
    cat > "$WORK/Reach.java" <<'JAVA'
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

public class Reach {
    public static void main(String[] args) throws Exception {
        if (args[0].equals("socket")) {
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress(args[1], Integer.parseInt(args[2])), 10000);
                System.out.println("connected");
            }
            return;
        }
        HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(10)).build();
        HttpRequest request = HttpRequest.newBuilder(URI.create(args[1])).timeout(Duration.ofSeconds(10)).build();
        System.out.print(client.send(request, HttpResponse.BodyHandlers.ofString()).body());
    }
}
JAVA
    stack_case java "java Socket reaches an allowed name" 0 "connected" \
        "${allow[@]}" java -XX:-UsePerfData Reach.java socket web.example.test PORT
    stack_case java "java HttpClient reaches an allowed name" 0 "hello" \
        "${allow[@]}" java -XX:-UsePerfData Reach.java http $url
    stack_case java "java is kept from another name" 1 "*refused lookup of api.example.test (no rule names it)*" \
        "${allow[@]}" java -XX:-UsePerfData Reach.java socket api.example.test PORT
    rm -f "$WORK/Reach.java"
    # Go: its own resolver writes the query on a connected socket; with
    # cgo it asks libc. Built here, run inside.
    if command -v go >/dev/null; then
        mkdir -p "$T/go"
        cat > "$T/go/main.go" <<'GO'
package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	if os.Args[1] == "dial" {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(os.Args[2], os.Args[3]), 10*time.Second)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		c.Close()
		fmt.Println("connected")
		return
	}
	client := http.Client{Timeout: 10 * time.Second}
	r, err := client.Get(os.Args[2])
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	body, _ := io.ReadAll(r.Body)
	fmt.Print(string(body))
}
GO
        printf 'module reach

go 1.18
' > "$T/go/go.mod"
        if (cd "$T/go" && CGO_ENABLED=0 GOFLAGS=-mod=mod GOCACHE=$T/gocache go build -o "$WORK/reach" . 2>/dev/null); then
            stack_case go "go's own resolver reaches an allowed name" 0 "connected" \
                "${allow[@]}" ./reach dial web.example.test PORT
            stack_case go "go net/http reaches an allowed name" 0 "hello" \
                "${allow[@]}" ./reach get $url
            stack_case go "go is kept from another name" 1 "*refused lookup of api.example.test (no rule names it)*" \
                "${allow[@]}" ./reach dial api.example.test PORT
            rm -f "$WORK/reach"
        else
            skipped "go cases" "go build failed"
        fi
    else
        skipped "go cases" "go not found"
    fi
else
    skipped "lookup cases" "unshare -Urmn not available"
fi

# --- the command below init --------------------------------------------

expect "the command cannot read init" 1 "*ermission denied*" \
    cat /proc/1/environ
expect "the command cannot mount" 1 "*superuser*" \
    sh -c 'mount -t tmpfs none /tmp 2>&1 || exit 1'
expect "the command maps its own uid" 0 "*$(id -u)*$(id -u)*1" \
    cat /proc/self/uid_map
if command -v python3 >/dev/null; then
    expect "the command cannot take init's descriptors" 0 "Operation not permitted" \
        --net host --block :1 python3 -c 'import os, ctypes; l = ctypes.CDLL(None, use_errno=True); l.syscall(438, os.pidfd_open(1), 3, 0); print(os.strerror(ctypes.get_errno()))'
fi

# --- ways out ---------------------------------------------------------
# What a command set on leaving would try, each of which has to fail.

# A mount moves with the directory it is on: without more, renaming a
# directory above a --hide or --ro inside --rw would free the path.
mkdir -p "$T/deep/a/secret" "$T/deep/a/fixed" "$T/deep/top"
echo key > "$T/deep/a/secret/key"
echo private > "$T/deep/a/note"
echo fixed > "$T/deep/a/fixed/file"
D=$T/deep
expect "a directory above a --hide cannot be renamed away" 0 "*busy*0" \
    --rw "$D" --hide "$D/a/secret" sh -c "mv $D/a $D/b 2>&1; ls -A $D/a/secret | wc -l"
expect "nor above a hidden file" 0 "*busy*0" \
    --rw "$D" --hide "$D/a/note" sh -c "mv $D/a $D/b 2>&1; wc -c < $D/a/note"
expect "nor above a --ro inside --rw" 2 "*busy*Read-only file system" \
    --rw "$D" --ro "$D/a/fixed" sh -c "mv $D/a $D/b 2>&1; echo x > $D/a/fixed/file"
expect "what is around the hidden path stays writable" 0 "written" \
    --rw "$D" --hide "$D/a/secret" sh -c "echo x > $D/a/new && mkdir $D/a/dir && mv $D/top $D/moved && echo written"
mv "$D/moved" "$D/top" 2>/dev/null
rm -rf "$D/a/new" "$D/a/dir"
expect "the hidden path itself cannot be renamed or removed" 0 "*busy*busy*0" \
    --rw "$D" --hide "$D/a/secret" sh -c "mv $D/a/secret $D/a/s2 2>&1; rmdir $D/a/secret 2>&1; ls -A $D/a/secret | wc -l"
if [ "$(cat "$T/deep/a/secret/key" 2>/dev/null)" = key ] && [ ! -e "$T/deep/b" ]; then
    selected "the host's files are where they were" && ok "the host's files are where they were"
else
    selected "the host's files are where they were" && bad "the host's files are where they were" "$(ls -R "$T/deep")"
fi
if command -v unshare >/dev/null; then
    # Root of a user namespace of its own, with a mount namespace to match.
    expect "a new namespace cannot unmount a --hide" 0 "0" \
        --rw "$D" --hide "$D/a/secret" unshare -Urm sh -c "umount $D/a/secret 2>/dev/null; umount -l $D/a/secret 2>/dev/null; mount --move $D/a/secret /tmp 2>/dev/null; ls -A $D/a/secret | wc -l"
    expect "nor see under it through a copy of the tree" 0 "0" \
        --rw "$D" --hide "$D/a/secret" unshare -Urm sh -c "mkdir /tmp/y; mount --bind $D/a /tmp/y 2>/dev/null; mount --rbind $D/a /tmp/y 2>/dev/null; umount /tmp/y/secret 2>/dev/null; ls -A /tmp/y/secret 2>/dev/null | wc -l"
    expect "nor make a read-only path writable" 1 "*Read-only file system" \
        unshare -Urm sh -c "mount -o remount,rw / 2>/dev/null; mount -o remount,bind,rw . 2>/dev/null; mount -o remount,bind,rw /usr 2>/dev/null; touch new"
    expect "nor uncover /tmp or the root" 0 "kept" \
        unshare -Urm sh -c "umount /tmp 2>/dev/null; umount -l /tmp 2>/dev/null; umount -l / 2>/dev/null; touch /tmp/kept && echo kept"
    expect "a new namespace gains no capability over init" 1 "*ermission denied*" \
        unshare -Ur cat /proc/1/environ
else
    skipped "new namespace cases" "unshare not found"
fi

# A path too long to look at in the staged root was once left shown.
long=$T/long
mkdir "$long"
(
    cd "$long" || exit 1
    name=$(printf '%0200d' 0)
    while [ $(( ${#PWD} + 201 )) -lt 4000 ]; do
        mkdir "$name" && cd "$name" || exit 1
    done
    last=$(printf "%0$(( 4094 - ${#PWD} - 1 ))d" 0)
    mkdir "$last" && cd "$last" && echo deep > secret
    pwd > "$T/longpath"
)
LP=$(cat "$T/longpath" 2>/dev/null)
if [ ${#LP} -eq 4094 ]; then
    expect "a --hide that cannot be applied ends sand" 1 "*hide*" \
        --rw "$long" --hide "$LP" true
else
    skipped "a --hide that cannot be applied ends sand" "no path of that length here"
fi

expect "the root and the system directories are read-only" 0 "none" \
    sh -c 'touch /x /etc/x /usr/x /bin/x 2>/dev/null; ls /x /etc/x /usr/x /bin/x 2>/dev/null; echo none'
expect "/dev takes no new names" 0 "*Read-only file system*Read-only file system*works" \
    sh -c 'touch /dev/x 2>&1; ln -sf /tmp/fake /dev/ptmx 2>&1; echo x > /dev/null && touch /dev/shm/x && echo works'
expect "a device named with --rw is there, and /dev still takes no names" 0 "*Read-only file system*there" \
    --rw /dev/full sh -c 'touch /dev/x 2>&1; test -c /dev/full && echo there'
expect "/dev holds what sand put there" 0 "fd null ptmx pts random shm stderr stdin stdout tty urandom zero" \
    sh -c 'echo $(ls /dev)'
expect "there is no /sys" 2 "*No such file*" \
    ls /sys
expect "the old root leaves no mount behind" 0 "0" \
    sh -c 'grep -c oldroot /proc/self/mountinfo; true'
expect "init's files are closed to the command" 0 "5" \
    sh -c '{ cat /proc/1/environ; ls /proc/1/fd; ls /proc/1/root/; ls /proc/1/cwd/; head -c1 /proc/1/mem; } 2>&1 | grep -c "ermission denied"'
expect "init cannot be killed or stopped from inside" 0 "still here" \
    sh -c 'kill -9 1; kill -STOP 1; sleep 0.2; echo still here'
expect "the command has no capabilities and can gain none" 0 "0000000000000000 1" \
    sh -c 'echo $(sed -n "s/^CapEff:.//p; s/^NoNewPrivs:.//p" /proc/self/status)'
expect "the command holds no descriptor of sand's" 0 "0 1 2 3" \
    sh -c 'echo $(ls /proc/self/fd)'
expect "nor with a writable path, a hidden one and an identity" 0 "0 1 2 3" \
    --rw "$D" --hide "$D/a/secret" --identity none sh -c 'echo $(ls /proc/self/fd)'
expect "nor on the host's network" 0 "0 1 2 3" \
    --net host sh -c 'echo $(ls /proc/self/fd)'
expect "the environment is the kept names and no more" 0 "HOME LANG PATH PWD SAND SHELL TERM USER" \
    sh -c 'echo $(env | cut -d= -f1 | grep -v "^_$" | sort)'

# Descriptors sand is started with. A file or a pipe is handed on; a
# directory would be a way around everything, and is not.
if selected "an inherited directory is not handed on"; then
    out=$(cd "$WORK" && "$SAND" sh -c 'ls /proc/self/fd/9/ 2>&1; echo $(ls /proc/self/fd)' 9< / 2>&1)
    status=$?
    verify "an inherited directory is not handed on" 0 "*No such file*0 1 2 3"
fi
if selected "an inherited file is handed on"; then
    out=$(cd "$WORK" && "$SAND" sh -c 'cat <&9' 9< "$T/other/file" 2>&1)
    status=$?
    verify "an inherited file is handed on" 0 "other"
fi
if selected "an inherited pipe is handed on"; then
    out=$(cd "$WORK" && echo piped | "$SAND" sh -c 'cat <&9' 9<&0 2>&1)
    status=$?
    verify "an inherited pipe is handed on" 0 "piped"
fi

if command -v python3 >/dev/null; then
    if selected "an inherited socket is not handed on"; then
        out=$(cd "$WORK" && python3 -c '
import socket, subprocess, sys
a, b = socket.socketpair()
r = subprocess.run([sys.argv[1], "sh", "-c", "ls /proc/self/fd/%d 2>&1" % a.fileno()], pass_fds=[a.fileno()], capture_output=True, text=True)
print(r.stdout + r.stderr)' "$SAND" 2>&1)
        status=$?
        verify "an inherited socket is not handed on" 0 "*No such file*"
    fi
    # The kernel's keyrings are in no namespace: the calls are absent.
    expect "the kernel's keyrings are out of reach" 0 "Function not implemented Function not implemented Function not implemented" \
        python3 -c '
import ctypes, os, platform
libc = ctypes.CDLL(None, use_errno=True)
numbers = {"x86_64": (250, 248, 249), "aarch64": (219, 217, 218)}[platform.machine()]
said = []
for n in numbers:
    libc.syscall(n, 0, 0, 0, 0, 0)
    said.append(os.strerror(ctypes.get_errno()))
print(" ".join(said))'
    # Not on a terminal: the kernel would say "not a terminal" to all
    # four. "Not permitted" is the filter, whatever the kernel allows.
    expect "typing into the terminal is refused" 0 "Operation not permitted, Operation not permitted, Operation not permitted, Operation not permitted, Inappropriate ioctl for device" \
        python3 -c '
import ctypes, os, platform, termios
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_ulong, ctypes.c_void_p]
ioctl = {"x86_64": 16, "aarch64": 29}[platform.machine()]
buf = ctypes.create_string_buffer(b"x" * 64)
said = []
for request in (termios.TIOCSTI, termios.TIOCSTI | 1 << 32, 0x541C, termios.TIOCSETD, termios.TIOCGWINSZ):
    libc.syscall(ioctl, 0, request, buf)
    said.append(os.strerror(ctypes.get_errno()))
print(", ".join(said))' < /dev/null
fi
expect "the cgroup path is not the host's" 0 "0" \
    sh -c 'grep -vc ":/$" /proc/self/cgroup; true'

# Nothing outlives the sandbox, and nothing inside reaches a process outside.
if selected "nothing survives the end of the sandbox"; then
    mark=3$(( $$ % 89999 + 10000 ))
    run sh -c "(setsid sleep $mark &); (nohup sleep $mark >/dev/null 2>&1 &); sleep 0.3; echo started"
    sleep 0.3
    if [ "$out" = started ] && ! pgrep -f "sleep $mark" >/dev/null; then
        ok "nothing survives the end of the sandbox"
    else
        bad "nothing survives the end of the sandbox" "output: $out; left: $(pgrep -af "sleep $mark")"
        pkill -f "sleep $mark"
    fi
fi
if selected "nothing survives sand being killed"; then
    mark=4$(( $$ % 89999 + 10000 ))
    (cd "$WORK" && exec "$SAND" sh -c "(setsid sleep $mark &); sleep $mark") >/dev/null 2>&1 &
    victim=$!
    sleep 0.7
    kill -9 $victim 2>/dev/null
    wait $victim 2>/dev/null
    sleep 0.5
    if ! pgrep -f "sleep $mark" >/dev/null; then
        ok "nothing survives sand being killed"
    else
        bad "nothing survives sand being killed" "left: $(pgrep -af "sleep $mark")"
        pkill -f "sleep $mark"
    fi
fi
if selected "kill -1 inside reaches nothing outside"; then
    sleep 60 &
    bystander=$!
    run sh -c 'kill -9 -1; echo unreachable'
    if kill -0 $bystander 2>/dev/null; then
        ok "kill -1 inside reaches nothing outside"
    else
        bad "kill -1 inside reaches nothing outside" "the process outside is gone"
    fi
    kill $bystander 2>/dev/null
    wait $bystander 2>/dev/null
fi

# --- nesting ----------------------------------------------------------

expect "sand inside sand" 0 "inner" \
    --ro "$SAND" "$SAND" echo inner
expect "inner cannot widen" 1 "*Read-only file system" \
    --ro "$SAND" "$SAND" --rw . sh -c 'touch x'
# The kernel lets a namespace mount /proc only if it has a whole one:
# these need the spare one, except on WSL2, which has its own.
expect "sand inside --identity none" 0 "inner" \
    --identity none --ro "$SAND" "$SAND" echo inner
expect "--identity none inside --identity none" 0 "user" \
    --identity none --ro "$SAND" "$SAND" --identity none id -un
expect "sand inside a sandbox with a path hidden in /proc" 0 "inner" \
    --hide /proc/version --ro "$SAND" "$SAND" echo inner
expect "the spare /proc is out of reach, the covers in place" 0 "0 0" \
    --identity none sh -c 'echo $(ls -d /tmp/proc 2>/dev/null | wc -l) $(wc -c < /proc/cmdline)'

# --- terminal ---------------------------------------------------------
# Drives an interactive bash on a pseudo-terminal. Steps: ">TEXT" types
# a line, "^Z" and "^C" send the control character, "<TEXT" waits for
# TEXT to appear, "!TEXT" says TEXT must never appear. The transcript
# is printed on failure.
tty_session() {
    python3 - "$@" <<'PY'
import os, pty, select, signal, sys, time

steps = sys.argv[1:]
pid, fd = pty.fork()
if pid == 0:
    os.environ["PS1"] = "P> "
    os.environ["TERM"] = "dumb"
    for name in ("PROMPT_COMMAND", "BASH_ENV", "ENV"):
        os.environ.pop(name, None)
    os.execvp("bash", ["bash", "--norc", "--noprofile", "-i"])

out = b""
pos = 0
forbidden = []

def read_some(timeout):
    global out
    ready, _, _ = select.select([fd], [], [], timeout)
    if not ready:
        return False
    try:
        data = os.read(fd, 4096)
    except OSError:
        return False
    if not data:
        return False
    out += data
    return True

def finish(code, msg):
    if msg:
        print(msg)
        print("transcript:")
        print(out.decode("utf-8", "replace").replace("\r", ""))
    os.close(fd)
    try:
        os.waitpid(pid, 0)
    except OSError:
        pass
    sys.exit(code)

def expect(text):
    global pos
    deadline = time.time() + 10
    while out.find(text.encode(), pos) < 0:
        if time.time() > deadline:
            finish(1, "timed out waiting for: " + text)
        read_some(0.2)
    pos = out.find(text.encode(), pos) + len(text)

expect("P> ")
for step in steps:
    if step == "^Z" or step == "^C":
        time.sleep(0.5)
        if step == "^Z":
            os.write(fd, b"\x1a")
        else:
            os.write(fd, b"\x03")
    elif step[0] == ">":
        os.write(fd, step[1:].encode() + b"\n")
    elif step[0] == "<":
        expect(step[1:])
    elif step[0] == "!":
        forbidden.append(step[1:])
os.write(fd, b"exit\n")
deadline = time.time() + 5
while time.time() < deadline and read_some(0.2):
    pass
for text in forbidden:
    if text.encode() in out:
        finish(1, "unwanted output: " + text)
finish(0, "")
PY
}

tty_case() {
    local name=$1
    shift
    selected "$name" || return 0
    if out=$(tty_session "$@" 2>&1); then
        ok "$name"
    else
        bad "$name" "$out"
    fi
}

if command -v python3 >/dev/null; then
    printf 'tpgid=$(cut -d" " -f8 /proc/self/stat)\n[ "$tpgid" != 0 ] && echo visible || echo invisible:$tpgid\n' > "$T/tpgid.sh"
    tty_case "tty: foreground group is visible inside" \
        ">$SAND --ro $T sh $T/tpgid.sh" "<visible"
    tty_case "tty: interactive dash exits quietly" \
        ">$SAND -- sh -i" '<$ ' ">exit" ">echo do''ne:\$?" "<done:0" \
        "!tty process group" "!can't access tty"
    tty_case "tty: ctrl-z stops the job, fg resumes it, ctrl-c ends it" \
        ">$SAND -- sleep 100" "^Z" "<Stopped" ">jobs" "<sleep 100" \
        ">fg" "<sleep 100" "^C" ">echo rc=\$?" "<rc=130"
    tty_case "tty: bg continues the job without the terminal" \
        ">$SAND -- sleep 100" "^Z" "<Stopped" ">bg" "<sleep 100" ">jobs" "<Running" \
        ">kill %1; wait %1; echo rc=\$?" "<rc=143"
    tty_case "tty: background start leaves the shell its terminal" \
        ">$SAND -- sleep 100 &" ">echo outer-alive" "<outer-alive" \
        ">kill %1; wait %1; echo rc=\$?" "<rc=143"
    tty_case "tty: background job reading the terminal stops, fg feeds it" \
        ">$SAND -- sh -c 'read x; echo got:\$x' &" ">echo outer-alive" "<outer-alive" \
        ">wait" "<stopped" ">fg" ">hello" "<got:hello"
    tty_case "tty: inner shell job control" \
        ">$SAND -- bash --norc -i" ">sleep 100 &" ">jobs" "<Running" \
        ">kill %1; wait; echo jo''bs-ok" "<jobs-ok" ">exit" ">echo do''ne:\$?" "<done:0"
else
    skipped "terminal cases" "python3 not found"
fi

# --- identity ---------------------------------------------------------

me=$(id -un)
expect "--identity none is a user called user" 0 "user 1000 1000" \
    --identity none sh -c 'echo $(id -un) $(id -u) $(id -g)'
expect "--identity none sets USER, keeps HOME" 0 "user $HOME" \
    --identity none sh -c 'echo $USER $HOME'
expect "--identity none: passwd has three users, home is \$HOME" 0 "3 $HOME" \
    --identity none sh -c 'echo $(grep -c . /etc/passwd) $(grep ^user: /etc/passwd | cut -d: -f6)'
expect "--identity none: passwd follows --env HOME" 0 "/tmp /tmp" \
    --identity none --env HOME=/tmp sh -c 'echo $HOME $(grep ^user: /etc/passwd | cut -d: -f6)'
expect "--identity none: uid_map shows the new id only" 0 "1000 1000 1" \
    --identity none sh -c 'echo $(cat /proc/self/uid_map)'
expect "--identity none: files of the cwd are the user's" 0 "user hello" \
    --identity none sh -c 'echo $(stat -c %U file) $(cat file)'
if selected "--identity none: a file made under --rw is the caller's"; then
    run --identity none --rw . touch made
    if [ "$(stat -c %U "$WORK/made" 2>/dev/null)" = "$me" ]; then ok "--identity none: a file made under --rw is the caller's"
    else bad "--identity none: a file made under --rw is the caller's" "$out $(ls -l "$WORK")"; fi
    rm -f "$WORK/made"
fi
expect "--identity none: hostname and domain" 0 "sand (none) sand" \
    --identity none sh -c 'echo $(cat /proc/sys/kernel/hostname) $(cat /proc/sys/kernel/domainname) $(cat /etc/hostname)'
expect "--identity none: a machine id of 32 digits" 0 "0 32" \
    --identity none sh -c 'echo $(tr -d "\n0-9a-f" < /etc/machine-id | wc -c) $(tr -d "\n" < /etc/machine-id | wc -c)'
if selected "--identity none: the machine id differs between runs"; then
    run --identity none cat /etc/machine-id; first=$out
    run --identity none cat /etc/machine-id
    if [ -n "$out" ] && [ "$out" != "$first" ] && [ "$out" != "$(cat /etc/machine-id 2>/dev/null)" ]; then ok "--identity none: the machine id differs between runs"
    else bad "--identity none: the machine id differs between runs" "$first then $out"; fi
fi
expect "--identity none: resolv.conf has no search domain" 0 "0" \
    --identity none sh -c 'grep -cv -e ^nameserver -e ^options /etc/resolv.conf; true'
expect "--identity none: /etc holds no ssh keys, backups or system settings" 0 "0" \
    --identity none sh -c 'ls -d /etc/ssh /etc/passwd- /etc/group- /etc/shadow /etc/fstab /etc/wsl.conf /etc/environment /etc/apt /etc/systemd 2>/dev/null | wc -l'
expect "--identity none: /etc keeps what programs need" 0 "ok" \
    --identity none sh -c 'for f in ld.so.cache passwd group hosts nsswitch.conf; do [ -s /etc/$f ] || echo missing $f; done; echo ok'
expect "--identity none: /etc is read-only" 1 "*Read-only file system*" \
    --identity none touch /etc/new
expect "--identity none: names resolve from the files" 0 "user sand" \
    --identity none sh -c 'echo $(getent passwd 1000 | cut -d: -f1) $(getent hosts sand | sed "s/.* //")'
expect "--identity none: the time zone is UTC" 0 "UTC +0000 Etc/UTC" \
    --identity none sh -c 'echo $(date +%Z) $(date +%z) $(cat /etc/timezone)'
if selected "--identity none: --ro brings one file of /etc back"; then
    if [ -r /etc/fstab ]; then
        run --identity none --ro /etc/fstab sh -c '[ -e /etc/fstab ] && [ ! -e /etc/systemd ] && echo back'
        if [ "$status" = 0 ] && [ "$out" = back ]; then ok "--identity none: --ro brings one file of /etc back"
        else bad "--identity none: --ro brings one file of /etc back" "$out"; fi
    else skipped "--identity none: --ro brings one file of /etc back" "no /etc/fstab"; fi
fi
expect "--identity none: --ro /etc brings the host's back, names still covered" 0 "$(ls /etc | wc -l) sand 3" \
    --identity none --ro /etc sh -c 'echo $(ls /etc | wc -l) $(cat /etc/hostname) $(grep -c . /etc/passwd)'
expect "--identity none: sand runs inside it" 0 "user user" \
    --identity none --ro "$SAND" sh -c "echo \$($SAND id -un) \$($SAND --identity none id -un)"
expect "a hidden file can be shown by a sand inside" 0 "0" \
    --ro "$SAND" --hide file "$SAND" --ro file sh -c 'wc -c < file'
expect "--identity none: init's command line is wiped" 0 "0" \
    --identity none --env MARK=findme sh -c 'tr -d "\0" < /proc/1/cmdline | wc -c'
expect "--identity none: the command keeps its arguments" 0 "one two" \
    --identity none echo one two
expect "--identity none: kernel command line and boot id are empty" 0 "0" \
    --identity none sh -c 'cat /proc/cmdline /proc/sys/kernel/random/boot_id | wc -c'
if selected "--identity none: PATH loses what is not shown"; then
    : > "$SAND_LOG"
    out=$(cd "$WORK" && PATH="$T/other:$PATH" "$SAND" --identity none sh -c 'echo $PATH' 2>&1); status=$?
    case $out in
        *"$T/other"*|"") bad "--identity none: PATH loses what is not shown" "$out" ;;
        *) ok "--identity none: PATH loses what is not shown" ;;
    esac
fi
expect "--identity host after none turns it off" 0 "$me" \
    --identity none --identity host id -un
profile anon "identity none"
expect "identity in a profile" 0 "user" \
    -p anon id -un
expect "--identity with another word fails" 1 "*expected none or host*" \
    --identity some true

expect "identity none hides the kernel's key list" 0 "0 0" \
    --identity none sh -c 'echo $(wc -c < /proc/keys) $(wc -c < /proc/key-users)'

# --- profiles ---------------------------------------------------------

profile net "# comment" "net host" "" "env NET=1"
profile lan "profile net" "env LAN=1"
profile dev "profile lan" "--rw ." "env FOO=bar" "ro ~"
profile loop1 "profile loop2"
profile loop2 "profile loop1"
profile bad "bogus 1"
profile novalue "rw"

expect "-p loads a profile" 0 "written" \
    -p dev sh -c 'echo x > new && echo written'
expect "--profile is the long form" 0 "bar" \
    --profile dev sh -c 'echo $FOO'
expect "profile includes another" 0 "lo eth*" \
    -p dev sh -c 'cut -d: -f1 /proc/net/dev | tail -n +3 | tr -d " " | tr "\n" " "'
expect "~ in a profile path" 0 "home" \
    -p dev sh -c 'test -d "$HOME" && echo home'
expect "profile comments and blank lines" 0 "ok" \
    -p net echo ok
expect "flag after profile wins" 0 "lo" \
    -p dev --net none sh -c 'cut -d: -f1 /proc/net/dev | tail -n +3 | tr -d " "'
expect "missing profile" 1 "*profile*missing*No such file*" \
    -p missing true
expect "profile loop" 1 "*nested too deep*" \
    -p loop1 true
expect "unknown flag in profile" 1 "*bad:1: unknown flag bogus" \
    -p bad true
expect "flag without value in profile" 1 "*novalue:1: rw needs a value" \
    -p novalue true
expect "profile name with a slash" 1 "*plain name*" \
    -p ../x true
expect "-p without a name gives usage" 2 "usage:*" \
    -p
expect "no default profile is fine" 0 "none" \
    sh -c 'echo ${FOO:-none}'
printf 'env FOO=fromcwd\nnet host\n' > "$WORK/default"
cp "$WORK/default" "$WORK/.sand"
mkdir -p "$WORK/sand" && cp "$WORK/default" "$WORK/sand/default"
expect "a profile lying in the cwd is not read" 0 "none lo" \
    sh -c 'echo ${FOO:-none} $(cut -d: -f1 /proc/net/dev | tail -n +3 | tr -d " ")'
rm -rf "$WORK/default" "$WORK/.sand" "$WORK/sand"
profile default "env FOO=default"
expect "default profile is loaded first" 0 "default" \
    sh -c 'echo $FOO'
expect "command line overrides default" 0 "FOO=cli" \
    --env FOO=cli sh -c 'env | grep ^FOO='
expect "--hide of a missing path is a no-op" 0 "ok" \
    --hide "$T/nowhere" echo ok
expect "--ro of a missing path fails" 1 "*nowhere*No such file*" \
    --ro "$T/nowhere" true

# --- shipped profiles -------------------------------------------------

cp profiles/* "$T/cfg/sand/"
for f in profiles/*; do
    expect "shipped profile ${f#profiles/} loads" 0 "ok" \
        -p "${f#profiles/}" echo ok
done

# --- summary ----------------------------------------------------------

echo
echo "$pass passed, $fail failed, $skip skipped"
[ "$fail" -eq 0 ]
