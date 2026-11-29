# sand

Run a command, or an interactive shell, in the current directory with
restrictions. One C file, Linux only, no root, no dependencies.

    sand                                   shell in the cwd, read-only, no network
    sand python script.py                  run a command instead of a shell
    sand --rw out make                     one writable directory
    sand --net host curl https://example.com
    sand --net host --allow :443 curl https://example.com
    sand --learn net pip install requests  allow everything, log what it reached
    sand --identity none ./tool            as a user called user, on a machine called sand
    sand -p dev make                       flags written once, in ~/.config/sand/dev

The sandbox is built from Linux namespaces: the command gets its own
user, mount, pid, ipc and uts namespaces, and by default its own empty
network namespace. Nothing is installed on the host and nothing runs as
root. Sandboxes nest.

## Build and install

    make
    make install                 # /usr/local/bin/sand
    make install PREFIX=~/.local # anywhere else

`make install` also puts a bash completion file under
`PREFIX/share/bash-completion/completions`, which the bash-completion
package picks up from `/usr/local` and from `~/.local`. It completes
flags, profile names and paths, and after them the command's own
completion takes over, as it does for `sudo`.

Requires a Linux kernel of 5.12 or newer (April 2021: Debian 12,
Ubuntu 22.04, RHEL 9 and later) with unprivileged user namespaces
enabled (the default on most distributions, and on WSL2), x86_64 or
aarch64, and a C compiler. It builds with older kernel headers too.

Ubuntu 23.10 and later let only programs with an AppArmor profile
create user namespaces (`kernel.apparmor_restrict_unprivileged_userns`),
and `sand` without one stops at "unshare: Operation not permitted"
with a line saying so. `apparmor/sand` is that profile, for `sand`
at `/usr/local/bin`; edit the path for another `PREFIX`, then

    sudo make install-apparmor

On the few systems with the older `kernel.unprivileged_userns_clone`
switched off, `sand` names that sysctl instead.

## What the command sees

An empty root containing only:

- the host's `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64` and `/etc`, read-only,
  so a shell and the system's programs work
- the current working directory, read-only, at its own absolute path
- any paths given with `--ro` or `--rw`, at their own paths
- a fresh empty `/tmp`, a fresh `/proc`, and a minimal read-only `/dev`
  with `null`, `zero`, `random`, `urandom`, `tty`, the
  stdin/stdout/stderr links, a private `/dev/shm` and a private set of
  pseudo-terminals

Nothing else from the host exists: no `/home`, no `/root`, no `/var`,
no `/opt`, no `/run`, no `/sys`. The environment is reduced to `PATH`,
`TERM`, `HOME`, `USER`, `LANG` and `SHELL`, plus `SAND=1`. No-new-privs
is set, so setuid programs such as `sudo` do nothing special.

Two things that are neither a file nor an address are closed in every
sandbox. The kernel's keyrings belong to no namespace, so the calls
that reach them (`keyctl`, `add_key`, `request_key`) are absent: the
command cannot read or change the keys of your session, a Kerberos
ticket or the key of an encrypted directory among them. And the calls
that put characters into the terminal's input as if you had typed them
(`TIOCSTI`, the console's paste) or swap its line discipline are
refused, so nothing is left behind for your shell to run once `sand`
has exited.

A file or a pipe that `sand` is started with reaches the command, as
in `sand cmd 3<file`. A directory or a socket left open by whatever
started `sand` does not: either would be a way around the sandbox.

The terminal belongs to the command while it runs, as with `sudo`:
Ctrl-C and Ctrl-Z go to it, not to `sand`, a shell inside has working
job control, and Ctrl-Z followed by `fg` or `bg` in the outer shell
behaves as for any other job. Started in the background with `&`, it
stays there: a command that reads from the terminal stops until `fg`.
Without a terminal, `SIGINT`, `SIGQUIT`, `SIGTERM` and `SIGHUP` sent to
`sand` are passed to the command. If `sand` itself is killed, the
sandbox and everything in it ends with it.

Inside, pid 1 is `sand`'s own init, which starts the command and reaps
for it. The command runs one user namespace below init, mapped to the
same uid, so it holds no capability over init, the mounts or the
network: it cannot ptrace init or read its memory, undo a mount, or
change an interface. It can still make namespaces of its own, which is
what nesting uses.

## Flags

    -p, --profile NAME   load the flags written in ~/.config/sand/NAME
    --ro PATH            also make PATH visible, read-only
    --rw PATH            also make PATH visible, writable
    --hide PATH          make a visible PATH appear empty
    --env NAME           pass the host's NAME through to the command
    --env NAME=VALUE     set NAME for the command
    --net none|host      loopback only (default), or the host's network
    --allow RULE         with --net host: allow matching traffic
    --block RULE         with --net host: block matching traffic
    --learn net          the host's network, nothing blocked, every destination and lookup logged
    --identity none|host a user called user on a machine called sand, or yours (default)
    COMMAND [ARG]...     run COMMAND instead of $SHELL

The first word that is not a flag starts the command. A command whose
name begins with `-` needs `--` in front of it.

Path flags take files or directories and may repeat. They apply in
order and a later flag wins, so `--rw .` makes the cwd writable and
`--ro ~ --hide ~/.ssh` shows the home directory without the keys.
A symlink is shown as a link to its target, and the target at its own
path, so `--ro ~/.local/bin/claude` works when the installer put a link
there and the program under `~/.local/share`.
`--net none` after network rules, or after `--learn net`, drops them.

A `--hide` or `--ro` deep inside a `--rw` directory stays where it was
put: the directories on the way down to it cannot be renamed or
removed from inside (`Device or resource busy`), since a rename would
carry the cover off with it. A `--hide` that cannot be applied ends
`sand` before the command starts.

## Profiles

A profile is a file of flags under `~/.config/sand` (or
`$XDG_CONFIG_HOME/sand`), one per line, the same words as on the
command line with or without the dashes. `#` starts a comment and `~`
at the start of a path means the home directory. `profile NAME` loads
another profile in place, which is how a hierarchy is built:

    # ~/.config/sand/net        dns and https, nothing else
    net host
    allow :53
    allow :443

    # ~/.config/sand/lan        the same, plus the local network
    profile net
    allow 10.0.0.0/8
    allow 192.168.0.0/16

    # ~/.config/sand/dev        a working setup for this machine
    profile lan
    rw .
    ro ~/.cache/pip
    env SSH_AUTH_SOCK

    sand -p dev make
    sand -p lan -p build ./run.sh
    sand -p dev --net none make test      flags after the profile override it

Profiles hold only flags, never a command. Everything is applied in
one sequence, later wins: the profile `default` first if it exists,
then the command line left to right, with each `-p` expanding in
place. Relative paths in a profile are relative to the directory
`sand` is started in, like on the command line. A `hide` of a path
that does not exist is a no-op, so one profile can serve machines
with different dotfiles.

The `profiles/` directory holds a few to start from; copy the ones
you want to `~/.config/sand`:

    net      host network, but only name lookup and https
    lan      like net, plus the private address ranges
    online   the host's network, unfiltered
    pypi     the names pip talks to, https only
    github   github.com and its content hosts, https and ssh
    rw       the current directory is writable
    anon     a user called user on a machine called sand
    home     the home directory read-only, minus keys and credentials

The command's exit status is returned. A command that cannot be found
gives 127, one that cannot be executed gives 126, like a shell. When
the host has the command somewhere the sandbox does not show, the
error names the place:

    $ sand claude
    sand: claude: No such file or directory
    sand: on the host it is /home/s/.local/bin/claude; pass --ro /home/s/.local/bin/claude

## Identity

By default the command is you: your user name and uid, the host's
`/etc` and time zone. `--identity none` takes the names out, for a program that
should not learn, or pass on, whose machine it runs on. Many do
without being asked: `ssh` offers the local user name, mail and
Windows protocols send the host name, crash reports and telemetry
collect both along with the machine id.

    $ sand --identity none id
    uid=1000(user) gid=1000(user) groups=1000(user),65534(nogroup)

What changes:

- The user is `user`, uid and gid 1000, whatever yours are. Your files
  appear as that user's, and what the command writes under `--rw` is
  yours on the host. `USER` is set to match.
- `/etc` holds a short list of the host's files and nothing else. A
  machine keeps its names there, in more places than can be listed:
  the ssh host keys, the backups of `passwd`, `wsl.conf`, saved
  networks, a company's package mirror, proxy or Kerberos realm. What
  stays is what programs need to run and what packages put there for
  their language: the loader's files, `alternatives`, `ssl`,
  `ca-certificates` and `pki`, the shells' startup files (not
  `profile.d`), `terminfo`, `inputrc`, `services`, `protocols`,
  `mime.types`, `fonts`, the `*-release` files, and `python*`, `java*`,
  `perl`, `php`, `R`, `dotnet`, `vim`, `nanorc`, `xml`, `sgml`. The
  full list is `etc_shown` in `sand.c`.
- A program that misses a file says so, and `--ro /etc/NAME` adds it.
  `--ro /etc` shows the whole directory again, with the files below
  still replaced.
- Written by sand: `passwd` and `group` (root, user and nobody),
  `hostname` and `hosts` (`sand`), `machine-id` (random, new on every
  run), and `nsswitch.conf` (names come from these files and DNS).
- The time zone is UTC: `localtime` and `timezone` say so, and `TZ` is
  not passed in.
- `resolv.conf` keeps its `nameserver` and `options` lines and loses
  the rest. A `search` domain is more than a line in a file: the
  resolver appends it to a name that fails, so a mistyped
  `host.example.org` goes out again as `host.example.org.corp.example.com`,
  to whatever nameserver is asked. Short names such as `build01`
  no longer resolve; write them in full.
- The NIS domain name is unset, as the host name `sand` always is.
- `/proc/1/cmdline`, which otherwise shows the whole `sand` command
  line with its paths, is blank. `/proc/cmdline`, the boot id,
  `/proc/bus` and the kernel's list of keys are empty.
- `PATH` loses the entries that do not exist inside. They were of no
  use there, and some carry a name (on WSL, the Windows user's).

What does not change is paths. Everything is still at its own path,
`HOME` is still your home directory and the `passwd` entry for `user`
names it too, so a program finds its files where it left them. A home
directory called `/home/alice` therefore gives the name away as soon
as the cwd or a `--ro` is under it; for work that must not carry it,
use a directory outside, such as `/work/project`, and
`--env HOME=/tmp` if nothing from the home directory is needed. Even
then `/proc/self/mountinfo` lists each visible path with where it
comes from on the host, and nothing short of leaving out `/proc`
would hide that.

Also left as they are: `LANG`, which says roughly where you are
(`--env LANG=C.UTF-8`); the certificate bundle under `/etc/ssl`, which
includes any certificate added on this machine, a company's for
example; `/usr/local`, with whatever was installed there by hand; the
files you show, such
as a git history with your name on every commit; and the machine
itself: processor, kernel version, installed software. With `--net
host` the interfaces and their addresses are the host's, and the
other end sees the address you come from.

The empty `/proc` files stop a command that reads them, not one that
goes looking: a namespace of its own lets it mount a second `/proc`,
with the kernel command line, the boot id, the devices and the keys.
The kernel refuses that mount to a sandbox whose own `/proc` is partly
covered, and it would refuse a `sand` inside in the same breath, which
mounts a `/proc` for its own processes. So that sandboxes nest, `sand`
keeps a complete `/proc` where no path leads, which is all the kernel
asks for.

`--identity host` after it, on the command line or in a later profile
line, turns it off again. The profile `anon` is this one flag.

## Network rules

`--net host` gives the command the host's network as is. Adding
`--allow` or `--block` rules filters it by address and port:

    RULE = [src:][ADDR[/PREFIX] | NAME][:PORT[-PORT]] | all

    1.1.1.1              one address, any port
    10.0.0.0/8:443       a range, one port
    :53                  any address, one port
    8000-9000            any address, a port range
    [::1]:80             IPv6 with a port needs brackets
    src:8080             a local port, applies to bind
    pypi.org:443         the addresses a name resolves to, one port
    *.github.com         a name and everything below it (quote the *)

Rules apply in order and a later rule wins. As soon as any `--allow`
is given, everything not allowed is blocked. Destination rules apply
to `connect` and to UDP sends that carry an address; `0.0.0.0` and `::`
as a destination mean this host and are matched as `127.0.0.1` and
`::1`, and IPv4 carried on an IPv6 socket as `::ffff:a.b.c.d` is
matched as the IPv4 address. `src:` rules apply to `bind`, which
covers listening sockets and explicit source ports, and to `listen` on
a socket that was never bound, which would otherwise take a port of
its own: that counts as a bind to port 0 on every address. A blocked
call fails with "Network is unreachable" (EACCES for bind and listen)
and a line in the log names the address and what decided it, the block
rule or the absence of a matching allow. A lookup of a name no rule
covers is logged once as well, so the rule to add is in the log:

    2026-10-25 09:12:41 sand[4123]: refused lookup of registry.npmjs.org (no rule names it)
    2026-10-25 09:12:44 sand[4123]: blocked connection to 104.16.1.35 port 443 (no allow rule or allowed name matches)

    sand --net host --allow :53 --allow :443 pip install requests
    sand --net host --block :25 ./app
    sand --net host --allow 10.0.0.0/8 --block 10.1.0.0/16 ./app

### The log

Everything the broker decides goes to `/tmp/sand.log`, or the file
named in `$SAND_LOG`, never to the terminal: blocked calls, lookups no
rule covers, and what learn mode sees. Every run appends to the same
file, each line stamped with the time and `sand`'s pid, so `tail -f
/tmp/sand.log` in another terminal follows a running command. The file
is created with mode 0600 and only when there is a filter to report
on; a plain `sand make` never touches it. If it cannot be opened, the
lines go to stderr with a note saying so.

### Learning

When wrapping a program whose network needs are not documented, start
with `--learn net`: the host's network, nothing blocked, and each
distinct destination, bind and name lookup logged once as it happens.
Run the thing to completion, then write the profile from the log:

    sand --learn net pip install requests
    tail /tmp/sand.log

    2026-10-25 09:14:02 sand[4201]: allowed connection to 127.0.0.53 port 53
    2026-10-25 09:14:02 sand[4201]: lookup of pypi.org
    2026-10-25 09:14:02 sand[4201]: allowed connection to 151.101.0.223 port 443
    2026-10-25 09:14:03 sand[4201]: lookup of files.pythonhosted.org
    2026-10-25 09:14:03 sand[4201]: allowed connection to 146.75.28.223 port 443

Lookups are logged by the forwarder described under Names below,
with the same limits: a lookup over HTTPS shows only addresses. `--allow` and
`--block` do not apply in learn mode and are refused after it;
`--learn net` after rules drops them, and `--net none` after it turns
it off. Learn mode uses the same filter as rules, so it cannot run
inside a filtered sandbox either. `net` is the only thing to learn so
far; the filesystem is decided once, at startup, with nothing to watch.

### Names

A rule written as a name stands for the addresses the command is told
the name has. `sand` looks nothing up itself: the command's lookups
pass through it, and when an answer comes back for a name a rule
covers, the addresses in that answer are what the rule opens or
blocks. A name the command never asked for opens nothing. The first
name rule also lets port 53 through to the nameservers in
`/etc/resolv.conf`, and to nothing else, since a name rule without
lookups is dead; a `block :53` written after it still wins. `*.NAME`
covers the name and anything below it.

    sand --net host --allow pypi.org:443 --allow files.pythonhosted.org:443 pip install requests
    sand --net host --allow '*.github.com:443' --allow '*.githubusercontent.com:443' git pull

Under an `--allow`, the names in the rules are also the only ones the
command can look up. A lookup is itself a message, to the nameserver
and to every server that one asks, and a name is room enough to carry
data out; so a query for a name no rule covers, of any record type, a
reverse lookup included, is not passed on. The forwarder answers it
with "no such name", which a resolver takes as final, and logs the
name once. What is sent to a nameserver and is not a query goes
nowhere. A program whose every lookup should pass says so with a rule
of its own for the port, which is then an address rule like any other
and its traffic is not read:

    sand --net host --allow pypi.org:443 --allow :53 ./tool

With `--allow :53` a lookup no rule covers is answered, logged as
`lookup of NAME matches no rule`, and its addresses stay closed. Rules
that only block do not hold lookups to anything, and neither does
`--learn net`. Things to know when a profile mixes names and addresses:
`--allow 10.0.0.0/8 --allow pypi.org:443` reaches `10.1.2.3` but can no
longer look up `build.internal` to find it; name it, or add `:53`.
Service records live under names of their own (`_ldap._tcp.example.com`),
which `*.example.com` covers and `example.com` does not.

The lookups pass through a forwarder in the sandbox's init. A
`connect` to a nameserver of `/etc/resolv.conf`, UDP or TCP, is made
to the forwarder instead, which sends each query on to that
nameserver and each answer back, unchanged, and reads both. It does
not matter how the program writes the query, so glibc, Go's own
resolver, c-ares and the rest are all seen. The command sees the
forwarder as the peer of that socket: another port on the
nameserver's own address when that is an address of this machine
(systemd-resolved's 127.0.0.53, a local cache, WSL), otherwise a port
on 127.0.0.1. A resolver that compares where an answer comes from
with the server it asked does not take the forwarder's answers and
its lookups time out: c-ares (Node's `dns.resolve`, gRPC) compares
the address, so it works in the first case and not in the second, and
its newest versions compare the port too.
A program that sends each query with the nameserver's address
(`sendto`, as musl does) checks where the answer comes from, so its
query goes out as written; for a name a rule covers `sand` first puts
the same query to the nameserver itself and learns from that answer,
which makes such a lookup take two round trips. A query of that kind
for a name no rule covers is not sent, and since nothing can answer in
the nameserver's place, that resolver waits out its timeout before it
gives up. A socket the forwarder cannot stand in for (see the log line
`no forwarder for nameserver`) is refused the nameserver altogether
while lookups are held to the rules. Learned addresses are kept for an
hour.

What a name rule is not: a check on the name a connection is for. The
broker judges addresses, and once an allowed name has been looked up
its addresses are open to every site served on them, which on a
shared CDN is many. Nor is the limit on lookups a limit on what a
covered name can carry: `*.example.com` lets any text through as a
label below it, to whoever runs that zone. `block NAME` only covers the addresses in the
answers the command got; a program can still reach them if it learns
the address some other way. What the forwarder does not see teaches a
name rule nothing: a name in `/etc/hosts`, which sends no query (write
its address instead); a lookup over HTTPS or TLS; a query to a server
that is not in `/etc/resolv.conf`; a resolver service reached over a
unix socket. A program holding on to an address for more than an hour
without asking again finds it closed.

How it works: the command runs under a seccomp filter that hands
`connect`, `bind`, `listen`, `sendmsg`, `sendmmsg` and address-carrying
`sendto` to the sandbox's init process. Init takes a handle on the
command's socket, copies the address out of the command's memory,
checks the rules and performs the call itself. Because the kernel
never re-reads the command's memory, a thread changing the address
after the check gains nothing. Plain `send`, `write` and all receives
are not trapped. A call that may block, such as `connect` on a
blocking socket, is performed by a short-lived child of init, so a hung
peer does not hold up the other sockets.

Init is out of the command's reach: the command runs in a user
namespace below it, where the same uid gives no right to ptrace init,
read its memory or take its descriptors (and init is non-dumpable
besides). The filter closes the ways around the trapped calls:

- `io_uring` is absent, since it can connect and send without a
  syscall the filter sees.
- `socket` opens only unix, IPv4 and IPv6 stream and datagram sockets
  with the common protocols (TCP, UDP, UDP-Lite, ICMP, MPTCP), routing
  netlink, and the kernel's crypto family. SCTP, which connects by
  `setsockopt`, and every family whose addresses the broker does not
  read, are refused.
- A unix socket may use any path the mount namespace shows, but not an
  abstract name: those live in the network namespace, where with
  `--net host` every service of the host listens. Connecting to one is
  refused and binding one is denied.
- Syscalls of another ABI (32-bit, x32) kill the process rather than
  being misread.

Side effects of the broker performing the call: a unix peer that reads
`SO_PEERCRED` sees init's pid, not the command's, and a socket
received over a unix socket from a host service passed in with `--rw`
is a connection the rules never saw.

The kernel allows one such filter per process chain. A `sand` with
rules that is started inside a sandbox with rules therefore installs
none: it hands its rules to the broker above, as described under
Nesting.

A socket in a network namespace of its own is not judged. A sandbox
inside with `--net none`, or any program that unshares its network,
has a loopback nothing else is on, and what it connects and binds
there, abstract unix names included, is its own affair; the rules
are about the network they were written for.

## How it works

Three processes, one of them on the host:

    your shell ──runs──▶ sand ──unshare, fork──▶ init (pid 1) ──fork, exec──▶ command
                          ▲                        │  ▲                          │
                          └── stop reported ───────┘  └── trapped socket calls ──┘

`sand` parses the flags and profiles, unshares the user, mount, pid,
ipc and uts namespaces (net too, unless `--net host`) and forks
`init`, which is pid 1 of the new pid namespace and dies with `sand`
(`PR_SET_PDEATHSIG`), taking the sandbox with it. Init stages the root
on a tmpfs: the system directories read-only, a fresh `/proc`, `/tmp`
and a minimal `/dev`, the cwd and every `--ro` and `--rw` at their own
paths in flag order, `--hide` covered with something empty, then
`pivot_root` and a read-only remount of `/`. Init then forks the
command one user namespace lower, mapped to the same uid, so the
command holds no capability over init, the mounts or the network,
while init keeps every capability over the command. Init reaps,
forwards signals, and reports a stop over a pipe so the host shell's
job stops like any other.

With network rules the command runs under a seccomp filter whose
address-carrying calls are answered by init, the broker: it takes a
copy of the socket, copies the address out of the command's memory,
walks the rules and performs the call itself. Anything that could
block init, or needs a name resolved, is done again in a short-lived
worker forked from init, which reports what it learned over a pipe
before it answers. The details are under Network rules above.

Rules, paths and settings form one flat sequence, later wins: the
profile `default`, then the command line with each `-p` expanded in
place. Paths become binds in that order, `net` is a single setting,
and the last matching `allow` or `block` decides an address.

## Nesting

`sand` inside `sand` works, as long as the binary is visible
inside (it is if it is installed under `/usr`, or pass `--ro` for it).
Each level can only restrict further: `--net host` inside a `--net
none` sandbox is that empty network. The inner `sand` only sees
profiles if `~/.config/sand` is passed in with `--ro`.

Network rules nest the same way. Each sandbox has its own, and a call
has to pass the rules of the sandbox it comes from and of every one
around it:

    sand --net host --allow llm.example.com:443 --allow 10.20.0.0/16 -p agent \
        agent --run-tools-with 'sand --net host --allow 10.20.0.0/16 --'

The agent reaches its model and the `10.20` network; what it starts
through the inner `sand` reaches the `10.20` network and nothing else.
The outer rules have to allow everything the inner ones are to use,
since an inner rule opens nothing the outer ones close. `--learn net`
inside rules logs what passes them. An unfiltered sandbox inside runs
under the rules around it, as before.

Each sandbox keeps its own books: names are learned per sandbox, from
the lookups that passed its rules, so a name the outer sandbox has
looked up is not thereby open to the inner one; a lookup goes out only
if every sandbox around it lets that name be asked; and each writes to
its own log, the file its `sand` was started with. To follow an inner
sandbox, give it a log it can write: `--rw` on a directory and
`--env SAND_LOG=...` in the outer one.

How it works: there is still one broker, the init of the outermost
sandbox with rules, since the kernel gives one listener per process
chain and the filter is inherited by everything below. The init of an
inner sandbox hands it the rules in a single call, a datagram to the
abstract unix name `@sand`. No command under a filter can reach an
abstract name, so the call can only land with the broker, which reads
the rules out of the caller's memory like any address and learns the
caller from the kernel. It ties them to the caller's pid namespace,
which a process cannot leave, and drops them when that init exits.
Only the init of a pid namespace may hand rules in, once; they are
checked field by field, and there is room for seven sandboxes with
rules below the outermost at a time. A process that makes this call
itself gains nothing: rules only narrow, and only for itself and what
it starts.

Limits: an inner sandbox that has been given a network namespace of
its own (started under `unshare -n`, say, and then `--net host`) can
have address rules, which apply to that network, but not rules by name
or `--learn net`, because the forwarder lives on the outer network; it
is told so and stops. An outer `sand` from before nesting cannot take
rules, and an inner one with rules stops with a message there too.

## Tests

    make test                    # or ./test.sh [NAME...]

`test.sh` runs the built binary on small cases and prints one line per
case. The listener and terminal cases need `python3`.

A good part of it is attempts to get out: around the rules with
addresses in forms the kernel takes and a careless check does not, at
the broker with lengths that do not add up, out from under a `--hide`
by renaming and unmounting, at the keyrings and the terminal, through
descriptors that were left open. Run it outside any sandbox: inside
one that filters, the calls aimed at the broker would reach that
sandbox's broker instead, and those cases are skipped.

## Not covered

Things this tool does not do today. Some are planned, some are out of
scope by design.

Resource limits. Nothing stops a fork bomb, a memory hog or a runaway
CPU loop, and nothing limits how much a `--rw` directory or `/tmp` can
grow. There is no wall-clock timeout either; use `timeout(1)` in front.
Real limits need cgroups, which an unprivileged process only gets when
the system delegates a cgroup to it.

Rules on the name a connection is for. A name in a rule is resolved
to addresses; nothing reads the Host header or the TLS server name, so
an address shared between sites is shared in the rules too.

Root inside. The command runs as your own user, not as root in a user
namespace. `apt install`, `chown` to another user, `mknod`, mounting
filesystems and any setuid program do not work. Files owned by other
users appear as owned by nobody and keep their permissions.

Devices by default. USB, GPUs, audio, cameras and serial ports are
absent, and there is no `/sys`. A device node passed with `--rw` works
as it does outside, with the host's permissions on it: `--rw
/dev/bus/usb` lets `adb` see the phone, though a program that
enumerates through `/sys/bus/usb` needs `--ro /sys/bus/usb --ro
/sys/devices` too. Often the better way is to leave the device with a
service on the host and allow only its port, as with
`--net host --allow 127.0.0.1:5037 adb devices`.

Talking to host services. Sockets for X11, Wayland, D-Bus, ssh-agent,
gpg-agent and Docker live under `/tmp`, `/run` or the home directory
and are hidden. Each can be let in with `--rw` on the socket path plus
`--env` for the variable that names it, but nothing does it for you.

Software outside the system directories. Toolchains under the home
directory, `/opt`, `/snap` or `/nix` have to be passed with `--ro`. A
program only the host has is reported with its path, but `PATH` is
inherited, so one the system also has silently falls through to the
system version: `~/.local/bin/python` gives way to `/usr/bin/python`.

Throw-away writes. There is no copy-on-write mode where the command
may write anywhere and the changes are discarded afterwards. Overlay
mounts are available to user namespaces and would provide it.

Information in the system directories. `/etc` and `/proc` reveal
host names, user lists, machine ids, CPU and memory details.
`--identity none` replaces the ones that name the user and the
machine, see Identity above, and `--hide` can cover individual paths;
nothing hides them by default.

A security boundary against the kernel. The sandbox is built on
unprivileged user namespaces, which are themselves a kernel attack
surface, and the command can make almost every system call there is:
the filters only take away the keyrings, the terminal's input and,
under network rules, the socket calls the broker answers. A bug in the
kernel that a program can reach is a way out.

The terminal as a shared thing. The command is in your terminal
session so that Ctrl-C, Ctrl-Z, `fg` and `bg` work. A `sand` started
in the background, or with its input and output redirected, can still
open the terminal, take it from the program in front and read what is
typed there; and what a command changed with `stty` is not put back.
Run what you do not trust at all outside the terminal's session and
with its input from elsewhere, `setsid sand ... < /dev/null`: it can
then still write to the terminal, but not read from it or take it.

A file handed in by redirection. With `sand cmd < file` the command
can open that same file again for writing through `/proc/self/fd/0`,
if you may write it, though it was opened for reading and its
directory is not shown; with `> file` it can read what the file held.
Hand it over through a pipe (`cat file | sand cmd`) or show it with
`--ro` where that matters.

The control group. On a desktop the sandbox is in the same cgroup as
the terminal it was started from, and that cgroup is the user's to
manage. A command that makes namespaces of its own can mount the
cgroup tree and may be able to freeze or kill what is in the group
with it. Starting `sand` in a scope of its own (`systemd-run --user
--scope sand ...`) keeps that to the sandbox.

Linux only. Namespaces are a Linux feature.
WSL2 works, WSL1 does not.
