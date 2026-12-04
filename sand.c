/*
 * sand - run a command (default: a shell) in the current directory
 * with restrictions.
 *
 * The shell runs in its own user, mount, pid, net, ipc and uts namespaces.
 * It sees an empty root containing only:
 *   - the host's system directories (/usr /bin /sbin /lib /lib64 /etc), read-only
 *   - the current working directory, read-only, at its own path
 *   - any extra paths given with --ro or --rw, at their own paths,
 *     minus anything given with --hide
 *   - a fresh /tmp, a fresh /proc, and a minimal /dev with its own
 *     /dev/shm and /dev/pts
 * By default it has no network: the new net namespace holds nothing but
 * loopback. --net host keeps the host's network instead, and
 * --allow/--block rules then filter it by address and port: a seccomp
 * filter in the command traps the socket calls that carry an address and
 * init, acting as a broker, checks the address and performs the call on
 * the command's own socket. Copying the address out of the command's
 * memory first is what makes this race-free. A call that may block,
 * connect on a blocking socket or a send into a full buffer, is done by
 * a short-lived child of init, so one hung peer does not hold up every
 * other socket, the reaping and the stop relay. A rule written as a
 * name stands for the addresses the command is told the name has: a
 * connect to a nameserver is made to a forwarder in init instead, which
 * passes queries and answers on and keeps the addresses of every name
 * a rule covers in a table. Sand looks nothing up on its own. Under an
 * allow rule the forwarder also holds lookups to those names: a query
 * for any other is answered "no such name" and goes nowhere, unless
 * the user opened the nameserver's port with a rule of their own.
 *
 * The kernel allows one such filter with a listener per chain of
 * processes, so a sand with rules that is started inside another does
 * not filter: its init hands the rules to the init above, which keeps
 * them as a further layer for the processes of that inner sandbox. A
 * call has to pass every layer around it. See the note at struct layer.
 *
 * Process layout:
 *   sand (host)  ->  init (pid 1 in the sandbox)  ->  command
 * init reaps orphans and forwards SIGTERM/SIGHUP to the command, and
 * SIGINT/SIGQUIT when there is no terminal to deliver them. Init dies
 * with sand (PR_SET_PDEATHSIG), which ends the whole pid namespace.
 *
 * The command runs one user namespace below init, mapped to the same
 * uid, and so holds no capability over init, the mounts or the network:
 * it cannot ptrace init (which is also non-dumpable), read its memory,
 * take its descriptors or undo a mount. Init, as the owner of that
 * namespace, keeps every capability over the command, which is what
 * lets the broker read the command's memory and copy its sockets.
 *
 * Terminal: the foreground process group the shell gave sand has no
 * visible id inside the pid namespace, so job control in the command
 * would see 0. Init therefore forms its own group and takes the
 * terminal; the command inherits that group. Ctrl-C and Ctrl-Z then
 * reach only init and the command. Init itself cannot be stopped (the
 * kernel drops default-action signals aimed at a namespace's pid 1),
 * so when the command stops init reports it over a pipe and sand stops
 * itself: the host shell sees its job stop. On fg sand hands the
 * terminal back to the command's group and continues it, and on bg
 * continues it without the terminal. The same model as sudo.
 *
 * Started in the background (sand cmd &), init still forms its group
 * but leaves the terminal alone; a command that then reads from it
 * stops with SIGTTIN like any background job, and fg works as above.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <libgen.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <strings.h>
#include <time.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>

/* The new root is staged on a tmpfs mounted over this directory.
 * The mount only exists inside the sandbox's mount namespace. */
#define STAGE "/tmp"

/* Room for a host path with STAGE prepended. */
#define STAGED_MAX (PATH_MAX + 32)

static const char *system_dirs[] = {
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc",
    NULL,
};

static const char *devices[] = {
    "null",
    "zero",
    "random",
    "urandom",
    "tty",
    NULL,
};

/* Host paths bound into the sandbox: the cwd plus every --ro and --rw,
 * in command line order, so a later flag wins over an earlier one.
 * Each is opened inside the new mount namespace before the staging tmpfs
 * hides anything, so paths under /tmp keep working. */
struct bind {
    char *path;      /* on the host */
    char *dst;       /* inside the sandbox, normally the same */
    char *link;      /* the path as given when that is a symlink to dst */
    int read_only;
    int hide;        /* cover dst with something empty instead */
    int fd;
};

/* Files that stand in for others, an empty one to hide a file and one
 * per file of --identity none, live on a tmpfs of their own that is
 * mounted under the staging root and so has no path in the sandbox.
 * They are reached through this descriptor while the root is built.
 * They keep their names there: a file that was unlinked cannot be bound
 * again, which a sand started inside this one does to what it shows. */
static int spare_fd = -1;
static int spare_count = 0;
static char empty_file[64];

/* The staged root, while it is built: its device, which tells a
 * directory sand made from one of a bound tree, and a descriptor for
 * resolving a path the way the command will, with the staged root as
 * the root. */
static dev_t stage_dev = 0;
static int stage_fd = -1;
/* The /dev sand builds, open until it is made read-only. */
static int dev_fd = -1;

#define MAX_BINDS 64

static struct bind binds[MAX_BINDS];
static int bind_count = 0;

/* The command to run, NULL-terminated argv; empty means the shell. */
static char **command = NULL;

/* Where the host finds the command, looked up before the namespaces are
 * entered. A failed exec inside names it: the program is usually in a
 * place the sandbox does not show. NULL when the host lacks it too. */
static char *host_command = NULL;

/* --net host: stay in the host's network namespace. */
static int host_network = 0;

/* --allow / --block rules, in command line order; a later rule wins.
 * Destination rules apply to connect and to the address given to sendto,
 * sendmsg and sendmmsg. "src:" rules apply to bind. */
struct rule {
    int allow;
    int src;
    int family;             /* AF_INET, AF_INET6, or 0 for any */
    unsigned char addr[16];
    int prefix;
    int port_lo;
    int port_hi;
    char *name;             /* a host name in place of an address, lower case */
    int wildcard;           /* written *.NAME: the name and anything below it */
    char *text;             /* the rule as written, for messages */
    int implicit;           /* added by sand, not written by the user */
};

#define MAX_RULES 64

/* --identity none: the command is a user called "user" with uid 1000 on
 * a machine called "sand", in UTC. /etc holds a short list of the host's
 * files (see etc_shown) next to neutral ones for the user and the
 * machine, resolv.conf loses its search domains, and init's command
 * line is wiped. Paths are left alone: a home directory that is shown
 * keeps its name. */
static int anonymous = 0;

#define ANON_ID 1000
#define ANON_NAME "user"

/* The /etc/resolv.conf the command reads: the file itself, or where the
 * link of that name points. */
static const char *resolv_path = "/etc/resolv.conf";

/* sand's own arguments, for init to wipe. */
static int own_argc = 0;
static char **own_argv = NULL;

/* What init knows about names. Sand never looks a name up itself: the
 * command's lookups pass through a forwarder in init, which reads the
 * addresses out of the answers the command gets. An answer for a name
 * a rule covers puts its addresses in the learned table, one entry per
 * rule and address, and name rules are judged by that table alone.
 * Entries expire, so an address a name has left is closed in the end.
 * Children of init that relay a lookup report to init over a pipe. */
#define MAX_LEARNED 512
#define MAX_ANNOUNCED 64
#define MAX_ANSWERS 32
#define MAX_NAME 253
#define LEARNED_LIFETIME 3600

struct learned {
    int rule;
    int family;
    unsigned char addr[16];
    long expires;
};

#define REPORT_NAME 1
#define REPORT_ADDRS 2
#define REPORT_SEEN 4
#define REPORT_REFUSED 8

/* One message from a child of init to init; under PIPE_BUF, so written
 * whole. */
struct report {
    int kind;
    int layer;
    int count;
    int src;
    int port;
    char name[MAX_NAME + 1];
    int family[MAX_ANSWERS];
    unsigned char addr[MAX_ANSWERS][16];
};

static int report_pipe[2] = {-1, -1};

/* The nameservers of /etc/resolv.conf, as many as a resolver uses. */
#define MAX_NS 3

struct nameserver {
    int family;
    unsigned char addr[16];
};

/* The forwarder's two sockets for one nameserver, UDP and TCP, with the
 * address they are bound to (via) and their ports; -1 when there is no
 * forwarder for it. */
struct forward {
    int via_family;
    unsigned char via[16];
    int udp;
    int tcp;
    int udp_port;
    int tcp_port;
};

static struct nameserver nameservers[MAX_NS];
static int nameserver_count = 0;
static int nameservers_read = 0;

/* A query the forwarder passed on over UDP and whose answer is due:
 * the socket it went out on and the client the answer goes back to.
 * Oldest first. */
#define MAX_PENDING 64
#define PENDING_LIFETIME 10
#define SHADOW_WAIT 3000
#define STREAM_IDLE 30000

struct pending {
    int fd;
    int layer;
    int ns;
    struct sockaddr_storage client;
    socklen_t client_len;
    long expires;
};

static struct pending pending[MAX_PENDING];
static int pending_count = 0;

/* In learn mode, what was logged already: one line per distinct
 * destination or bind. */
#define MAX_SEEN 256

struct seen {
    int src;
    int family;
    unsigned char addr[16];
    int port;
};

/* One set of rules and what init knows on its behalf. The first layer
 * is this sand's own: the rules it was started with. When it is the
 * one that filters, a sand started inside it cannot filter as well,
 * the kernel allows one listener, so that one hands its rules to this
 * init, which keeps them as a further layer for the processes of the
 * inner sandbox, known by their pid namespace. A call has to pass the
 * layer of the sandbox it comes from and every layer around it, so a
 * sandbox inside can only narrow what the one outside allows.
 *
 * learn_mode is --learn net: the host's network, every call allowed by
 * this layer, and each distinct destination, bind and lookup written
 * to its log once. */
#define MAX_LAYERS 8

struct layer {
    int used;
    int parent;             /* the layer around this one, -1 for the first */
    ino_t pidns;            /* the inner sandbox's pid namespace */
    ino_t netns;            /* the network its rules are about */
    int nsfd;               /* held open, so the number is not given out again */
    int pidfd;              /* its init: when that is gone, so is the layer */
    struct rule rules[MAX_RULES];
    int rule_count;
    int learn_mode;
    struct learned learned[MAX_LEARNED];
    int learned_next;
    char announced[MAX_ANNOUNCED][MAX_NAME + 1];
    int announced_count;
    int announced_next;
    struct seen seen[MAX_SEEN];
    int seen_count;
    int seen_next;
    struct forward forward[MAX_NS];
    int log_fd;             /* -1: stderr */
    pid_t log_pid;          /* the sand the lines are stamped with */
};

static struct layer layers[MAX_LAYERS];
static struct layer *const own = &layers[0];

/* How many layers were handed in from sandboxes inside. */
static int inner_layers = 0;

/* Set in an inner sand's init once the sandbox around it took the
 * rules: there is then no filter and no broker of its own. */
static int delegated = 0;

/* Whether the command runs under network rules: this sand's filter
 * with init as the broker, or the rules handed to the sandbox around. */
static int filtered(void)
{
    return own->rule_count > 0 || own->learn_mode;
}

static void clear_layer(struct layer *l)
{
    int i;

    memset(l, 0, sizeof(*l));
    l->parent = -1;
    l->nsfd = -1;
    l->pidfd = -1;
    l->log_fd = -1;
    for (i = 0; i < MAX_NS; i++) {
        l->forward[i].udp = -1;
        l->forward[i].tcp = -1;
    }
}

/* The layers a call from layer LI has to pass, outermost first.
 * Returns how many. */
static int chain_of(int li, int *chain)
{
    int n = 0;
    int i;
    int j;
    int t;

    for (i = li; i >= 0 && n < MAX_LAYERS; i = layers[i].parent) chain[n++] = i;
    for (i = 0, j = n - 1; i < j; i++, j--) {
        t = chain[i];
        chain[i] = chain[j];
        chain[j] = t;
    }
    return n;
}

/* Set in a child of init: a worker, which may block, or a relay. */
static int in_worker = 0;

/* Set in init when a call turns out to need waiting, a lookup to be
 * put to the forwarder first: the call is then done in a worker. */
static int wants_worker = 0;

/* Pipe pair between init and the command for handing over the seccomp
 * listener; plain read/write, which the filter does not trap. */
static int notify_socket[2];

/* Extra environment entries from --env, as "NAME=VALUE" strings. */
#define MAX_ENV 64

static char *extra_env[MAX_ENV];
static int extra_env_count = 0;

/* The process that signals get forwarded to. */
static pid_t forward_to = 0;

/* sand's own pid, for init to check its parent is still that. */
static pid_t sand_pid = 0;

/* The controlling terminal, or -1, and the group that held it when
 * sand started, to be restored on exit. */
static int tty_fd = -1;
static pid_t tty_pgrp = 0;

/* Whether the terminal is on our side: held by sand's group at start,
 * or handed to the command's group after fg. Only then is it given
 * back on exit; after bg someone else may be using it. */
static int foreground = 0;

/* init tells sand that the command stopped: one byte, the signal. */
static int stop_pipe[2] = {-1, -1};

static void report(const char *fmt, va_list ap, int saved_errno)
{
    fprintf(stderr, "sand: ");
    vfprintf(stderr, fmt, ap);
    if (saved_errno != 0) fprintf(stderr, ": %s", strerror(saved_errno));
    fprintf(stderr, "\n");
}

/* Exit with a message followed by the errno text. */
static void die(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    report(fmt, ap, errno);
    va_end(ap);
    exit(1);
}

/* Exit with a message alone, for errors that are not a failed call. */
static void fail(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    report(fmt, ap, 0);
    va_end(ap);
    exit(1);
}

/* What the broker decided goes to the log, $SAND_LOG or /tmp/sand.log,
 * shared by every run: each line carries the time and sand's pid and
 * is written whole, so runs appending together do not interleave.
 * Opened only when there is a filter to report on; stderr stands in
 * when it cannot be. */
#define DEFAULT_LOG "/tmp/sand.log"

static void open_log(void)
{
    const char *path = getenv("SAND_LOG");

    if (path == NULL || path[0] == '\0') path = DEFAULT_LOG;
    own->log_pid = sand_pid;
    own->log_fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (own->log_fd < 0) fprintf(stderr, "sand: cannot open %s: %s; those lines go to stderr\n", path, strerror(errno));
}

/* A line in the log of the layer it is about: an inner sandbox's
 * blocked calls go to the log that sandbox was started with. */
static void logline(const struct layer *l, const char *fmt, ...)
{
    char buf[1024];
    struct tm tm;
    time_t now;
    va_list ap;
    struct pollfd pfd;
    int fd = l->log_fd;
    int n;

    if (fd < 0) fd = 2;
    now = time(NULL);
    localtime_r(&now, &tm);
    n = strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
    n += snprintf(buf + n, sizeof(buf) - n, " sand[%d]: ", l->log_pid);
    va_start(ap, fmt);
    n += vsnprintf(buf + n, sizeof(buf) - n, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof(buf) - 1) n = sizeof(buf) - 1;
    buf[n] = '\n';
    /* Never wait to write a line: where it goes may be a pipe nobody
     * reads or a stopped terminal, the command's own or one an inner
     * sandbox handed in, and init has every sandbox's calls to serve.
     * A line that cannot be written now is dropped. */
    pfd.fd = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    if (poll(&pfd, 1, 0) <= 0 || !(pfd.revents & POLLOUT)) return;
    if (write(fd, buf, n + 1) < 0) return;
}

static void write_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY);
    if (fd < 0) die("open %s", path);
    if (write(fd, text, strlen(text)) < 0) die("write %s", path);
    close(fd);
}

/* mkdir -p for an absolute path. */
static void make_dirs(const char *path)
{
    char buf[STAGED_MAX];
    char *p;

    snprintf(buf, sizeof(buf), "%s", path);
    for (p = buf + 1; *p != '\0'; p++) {
        if (*p != '/') continue;
        *p = '\0';
        if (mkdir(buf, 0755) < 0 && errno != EEXIST) die("mkdir %s", buf);
        *p = '/';
    }
    if (mkdir(buf, 0755) < 0 && errno != EEXIST) die("mkdir %s", buf);
}

/* Syscall numbers that headers older than the kernels they arrived in
 * lack; the same on every architecture since Linux 5.1. */
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif
#ifndef SYS_mount_setattr
#define SYS_mount_setattr 442
#endif
#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#define __NR_io_uring_enter 426
#define __NR_io_uring_register 427
#endif

/* Arguments for mount_setattr(2); defined here so the build does not
 * depend on the C library shipping the wrapper. */
struct mount_attr_args {
    unsigned long long attr_set;
    unsigned long long attr_clr;
    unsigned long long propagation;
    unsigned long long userns_fd;
};

#define ATTR_RDONLY 0x01
#define ATTR_NOSUID 0x02
#define AT_RECURSIVE_FLAG 0x8000

#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#ifndef STATX_ATTR_MOUNT_ROOT
#define STATX_ATTR_MOUNT_ROOT 0x2000
#endif

/* open(2) with rules for how the path may resolve: see openat2(2). */
static int open_resolving(int dirfd, const char *path, int flags, unsigned long long resolve)
{
    struct open_how how;

    memset(&how, 0, sizeof(how));
    how.flags = flags;
    how.resolve = resolve;
    return syscall(SYS_openat2, dirfd, path, &how, sizeof(how));
}

/* Whether something is mounted at this very path. A kernel that does
 * not say (before 5.8) reads as no. */
static int is_mount_root(const char *path)
{
    struct statx sx;

    if (statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT, 0, &sx) < 0) return 0;
    return (sx.stx_attributes_mask & sx.stx_attributes & STATX_ATTR_MOUNT_ROOT) != 0;
}

/* Called before something is mounted at DST, a path in the staged root.
 * A mount sits on one directory entry and moves with it: where DST is
 * deep inside a tree the command can write, renaming a directory on the
 * way down would carry the mount off and leave the path free for
 * content of the command's own, with a --hide or --ro inside --rw no
 * longer where the user put it. A directory something is mounted on
 * cannot be renamed or removed, so every directory on the way that
 * belongs to a bound tree gets a mount of itself. Those of the staged
 * root need none: it is read-only in the end. Nor does /proc, where
 * nothing can be renamed, and where a mount on a directory that is not
 * empty would make the kernel refuse a sandbox inside its own /proc. */
static void pin_parents(const char *dst)
{
    char buf[STAGED_MAX];
    struct stat st;
    char *p;

    if (strncmp(dst, STAGE "/proc/", strlen(STAGE "/proc/")) == 0) return;
    snprintf(buf, sizeof(buf), "%s", dst);
    for (p = buf + strlen(STAGE) + 1; *p != '\0'; p++) {
        if (*p != '/') continue;
        *p = '\0';
        if (lstat(buf, &st) < 0 || !S_ISDIR(st.st_mode)) return;
        if (st.st_dev != stage_dev && !is_mount_root(buf)) {
            /* Recursive for the reason given at bind_path. The copy
             * has the flags of the mount it is a part of. */
            if (mount(buf, buf, NULL, MS_BIND | MS_REC, NULL) < 0) die("pin %s", buf + strlen(STAGE));
        }
        *p = '/';
    }
}

/* Bind src onto dst recursively, then set flags on the whole subtree.
 * Recursive is required: inside a user namespace the kernel refuses a
 * plain bind of a directory that has locked submounts under it. */
static void bind_path(const char *src, const char *dst, int read_only)
{
    struct mount_attr_args attr;

    if (mount(src, dst, NULL, MS_BIND | MS_REC, NULL) < 0) die("bind %s", src);

    memset(&attr, 0, sizeof(attr));
    attr.attr_set = ATTR_NOSUID;
    if (read_only) attr.attr_set |= ATTR_RDONLY;
    if (syscall(SYS_mount_setattr, AT_FDCWD, dst, AT_RECURSIVE_FLAG, &attr, sizeof(attr)) < 0) die("set flags on %s", dst);
}

/* Add one host system directory to the staged root.
 * On merged-usr systems /bin, /sbin and /lib are symlinks into /usr;
 * those are recreated as symlinks instead of being bound. */
static void add_system_dir(const char *dir)
{
    char dst[STAGED_MAX];
    char target[PATH_MAX];
    struct stat st;
    ssize_t n;

    if (lstat(dir, &st) < 0) return;
    snprintf(dst, sizeof(dst), STAGE "%s", dir);

    if (S_ISLNK(st.st_mode)) {
        n = readlink(dir, target, sizeof(target) - 1);
        if (n < 0) die("readlink %s", dir);
        target[n] = '\0';
        if (symlink(target, dst) < 0 && errno != EEXIST) die("symlink %s", dst);
        return;
    }

    make_dirs(dst);
    bind_path(dir, dst, 1);
}

/* Cover a path that is visible in the staged root with an empty
 * read-only directory or an empty file. A path that is not visible
 * needs nothing; one that cannot be looked at ends sand. */
static void hide_path(const char *path)
{
    char dst[STAGED_MAX];
    struct stat st;

    snprintf(dst, sizeof(dst), STAGE "%s", path);
    if (stat(dst, &st) < 0) {
        /* Not there, or where the command cannot get either. Any
         * other failure would leave shown what was to be hidden. */
        if (errno == ENOENT || errno == ENOTDIR || errno == EACCES) return;
        die("hide %s", path);
    }
    pin_parents(dst);
    if (S_ISDIR(st.st_mode)) {
        if (mount("tmpfs", dst, "tmpfs", MS_RDONLY | MS_NOSUID | MS_NODEV, "mode=755") < 0) die("hide %s", path);
        return;
    }
    bind_path(empty_file, dst, 1);
}

static void add_bind(const struct bind *b)
{
    char src[PATH_MAX];
    char dst[STAGED_MAX];
    char *slash;
    struct stat st;
    int fd;

    if (b->hide) {
        hide_path(b->dst);
        if (b->link != NULL) hide_path(b->link);
        return;
    }

    snprintf(src, sizeof(src), "/proc/self/fd/%d", b->fd);
    snprintf(dst, sizeof(dst), STAGE "%s", b->dst);
    if (fstat(b->fd, &st) < 0) die("stat %s", b->path);

    if (S_ISDIR(st.st_mode)) {
        make_dirs(dst);
    } else {
        /* A file is bound onto an empty file of the same name.
         * Opened read-only so an existing file on a read-only bind
         * (for example under /etc) is accepted as the mount point. */
        slash = strrchr(dst, '/');
        *slash = '\0';
        make_dirs(dst);
        *slash = '/';
        fd = open(dst, O_RDONLY | O_CREAT, 0644);
        if (fd < 0) die("create %s", dst);
        close(fd);
    }
    pin_parents(dst);
    bind_path(src, dst, b->read_only);

    /* The link the user named, pointing at the target just bound. An
     * absolute target, whatever the host's link says, so it resolves
     * from anywhere. EEXIST: a bind of the directory brought the host's
     * own link along. */
    if (b->link == NULL) return;
    snprintf(dst, sizeof(dst), STAGE "%s", b->link);
    slash = strrchr(dst, '/');
    *slash = '\0';
    make_dirs(dst);
    *slash = '/';
    if (symlink(b->dst, dst) < 0 && errno != EEXIST) die("symlink %s", b->link);
}

/* Put TEXT in place of a file that is visible in the staged root. A
 * path that is missing there is left as it is. One that is a link
 * (--ro /etc on a host that keeps /etc/hostname as one) is followed as
 * the command would follow it, inside the staged root, and the file it
 * leads to is covered; a link that leads nowhere there shows nothing. */
static void cover_file(const char *path, const char *text)
{
    char dst[STAGED_MAX];
    char link[64];
    char cover[64];
    struct stat st;
    ssize_t n;
    int fd;

    fd = open_resolving(stage_fd, path + 1, O_PATH | O_CLOEXEC, RESOLVE_IN_ROOT);
    if (fd < 0) return;
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    n = readlink(link, dst, sizeof(dst) - 1);
    if (fstat(fd, &st) < 0 || n < 0) die("look at %s", path);
    close(fd);
    dst[n] = '\0';
    if (!S_ISREG(st.st_mode)) return;
    if (strncmp(dst, STAGE "/", strlen(STAGE) + 1) != 0) die("%s is outside the sandbox", path);
    pin_parents(dst);
    snprintf(cover, sizeof(cover), "/proc/self/fd/%d/%d", spare_fd, spare_count++);
    fd = open(cover, O_WRONLY | O_CREAT | O_EXCL, 0444);
    if (fd < 0) die("create a file for %s", path);
    if (write(fd, text, strlen(text)) < 0) die("write the file for %s", path);
    close(fd);
    bind_path(cover, dst, 1);
}

/* The host's resolv.conf reduced to its nameserver and options lines. A
 * search domain is left out: the resolver appends it to names that fail,
 * which sends the domain to whatever nameserver is asked. */
static void neutral_resolv_conf(char *out, size_t size)
{
    char line[512];
    size_t n = 0;
    FILE *file = fopen("/etc/resolv.conf", "r");

    out[0] = '\0';
    if (file == NULL) return;
    while (fgets(line, sizeof(line), file) != NULL) {
        if (strncmp(line, "nameserver", 10) != 0 && strncmp(line, "options", 7) != 0) continue;
        if (n + strlen(line) + 2 > size) break;
        n += snprintf(out + n, size - n, "%s", line);
        if (out[n - 1] != '\n') {
            out[n++] = '\n';
            out[n] = '\0';
        }
    }
    fclose(file);
}

/* --identity none: what of the host's /etc the command sees, as shell
 * patterns on the names directly under /etc. The rest of /etc is absent:
 * it is where a machine keeps its names (ssh host keys, the backups of
 * passwd, wsl.conf, saved networks, a company's mirror, proxy or realm),
 * and a list of files to cover is never complete. These are the files a
 * program needs to run at all (the loader, certificates, the shells'
 * startup files, the tables of services and types) and the settings
 * that packages put there for their language. --ro /etc/NAME adds one
 * more, --ro /etc the whole directory. */
static const char *etc_shown[] = {
    "R", "alternatives", "bash.bashrc", "bash_completion", "bash_completion.d",
    "bashrc", "bindresvport.blacklist", "ca-certificates", "ca-certificates.conf",
    "crypto-policies", "debian_version", "dotnet", "ethertypes", "fonts",
    "gai.conf", "gnutls", "host.conf", "inputrc", "java*", "ld.so.cache",
    "ld.so.conf", "ld.so.conf.d", "locale.alias", "login.defs", "magic",
    "magic.mime", "mailcap", "mailcap.order", "man_db.conf", "manpath.config",
    "mime.types", "mtab", "nanorc", "netconfig", "perl", "php", "pki",
    "profile", "protocols", "python*", "*-release", "rpc", "services", "sgml",
    "shells", "ssl", "terminfo", "vim", "vimrc", "virc", "xml", "zlogin",
    "zprofile", "zsh", "zshenv", "zshrc",
    NULL,
};

/* The files hide_identity fills in. They are made empty here so that
 * they exist whatever the host has. */
static const char *etc_made[] = {
    "passwd",
    "group",
    "hostname",
    "hosts",
    "machine-id",
    NULL,
};

/* A new read-only file of the staged root, holding TEXT. */
static void make_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0444);

    if (fd < 0) die("create %s", path);
    if (write(fd, text, strlen(text)) < 0) die("write %s", path);
    close(fd);
}

static int etc_is_shown(const char *name)
{
    const char **pattern;

    for (pattern = etc_shown; *pattern != NULL; pattern++) {
        if (fnmatch(*pattern, name, 0) == 0) return 1;
    }
    return 0;
}

/* --identity none: /etc as a directory of the staged root, holding the
 * entries of etc_shown from the host and the files sand writes. It is
 * read-only with the rest of the root once that is in place. */
static void add_neutral_etc(void)
{
    char src[PATH_MAX];
    char dst[STAGED_MAX];
    char target[PATH_MAX];
    const char **name;
    struct dirent *entry;
    struct stat st;
    ssize_t n;
    DIR *dir;

    make_dirs(STAGE "/etc");

    dir = opendir("/etc");
    if (dir == NULL) die("open /etc");
    while ((entry = readdir(dir)) != NULL) {
        if (!etc_is_shown(entry->d_name)) continue;
        if (snprintf(src, sizeof(src), "/etc/%s", entry->d_name) >= (int)sizeof(src)) continue;
        snprintf(dst, sizeof(dst), STAGE "%s", src);
        if (lstat(src, &st) < 0) continue;
        if (S_ISLNK(st.st_mode)) {
            n = readlink(src, target, sizeof(target) - 1);
            if (n < 0) die("readlink %s", src);
            target[n] = '\0';
            if (symlink(target, dst) < 0) die("symlink %s", dst);
        } else if (S_ISDIR(st.st_mode)) {
            make_dirs(dst);
            bind_path(src, dst, 1);
        } else if (S_ISREG(st.st_mode)) {
            make_file(dst, "");
            bind_path(src, dst, 1);
        }
    }
    closedir(dir);

    for (name = etc_made; *name != NULL; name++) {
        snprintf(dst, sizeof(dst), STAGE "/etc/%s", *name);
        make_file(dst, "");
    }

    /* resolv.conf as the host has it, a file or a link to one bound by
     * add_resolv_conf; hide_identity covers whichever holds the text. */
    n = readlink("/etc/resolv.conf", target, sizeof(target) - 1);
    if (n >= 0) {
        target[n] = '\0';
        if (symlink(target, STAGE "/etc/resolv.conf") < 0) die("symlink /etc/resolv.conf");
    } else if (access("/etc/resolv.conf", F_OK) == 0) {
        make_file(STAGE "/etc/resolv.conf", "");
    }

    /* Names come from the files here and from DNS. The host's line may
     * list services (sss, ldap, winbind) that say how it is managed and
     * whose sockets are not in the sandbox anyway. */
    make_file(STAGE "/etc/nsswitch.conf",
               "passwd: files\ngroup: files\nshadow: files\nhosts: files dns\n"
               "networks: files\nprotocols: files\nservices: files\nethers: files\nrpc: files\n");

    /* The time zone says roughly where the machine is. A link that
     * dangles, on a host without the zone files, reads as UTC too. */
    if (symlink("/usr/share/zoneinfo/Etc/UTC", STAGE "/etc/localtime") < 0) die("symlink /etc/localtime");
    make_file(STAGE "/etc/timezone", "Etc/UTC\n");
}

/* The value the command gets for NAME: the last --env that sets it,
 * else sand's own. */
static const char *command_env(const char *name)
{
    size_t len = strlen(name);
    int i;

    for (i = extra_env_count - 1; i >= 0; i--) {
        if (strncmp(extra_env[i], name, len) == 0 && extra_env[i][len] == '=') return extra_env[i] + len + 1;
    }
    return getenv(name);
}

/* --identity none, the part that is files: see the note at `anonymous`.
 * Runs on the staged root, while spare_fd is open and the host's
 * /etc is still at /etc. The passwd entry has the command's $HOME as
 * the home directory (the host's, or the one --env sets), so programs
 * that ask passwd and programs that ask the environment look in the
 * same place. */
static void hide_identity(void)
{
    static const char hex[] = "0123456789abcdef";
    char text[PATH_MAX * 2 + 256];
    unsigned char random[16];
    char id[34];
    const char *home = command_env("HOME");
    const char *shell = command_env("SHELL");
    int fd;
    int i;

    if (home == NULL || home[0] != '/') home = "/";
    if (shell == NULL || shell[0] != '/') shell = "/bin/sh";
    snprintf(text, sizeof(text),
             "root:x:0:0:root:/root:/bin/sh\n"
             ANON_NAME ":x:%d:%d:" ANON_NAME ":%s:%s\n"
             "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
             ANON_ID, ANON_ID, home, shell);
    cover_file("/etc/passwd", text);
    snprintf(text, sizeof(text), "root:x:0:\n" ANON_NAME ":x:%d:\nnogroup:x:65534:\n", ANON_ID);
    cover_file("/etc/group", text);
    cover_file("/etc/hostname", "sand\n");
    cover_file("/etc/hosts", "127.0.0.1 localhost sand\n::1 localhost ip6-localhost ip6-loopback\n");

    /* A machine id of this run alone: programs that want one get one,
     * and two runs cannot be told to be the same machine by it. */
    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0 || read(fd, random, sizeof(random)) != sizeof(random)) die("read /dev/urandom");
    close(fd);
    for (i = 0; i < 16; i++) {
        id[i * 2] = hex[random[i] >> 4];
        id[i * 2 + 1] = hex[random[i] & 15];
    }
    id[32] = '\n';
    id[33] = '\0';
    cover_file("/etc/machine-id", id);

    neutral_resolv_conf(text, sizeof(text));
    cover_file(resolv_path, text);

    hide_path("/etc/subuid");
    hide_path("/etc/subgid");
    hide_path("/etc/mailname");

    /* The kernel command line names disks by their ids, the boot id is
     * the same in every sandbox until the reboot, and /proc/bus lists
     * devices by the names their owner gave them. */
    hide_path("/proc/cmdline");
    hide_path("/proc/sys/kernel/random/boot_id");
    hide_path("/proc/bus");
    /* The kernel's keys, listed with the uid they belong to. */
    hide_path("/proc/keys");
    hide_path("/proc/key-users");
}

static void add_dev(void)
{
    const char **name;
    char src[PATH_MAX];
    char dst[STAGED_MAX];
    int fd;

    if (mount("tmpfs", STAGE "/dev", "tmpfs", MS_NOSUID | MS_NOEXEC, "mode=755") < 0) die("mount /dev");

    for (name = devices; *name != NULL; name++) {
        snprintf(src, sizeof(src), "/dev/%s", *name);
        snprintf(dst, sizeof(dst), STAGE "/dev/%s", *name);
        fd = open(dst, O_WRONLY | O_CREAT, 0666);
        if (fd < 0) die("create %s", dst);
        close(fd);
        if (mount(src, dst, NULL, MS_BIND, NULL) < 0) die("bind %s", src);
    }

    if (symlink("/proc/self/fd", STAGE "/dev/fd") < 0) die("symlink /dev/fd");
    if (symlink("/proc/self/fd/0", STAGE "/dev/stdin") < 0) die("symlink /dev/stdin");
    if (symlink("/proc/self/fd/1", STAGE "/dev/stdout") < 0) die("symlink /dev/stdout");
    if (symlink("/proc/self/fd/2", STAGE "/dev/stderr") < 0) die("symlink /dev/stderr");

    /* Shared memory for multiprocessing and friends. */
    make_dirs(STAGE "/dev/shm");
    if (mount("tmpfs", STAGE "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777") < 0) die("mount /dev/shm");

    /* A private set of pseudo-terminals, so programs can open ptys. */
    make_dirs(STAGE "/dev/pts");
    if (mount("devpts", STAGE "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620") < 0) die("mount /dev/pts");
    if (symlink("pts/ptmx", STAGE "/dev/ptmx") < 0) die("symlink /dev/ptmx");

    /* Held for seal_dev: a --rw /dev/NAME still needs its mount point
     * made here. */
    dev_fd = open(STAGE "/dev", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dev_fd < 0) die("open /dev");
}

/* Called once the user's paths are in. Nothing more is to appear in
 * /dev, and none of the names in it is to be swapped for another. What
 * is mounted inside, the devices, shm, pts and any device the user
 * named, stays as it is. By descriptor: a --rw /dev of the user's
 * would be what the path names by now. */
static void seal_dev(void)
{
    struct mount_attr_args attr;

    memset(&attr, 0, sizeof(attr));
    attr.attr_set = ATTR_RDONLY;
    if (syscall(SYS_mount_setattr, dev_fd, "", AT_EMPTY_PATH, &attr, sizeof(attr)) < 0) die("make /dev read-only");
    close(dev_fd);
}

/* Whether something will be mounted inside the command's /proc: the
 * covers of --identity none, or a path of the user's. */
static int proc_gets_covered(void)
{
    int i;

    if (anonymous) return 1;
    for (i = 0; i < bind_count; i++) {
        if (strncmp(binds[i].dst, "/proc/", 6) == 0) return 1;
        if (binds[i].link != NULL && strncmp(binds[i].link, "/proc/", 6) == 0) return 1;
    }
    return 0;
}

/* A second /proc that nothing is mounted in, for the kernel alone: it
 * lets a namespace mount a /proc of its own only if it already has a
 * whole one, and a sandbox inside this one, which mounts its own, is a
 * namespace like any other. This one goes under the directory /tmp is
 * mounted on next, where no path leads, and counts all the same. The
 * flags are those of the command's /proc: the kernel compares them.
 *
 * The price: a command that makes a namespace of its own can mount a
 * /proc too, and read there what is covered in this one. See the
 * README. */
static void add_spare_proc(void)
{
    make_dirs(STAGE "/tmp/proc");
    if (mount("proc", STAGE "/tmp/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0) die("mount the spare /proc");
}

/* Runs as pid 1 inside the new namespaces, before the shell starts. */
static void build_root(const char *cwd)
{
    const char **dir;
    struct stat st;
    int i;
    int fd;

    /* Opened here, inside the new mount namespace: the kernel refuses to
     * bind from an fd that belongs to another namespace. */
    /* The paths were resolved when the flags were read and hold no
     * link; one that has become a link since, put there by something
     * that can write to the directory, is not followed to wherever it
     * points. */
    for (i = 0; i < bind_count; i++) {
        if (binds[i].hide) continue;
        binds[i].fd = open_resolving(AT_FDCWD, binds[i].path, O_PATH | O_CLOEXEC, RESOLVE_NO_SYMLINKS);
        if (binds[i].fd < 0) die("open %s", binds[i].path);
    }

    /* Keep every mount change private to this namespace. */
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) die("make / private");

    /* See spare_fd. The staging root goes on top and hides it. */
    if (mount("tmpfs", STAGE, "tmpfs", MS_NOSUID | MS_NODEV, "mode=755") < 0) die("mount spare files");
    spare_fd = open(STAGE, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (spare_fd < 0) die("open spare files");
    snprintf(empty_file, sizeof(empty_file), "/proc/self/fd/%d/empty", spare_fd);

    if (mount("tmpfs", STAGE, "tmpfs", MS_NOSUID | MS_NODEV, "mode=755") < 0) die("mount staging root");
    stage_fd = open(STAGE, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (stage_fd < 0 || fstat(stage_fd, &st) < 0) die("open staging root");
    stage_dev = st.st_dev;

    make_dirs(STAGE "/tmp");
    if (proc_gets_covered()) add_spare_proc();
    if (mount("tmpfs", STAGE "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777") < 0) die("mount /tmp");

    make_dirs(STAGE "/proc");
    if (mount("proc", STAGE "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0) die("mount /proc");

    make_dirs(STAGE "/dev");
    add_dev();

    for (dir = system_dirs; *dir != NULL; dir++) {
        if (anonymous && strcmp(*dir, "/etc") == 0) add_neutral_etc();
        else add_system_dir(*dir);
    }

    /* User paths go in after the system dirs so that a --rw under /usr
     * or /etc lands on top of the read-only bind instead of under it. */
    fd = open(empty_file, O_WRONLY | O_CREAT, 0444);
    if (fd < 0) die("create the empty file");
    close(fd);
    for (i = 0; i < bind_count; i++) {
        add_bind(&binds[i]);
        if (!binds[i].hide) close(binds[i].fd);
    }
    /* After the user's paths: these win over a bind of the same file. */
    if (anonymous) hide_identity();
    seal_dev();
    close(spare_fd);
    close(stage_fd);

    /* Swap the staged tree in as root and drop the old one. */
    make_dirs(STAGE "/oldroot");
    if (syscall(SYS_pivot_root, STAGE, STAGE "/oldroot") < 0) die("pivot_root");
    if (chdir("/") < 0) die("chdir /");
    if (umount2("/oldroot", MNT_DETACH) < 0) die("unmount old root");
    if (rmdir("/oldroot") < 0) die("rmdir /oldroot");

    /* Nothing may be created at the top level either. */
    if (mount(NULL, "/", NULL, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) < 0) die("remount / read-only");

    if (chdir(cwd) < 0) die("chdir %s", cwd);
}

static void forward_signal(int sig)
{
    if (forward_to > 0) kill(forward_to, sig);
}

static void install_signal_handlers(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = forward_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    /* With a terminal these reach the command's group directly, and
     * forwarding would deliver them twice. Without one they only
     * arrive by kill, from a script or a supervisor: pass them on. */
    if (tty_fd >= 0) {
        signal(SIGINT, SIG_IGN);
        signal(SIGQUIT, SIG_IGN);
        return;
    }
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGQUIT, &sa, NULL);
}

static void find_terminal(void)
{
    int fd;

    for (fd = 0; fd <= 2; fd++) {
        tty_pgrp = tcgetpgrp(fd);
        if (tty_pgrp < 0) continue;
        tty_fd = fd;
        foreground = tty_pgrp == getpgrp();
        return;
    }
}

/* Hands the terminal to a process group. A caller outside the
 * foreground group would be stopped by SIGTTOU, so that is ignored for
 * the call. The group id is read in the caller's pid namespace. */
static int give_terminal(pid_t pgrp)
{
    struct sigaction ignore;
    struct sigaction saved;
    int result;

    memset(&ignore, 0, sizeof(ignore));
    ignore.sa_handler = SIG_IGN;
    sigaction(SIGTTOU, &ignore, &saved);
    result = tcsetpgrp(tty_fd, pgrp);
    sigaction(SIGTTOU, &saved, NULL);
    return result;
}

/* In init: the command stopped, tell sand. */
static void report_stop(int status)
{
    char sig = WSTOPSIG(status);

    if (stop_pipe[1] < 0) return;
    if (write(stop_pipe[1], &sig, 1) < 0) die("write to sand");
}

/* In sand: the command stopped. Stop the same way so the host shell
 * reports its job stopped; this returns when the shell continues us.
 * With fg the shell has given us the terminal, pass it on to the
 * command's group and continue it; with bg continue it without the
 * terminal, so it stops again if it touches the terminal. The group
 * is read from the terminal here on the host, where it has a visible
 * id, when our side held it; in the background it is init's. */
static void relay_stop(int sig, pid_t init)
{
    pid_t group = 0;

    if (foreground) group = tcgetpgrp(tty_fd);
    if (group <= 0) group = init;
    kill(0, sig);
    foreground = tcgetpgrp(tty_fd) == getpgrp();
    if (foreground) give_terminal(group);
    killpg(group, SIGCONT);
}

/* In sand: wait for init, relaying stops of the command meanwhile when
 * there is a terminal (the stop pipe is -1 otherwise). */
static int wait_for_init(pid_t init)
{
    struct pollfd fds[2];
    int status;
    pid_t pid;
    char sig;

    fds[0].fd = stop_pipe[0];
    fds[0].events = POLLIN;
    fds[1].fd = syscall(SYS_pidfd_open, init, 0);
    fds[1].events = POLLIN;
    if (fds[1].fd < 0) die("pidfd_open");
    for (;;) {
        fds[0].revents = 0;
        fds[1].revents = 0;
        if (poll(fds, 2, -1) < 0) {
            if (errno == EINTR) continue;
            die("poll");
        }
        if (fds[0].revents & POLLIN) {
            /* Only ever a stop: the byte comes from inside. */
            if (read(stop_pipe[0], &sig, 1) != 1) fds[0].fd = -1;
            else if (sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU) relay_stop(sig, init);
        }
        if (fds[1].revents & POLLIN) break;
    }
    for (;;) {
        pid = waitpid(init, &status, 0);
        if (pid < 0) {
            if (errno == EINTR) continue;
            die("waitpid");
        }
        return status;
    }
}

static int exit_status(int status)
{
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

/* ---- the seccomp filter, installed in the command ---- */

#if defined(__x86_64__)
#define SAND_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define SAND_ARCH AUDIT_ARCH_AARCH64
#else
#error "unsupported architecture"
#endif

/* x32 programs make x86_64 syscalls with this bit set in the number;
 * the filter would misread them. */
#define X32_SYSCALL_BIT 0x40000000

#ifndef IPPROTO_MPTCP
#define IPPROTO_MPTCP 262
#endif
#ifndef AF_ALG
#define AF_ALG 38
#endif

#define LOAD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define JEQ(k, jt, jf) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, k, jt, jf)
#define JGE(k, jt, jf) BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, k, jt, jf)
#define RET(v) BPF_STMT(BPF_RET | BPF_K, v)
#define ALLOW RET(SECCOMP_RET_ALLOW)
#define NOTIFY RET(SECCOMP_RET_USER_NOTIF)
#define REFUSE(e) RET(SECCOMP_RET_ERRNO | (e))
#define KILL RET(SECCOMP_RET_KILL_PROCESS)

/* Hand a syscall to init. */
#define TRAP(nr) JEQ(nr, 0, 1), NOTIFY

/* The syscall numbers of the 32-bit ABI the kernel also serves, which
 * a 64-bit program can use as well (int 0x80). */
#if defined(__x86_64__)
#define COMPAT_ARCH AUDIT_ARCH_I386
#define COMPAT_ADD_KEY 286
#define COMPAT_REQUEST_KEY 287
#define COMPAT_KEYCTL 288
#define COMPAT_IOCTL 54
#else
#define COMPAT_ARCH AUDIT_ARCH_ARM
#define COMPAT_ADD_KEY 309
#define COMPAT_REQUEST_KEY 310
#define COMPAT_KEYCTL 311
#define COMPAT_IOCTL 54
#endif

#ifndef TIOCLINUX
#define TIOCLINUX 0x541C
#endif

/* With the syscall number loaded: refuse the calls named in the note at
 * install_guard and allow the rest. Eleven instructions that end the
 * program; the jumps count from each line. Only the low half of the
 * ioctl request is compared, as the kernel only reads that much. */
#define GUARD(keyctl, add_key, request_key, ioctl_nr) \
    JEQ(keyctl, 2, 0), \
    JEQ(add_key, 1, 0), \
    JEQ(request_key, 0, 1), \
    REFUSE(ENOSYS), \
    JEQ(ioctl_nr, 0, 5), \
    LOAD(args[1]), \
    JEQ(TIOCSTI, 2, 0), \
    JEQ(TIOCLINUX, 1, 0), \
    JEQ(TIOCSETD, 0, 1), \
    REFUSE(EPERM), \
    ALLOW

/* Installed in every command right before exec, rules or not: the two
 * ways out of a sandbox that are neither a file nor an address.
 *
 * The kernel's keyrings are not part of any namespace sand makes. The
 * command would find the user's session and user keyrings, with their
 * keys (Kerberos tickets, keys of encrypted directories and network
 * shares), to read, change and add to. The three calls that reach them
 * are absent: "no such call" is what a program sees on a kernel built
 * without keys, and it carries on.
 *
 * The terminal is the user's own, shared so that the command can be
 * used and stopped like any other. TIOCSTI puts characters into its
 * input as if typed, which the shell would run once sand has exited,
 * and TIOCLINUX pastes on a console; TIOCSETD swaps the line
 * discipline under the user. Newer kernels refuse the first two by
 * default; this does not depend on how the kernel was set up.
 *
 * x32 is a third ABI on x86_64, with numbers of its own and next to no
 * users; all of it is absent, as on most kernels. */
static void install_guard(void)
{
    struct sock_filter filter[] = {
        LOAD(arch),
#if defined(__x86_64__)
        JEQ(SAND_ARCH, 0, 14),
        LOAD(nr),
        JGE(X32_SYSCALL_BIT, 0, 1),
        REFUSE(ENOSYS),
#else
        JEQ(SAND_ARCH, 0, 12),
        LOAD(nr),
#endif
        GUARD(__NR_keyctl, __NR_add_key, __NR_request_key, __NR_ioctl),

        JEQ(COMPAT_ARCH, 1, 0),
        KILL,
        LOAD(nr),
        GUARD(COMPAT_KEYCTL, COMPAT_ADD_KEY, COMPAT_REQUEST_KEY, COMPAT_IOCTL),
    };
    struct sock_fprog prog;

    prog.len = sizeof(filter) / sizeof(filter[0]);
    prog.filter = filter;
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) < 0) die("seccomp");
}

/* Installed in the command right before exec. The calls that carry an
 * address are handed to init. Of the rest, only what the broker can
 * judge is allowed through: sockets of the unix, inet, inet6 (stream
 * and datagram, with the common protocols), routing netlink and crypto
 * families, nothing that connects by another call (SCTP by setsockopt)
 * or whose addresses the broker does not read (every other family).
 * io_uring could issue the trapped calls without passing through here
 * and is absent. Another ABI's syscalls are killed, not misread.
 * Returns the listener fd that init will take over. */
static int install_filter(void)
{
    struct sock_filter filter[] = {
        LOAD(arch),
        JEQ(SAND_ARCH, 1, 0),
        KILL,
        LOAD(nr),
#if defined(__x86_64__)
        JGE(X32_SYSCALL_BIT, 0, 1),
        KILL,
#endif
        TRAP(__NR_connect),
        TRAP(__NR_bind),
        TRAP(__NR_sendmsg),
        TRAP(__NR_sendmmsg),
        TRAP(__NR_listen),

        JEQ(__NR_io_uring_setup, 2, 0),
        JEQ(__NR_io_uring_enter, 1, 0),
        JEQ(__NR_io_uring_register, 0, 1),
        REFUSE(ENOSYS),

        /* sendto only when an address is given: args[4] (64-bit) != 0.
         * send() is sendto with a NULL address and stays fast. */
        JEQ(__NR_sendto, 0, 5),
        LOAD(args[4]),
        JEQ(0, 0, 2),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[4]) + 4),
        JEQ(0, 1, 0),
        NOTIFY,

        /* socketpair: unix only. */
        JEQ(__NR_socketpair, 0, 4),
        LOAD(args[0]),
        JEQ(AF_UNIX, 0, 1),
        ALLOW,
        REFUSE(EAFNOSUPPORT),

        /* socket(family, type, protocol): the block is 25 instructions
         * and ends in its own allow; jumps to it count from each line. */
        JEQ(__NR_socket, 0, 25),
        LOAD(args[0]),
        JEQ(AF_UNIX, 22, 0),
        JEQ(AF_ALG, 21, 0),
        JEQ(AF_NETLINK, 0, 3),
        LOAD(args[2]),
        JEQ(0, 18, 0),                  /* NETLINK_ROUTE */
        REFUSE(EPROTONOSUPPORT),
        JEQ(AF_INET, 2, 0),
        JEQ(AF_INET6, 1, 0),
        REFUSE(EAFNOSUPPORT),
        LOAD(args[1]),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xf),   /* without SOCK_NONBLOCK, SOCK_CLOEXEC */
        JEQ(SOCK_STREAM, 2, 0),
        JEQ(SOCK_DGRAM, 1, 0),
        REFUSE(ESOCKTNOSUPPORT),
        LOAD(args[2]),
        JEQ(0, 7, 0),
        JEQ(IPPROTO_ICMP, 6, 0),
        JEQ(IPPROTO_TCP, 5, 0),
        JEQ(IPPROTO_UDP, 4, 0),
        JEQ(IPPROTO_ICMPV6, 3, 0),
        JEQ(IPPROTO_UDPLITE, 2, 0),
        JEQ(IPPROTO_MPTCP, 1, 0),
        REFUSE(EPROTONOSUPPORT),
        ALLOW,

        ALLOW,
    };
    struct sock_fprog prog;
    int listener;

    prog.len = sizeof(filter) / sizeof(filter[0]);
    prog.filter = filter;
    listener = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
    if (listener < 0 && errno == EBUSY) fail("--allow/--block and --learn cannot be used here: the sandbox around this one filters, and its sand is too old to take these rules as well; the outer rules still apply");
    if (listener < 0) die("seccomp");
    return listener;
}

/* ---- the broker, running in init ---- */

#define MAX_SEND (1024 * 1024)
#define MAX_IOV 1024
#define MAX_MSGS 64
#define MAX_CONTROL 65536
#define MAX_FDS 253

/* One trapped call being handled. */
struct request {
    int listener;
    struct seccomp_notif notif;
    int sock;
    int domain;
    int layer;      /* of the sandbox the call comes from */
    ino_t netns;    /* the network namespace the socket is in */
    int foreign;    /* which is not init's own */
    int pidfd;      /* the caller, for a worker that left init's /proc */
};

static int read_mem(pid_t pid, unsigned long addr, void *buf, size_t len)
{
    struct iovec local;
    struct iovec remote;

    if (len == 0) return 0;
    local.iov_base = buf;
    local.iov_len = len;
    remote.iov_base = (void *)addr;
    remote.iov_len = len;
    if (process_vm_readv(pid, &local, 1, &remote, 1, 0) != (ssize_t)len) return -1;
    return 0;
}

static int write_mem(pid_t pid, unsigned long addr, const void *buf, size_t len)
{
    struct iovec local;
    struct iovec remote;

    local.iov_base = (void *)buf;
    local.iov_len = len;
    remote.iov_base = (void *)addr;
    remote.iov_len = len;
    if (process_vm_writev(pid, &local, 1, &remote, 1, 0) != (ssize_t)len) return -1;
    return 0;
}

/* The thread group of a thread, from /proc; the request names a thread
 * and pidfd_open only accepts a thread group leader. */
static pid_t thread_group(pid_t tid)
{
    char path[64];
    char line[128];
    FILE *f;
    pid_t tgid = -1;

    snprintf(path, sizeof(path), "/proc/%d/status", tid);
    f = fopen(path, "r");
    if (f == NULL) return -1;
    while (fgets(line, sizeof(line), f) != NULL) {
        if (sscanf(line, "Tgid: %d", &tgid) == 1) break;
    }
    fclose(f);
    return tgid;
}

/* Take a copy of one of the command's descriptors. */
static int take_fd(pid_t tid, unsigned long fd)
{
    pid_t tgid = thread_group(tid);
    int pidfd;
    int copy;

    if (tgid < 0) return -1;
    pidfd = syscall(SYS_pidfd_open, tgid, 0);
    if (pidfd < 0) return -1;
    copy = syscall(SYS_pidfd_getfd, pidfd, fd, 0);
    close(pidfd);
    return copy;
}

/* Take a copy of the socket the trapped call was made on. Threads share
 * their fd table; the inode check catches the rare clone() that does
 * not. A command that made itself non-dumpable hides its fd directory,
 * and then the leader's table is trusted: the address is judged either
 * way, so this costs nothing in policy. */
static int take_socket(pid_t tid, unsigned long fd)
{
    char path[64];
    struct stat link;
    struct stat own;
    int sock;

    sock = take_fd(tid, fd);
    if (sock < 0) return -1;
    snprintf(path, sizeof(path), "/proc/%d/fd/%lu", tid, fd);
    if (stat(path, &link) < 0) {
        if (errno == EACCES) return sock;
        close(sock);
        return -1;
    }
    if (fstat(sock, &own) < 0 || link.st_ino != own.st_ino || link.st_dev != own.st_dev) {
        close(sock);
        return -1;
    }
    return sock;
}

/* The command may have died and its pid been reused since the request
 * arrived; the kernel confirms it is still the same pending call. */
static int request_valid(struct request *req)
{
    return ioctl(req->listener, SECCOMP_IOCTL_NOTIF_ID_VALID, &req->notif.id) == 0;
}

/* init's own pid and network namespaces, by number. */
static ino_t own_pidns = 0;
static ino_t own_netns = 0;

#ifndef NS_GET_PARENT
#define NS_GET_PARENT _IO(0xb7, 0x2)
#endif
#ifndef SIOCGSKNS
#define SIOCGSKNS 0x894C
#endif

static ino_t namespace_of(const char *path)
{
    struct stat st;

    if (stat(path, &st) < 0) return 0;
    return st.st_ino;
}

/* The layer of the sandbox a process is in: that of its pid namespace,
 * or of the nearest one around it that has a layer, a namespace made
 * inside an inner sandbox being part of it; 0 when that is init's own.
 * A process cannot leave its pid namespace, which is what makes this a
 * fact about it and not a claim. -1 when it cannot be told. */
static int layer_of(pid_t pid)
{
    char path[64];
    struct stat st;
    int fd;
    int up;
    int depth;
    int i;

    snprintf(path, sizeof(path), "/proc/%d/ns/pid", pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    for (depth = 0; fd >= 0 && depth < 64; depth++) {
        if (fstat(fd, &st) < 0) break;
        if (st.st_ino == own_pidns) {
            close(fd);
            return 0;
        }
        for (i = 1; i < MAX_LAYERS; i++) {
            if (!layers[i].used || layers[i].pidns != st.st_ino) continue;
            close(fd);
            return i;
        }
        up = ioctl(fd, NS_GET_PARENT);
        close(fd);
        fd = up;
    }
    if (fd >= 0) close(fd);
    return -1;
}

/* The network namespace a socket is in. The kernel names it only to
 * who has rights over it: init has them over one made inside the
 * sandbox and not over the host's, which with rules is init's own, so
 * a refusal means that one. */
static ino_t socket_netns(int sock)
{
    struct stat st;
    int fd = ioctl(sock, SIOCGSKNS);
    int r;

    if (fd < 0) return own_netns;
    r = fstat(fd, &st);
    close(fd);
    return r == 0 ? st.st_ino : own_netns;
}

static int prefix_matches(const unsigned char *a, const unsigned char *b, int bits)
{
    int full = bits / 8;
    int rest = bits % 8;
    unsigned char mask;

    if (memcmp(a, b, full) != 0) return 0;
    if (rest == 0) return 1;
    mask = 0xff << (8 - rest);
    return (a[full] & mask) == (b[full] & mask);
}

static int rule_matches(const struct rule *r, int family, const unsigned char *addr, int port)
{
    if (port < r->port_lo || port > r->port_hi) return 0;
    if (r->family == 0) return 1;
    if (r->family != family) return 0;
    return prefix_matches(addr, r->addr, r->prefix);
}

/* ---- names ---- */

static long now_seconds(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

static int has_name_rules(const struct layer *l)
{
    int i;

    for (i = 0; i < l->rule_count; i++) {
        if (l->rules[i].name != NULL) return 1;
    }
    return 0;
}

static int addr_len(int family)
{
    if (family == AF_INET) return 4;
    return 16;
}

/* Whether a rule written as a name covers NAME: the same name, or for
 * *.NAME also any name below it. */
static int name_matches(const struct rule *r, const char *name)
{
    size_t rlen;
    size_t nlen;

    if (r->name == NULL) return 0;
    if (strcasecmp(r->name, name) == 0) return 1;
    if (!r->wildcard) return 0;
    rlen = strlen(r->name);
    nlen = strlen(name);
    if (nlen <= rlen + 1) return 0;
    if (name[nlen - rlen - 1] != '.') return 0;
    return strcasecmp(name + nlen - rlen, r->name) == 0;
}

static int name_covered(const struct layer *l, const char *name)
{
    int i;

    for (i = 0; i < l->rule_count; i++) {
        if (name_matches(&l->rules[i], name)) return 1;
    }
    return 0;
}

static void learn_addr(struct layer *l, int rule, int family, const unsigned char *addr)
{
    long now = now_seconds();
    int i;

    for (i = 0; i < MAX_LEARNED; i++) {
        if (l->learned[i].expires <= now) continue;
        if (l->learned[i].rule != rule || l->learned[i].family != family) continue;
        if (memcmp(l->learned[i].addr, addr, addr_len(family)) != 0) continue;
        l->learned[i].expires = now + LEARNED_LIFETIME;
        return;
    }
    l->learned[l->learned_next].rule = rule;
    l->learned[l->learned_next].family = family;
    memcpy(l->learned[l->learned_next].addr, addr, 16);
    l->learned[l->learned_next].expires = now + LEARNED_LIFETIME;
    l->learned_next = (l->learned_next + 1) % MAX_LEARNED;
}

static int learned_has(const struct layer *l, int rule, int family, const unsigned char *addr)
{
    long now = now_seconds();
    int i;

    for (i = 0; i < MAX_LEARNED; i++) {
        if (l->learned[i].expires <= now) continue;
        if (l->learned[i].rule != rule || l->learned[i].family != family) continue;
        if (memcmp(l->learned[i].addr, addr, addr_len(family)) == 0) return 1;
    }
    return 0;
}

/* Whether unknown destinations are blocked: any allow rule the user
 * wrote does that; the nameserver rules added for a name do not. */
static int deny_by_default(const struct layer *l, int src)
{
    int i;

    for (i = 0; i < l->rule_count; i++) {
        if (l->rules[i].src == src && l->rules[i].allow && !l->rules[i].implicit) return 1;
    }
    return 0;
}

/* Whether NAME is new to the layer's log: true the first time. */
static int announce(struct layer *l, const char *name)
{
    int i;

    for (i = 0; i < l->announced_count; i++) {
        if (strcasecmp(l->announced[i], name) == 0) return 0;
    }
    snprintf(l->announced[l->announced_next], MAX_NAME + 1, "%s", name);
    l->announced_next = (l->announced_next + 1) % MAX_ANNOUNCED;
    if (l->announced_count < MAX_ANNOUNCED) l->announced_count++;
    return 1;
}

/* In init: a name the command asked a resolver for, and was let ask.
 * In learn mode it is logged once. Otherwise one no rule covers is
 * logged once, since under an allow rule its addresses will be blocked
 * and the name is what the user needs to see. */
static void remember_name(struct layer *l, const char *name)
{
    if (l->learn_mode) {
        if (announce(l, name)) logline(l, "lookup of %s", name);
        return;
    }
    /* A layer without name rules judges addresses, whatever they are
     * called; it hears of lookups through the forwarder of one inside. */
    if (!has_name_rules(l) || name_covered(l, name)) return;
    if (!deny_by_default(l, 0)) return;
    if (announce(l, name)) logline(l, "lookup of %s matches no rule", name);
}

/* The addresses in an answer the command got, learned under every name
 * rule that covers the name it asked for. */
static void remember_addrs(struct layer *l, const struct report *rep)
{
    int i;
    int j;

    for (i = 0; i < l->rule_count; i++) {
        if (!name_matches(&l->rules[i], rep->name)) continue;
        for (j = 0; j < rep->count; j++) learn_addr(l, i, rep->family[j], rep->addr[j]);
    }
}

/* In init, learn mode: log a destination or bind the first time. */
static void remember_seen(struct layer *l, int src, int family, const unsigned char *addr, int port)
{
    char text[INET6_ADDRSTRLEN];
    int i;

    for (i = 0; i < l->seen_count; i++) {
        if (l->seen[i].src != src || l->seen[i].family != family || l->seen[i].port != port) continue;
        if (memcmp(l->seen[i].addr, addr, addr_len(family)) == 0) return;
    }
    l->seen[l->seen_next].src = src;
    l->seen[l->seen_next].family = family;
    memcpy(l->seen[l->seen_next].addr, addr, 16);
    l->seen[l->seen_next].port = port;
    l->seen_next = (l->seen_next + 1) % MAX_SEEN;
    if (l->seen_count < MAX_SEEN) l->seen_count++;
    inet_ntop(family, addr, text, sizeof(text));
    logline(l, "allowed %s %s port %d", src ? "bind to" : "connection to", text, port);
}

/* What a report says, taken in by the layer it names. The addresses of
 * an answer are for that layer and every one around it: each has its
 * own name rules to open with them. */
static void apply_report(const struct report *rep)
{
    struct layer *l;
    int chain[MAX_LAYERS];
    int n;
    int i;

    if (rep->layer < 0 || rep->layer >= MAX_LAYERS || !layers[rep->layer].used) return;
    l = &layers[rep->layer];
    if (rep->kind == REPORT_NAME) remember_name(l, rep->name);
    if (rep->kind == REPORT_SEEN) remember_seen(l, rep->src, rep->family[0], rep->addr[0], rep->port);
    if (rep->kind == REPORT_REFUSED && announce(l, rep->name)) logline(l, "refused lookup of %s (no rule names it)", rep->name);
    if (rep->kind == REPORT_ADDRS) {
        n = chain_of(rep->layer, chain);
        for (i = 0; i < n; i++) remember_addrs(&layers[chain[i]], rep);
    }
}

/* Record something seen: here in init, or sent to init from a child of
 * it, which has only a copy of the tables. */
static void note(const struct report *rep)
{
    if (!in_worker) {
        apply_report(rep);
        return;
    }
    if (write(report_pipe[1], rep, sizeof(*rep)) < 0) return;
}

/* In init: take in what its children reported. */
static void drain_reports(void)
{
    struct report rep;

    if (report_pipe[0] < 0) return;
    for (;;) {
        if (read(report_pipe[0], &rep, sizeof(rep)) != (ssize_t)sizeof(rep)) return;
        apply_report(&rep);
    }
}

/* Read a DNS message: the name of its one question into rep->name, in
 * lower case, and from an answer without error its A and AAAA records
 * into rep, an IPv4 address carried in an AAAA as IPv4. Records count
 * whatever name they stand under: a CNAME chain ends in the addresses
 * of the name asked for. Returns 0 for what is not a plain query or
 * the answer to one, else 1 with *response and *qtype set. */
static int dns_read(const unsigned char *msg, size_t len, struct report *rep, int *response, int *qtype)
{
    static const unsigned char mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    size_t off = 12;
    size_t n = 0;
    size_t i;
    unsigned int label;
    unsigned int records;
    unsigned int type;
    unsigned int size;
    unsigned char c;

    memset(rep, 0, sizeof(*rep));
    if (len < 12 + 1 + 4) return 0;
    if (msg[2] & 0x78) return 0;
    if (msg[4] != 0 || msg[5] != 1) return 0;
    for (;;) {
        if (off >= len) return 0;
        label = msg[off];
        off++;
        if (label == 0) break;
        if (label > 63) return 0;
        if (off + label > len) return 0;
        if (n + label + 1 > MAX_NAME) return 0;
        if (n > 0) rep->name[n++] = '.';
        for (i = 0; i < label; i++) {
            c = msg[off + i];
            if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
            if (c < 0x21 || c > 0x7e) c = '?';
            rep->name[n++] = c;
        }
        off += label;
    }
    if (n == 0 || off + 4 > len) return 0;
    *qtype = (msg[off] << 8) | msg[off + 1];
    off += 4;
    *response = (msg[2] & 0x80) != 0;
    if (!*response || (msg[3] & 0x0f) != 0) return 1;

    records = (msg[6] << 8) | msg[7];
    while (records > 0 && rep->count < MAX_ANSWERS) {
        records--;
        /* The record's name: labels, ended by a zero or a pointer. */
        for (;;) {
            if (off >= len) return 1;
            label = msg[off];
            if (label == 0) {
                off++;
                break;
            }
            if ((label & 0xc0) == 0xc0) {
                off += 2;
                break;
            }
            if (label > 63) return 1;
            off += 1 + label;
        }
        if (off + 10 > len) return 1;
        type = (msg[off] << 8) | msg[off + 1];
        size = (msg[off + 8] << 8) | msg[off + 9];
        off += 10;
        if (off + size > len) return 1;
        if (type == 1 && size == 4) {
            rep->family[rep->count] = AF_INET;
            memcpy(rep->addr[rep->count], msg + off, 4);
            rep->count++;
        } else if (type == 28 && size == 16 && memcmp(msg + off, mapped, 12) == 0) {
            rep->family[rep->count] = AF_INET;
            memcpy(rep->addr[rep->count], msg + off + 12, 4);
            rep->count++;
        } else if (type == 28 && size == 16) {
            rep->family[rep->count] = AF_INET6;
            memcpy(rep->addr[rep->count], msg + off, 16);
            rep->count++;
        }
        off += size;
    }
    return 1;
}

/* The nameserver lines of /etc/resolv.conf, the file the sandbox sees
 * too. Without one a resolver asks this host. Read once, before the
 * namespaces are entered. */
static void read_nameservers(void)
{
    FILE *f;
    char line[256];
    char *p;
    char *end;
    struct nameserver *ns;

    if (nameservers_read) return;
    nameservers_read = 1;
    f = fopen("/etc/resolv.conf", "r");
    while (f != NULL && nameserver_count < MAX_NS && fgets(line, sizeof(line), f) != NULL) {
        p = line + strspn(line, " \t");
        if (strncmp(p, "nameserver", 10) != 0 || (p[10] != ' ' && p[10] != '\t')) continue;
        p += 10;
        p += strspn(p, " \t");
        end = p + strcspn(p, " \t\r\n%#");
        *end = '\0';
        ns = &nameservers[nameserver_count];
        memset(ns, 0, sizeof(*ns));
        if (inet_pton(AF_INET, p, ns->addr) == 1) {
            ns->family = AF_INET;
        } else if (inet_pton(AF_INET6, p, ns->addr) == 1) {
            ns->family = AF_INET6;
        } else {
            continue;
        }
        nameserver_count++;
    }
    if (f != NULL) fclose(f);
    if (nameserver_count > 0) return;
    ns = &nameservers[0];
    memset(ns, 0, sizeof(*ns));
    ns->family = AF_INET;
    ns->addr[0] = 127;
    ns->addr[3] = 1;
    nameserver_count = 1;
}

/* The parts of an IP socket address the rules look at; 0 for anything
 * that is not an IPv4 or IPv6 address of full length. IPv4 carried on
 * an IPv6 socket as ::ffff:a.b.c.d is IPv4. In *match, the address to
 * compare: as a destination 0.0.0.0 or :: means this host and is
 * matched as loopback. */
static int ip_parts(const struct sockaddr_storage *ss, socklen_t len, int src, int *family, const unsigned char **addr, const unsigned char **match, int *port)
{
    static const unsigned char mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    static const unsigned char zero[16];
    static const unsigned char loop4[16] = { 127, 0, 0, 1 };
    static const unsigned char loop6[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const struct sockaddr_in *in4;
    const struct sockaddr_in6 *in6;

    if (ss->ss_family == AF_INET && len >= sizeof(*in4)) {
        in4 = (const struct sockaddr_in *)ss;
        *family = AF_INET;
        *addr = (const unsigned char *)&in4->sin_addr;
        *port = ntohs(in4->sin_port);
    } else if (ss->ss_family == AF_INET6 && len >= offsetof(struct sockaddr_in6, sin6_scope_id)) {
        /* The kernel takes an address without the scope id, and so
         * must this: what it would act on has to be judged. */
        in6 = (const struct sockaddr_in6 *)ss;
        *family = AF_INET6;
        *addr = in6->sin6_addr.s6_addr;
        *port = ntohs(in6->sin6_port);
        if (memcmp(*addr, mapped, 12) == 0) {
            *family = AF_INET;
            *addr += 12;
        }
    } else {
        return 0;
    }
    *match = *addr;
    if (!src && *family == AF_INET && memcmp(*addr, zero, 4) == 0) *match = loop4;
    if (!src && *family == AF_INET6 && memcmp(*addr, zero, 16) == 0) *match = loop6;
    return 1;
}

/* Which nameserver a destination is, port 53 on its address, among
 * those the forwarder stands in for; -1 for any other destination. */
static int resolver_of(const struct sockaddr_storage *ss, socklen_t len)
{
    const unsigned char *addr;
    const unsigned char *match;
    int family;
    int port;
    int i;

    if (!ip_parts(ss, len, 0, &family, &addr, &match, &port)) return -1;
    if (port != 53) return -1;
    for (i = 0; i < nameserver_count; i++) {
        if (nameservers[i].family != family) continue;
        if (memcmp(nameservers[i].addr, match, addr_len(family)) == 0) return i;
    }
    return -1;
}

/* The layer whose forwarder carries the lookups of a call from layer
 * LI through nameserver NS: the nearest one, from the inside out, that
 * has one. Only a layer with name rules or in learn mode does, and the
 * layers passed over have nothing to read in a lookup. -1 for none:
 * the lookup then goes to the nameserver itself, if the rules let it. */
static int forwarder_of(int li, int ns)
{
    int i;

    for (i = li; i >= 0; i = layers[i].parent) {
        if (layers[i].forward[ns].udp >= 0) return i;
        /* One that should have a forwarder and could not open it: the
         * forwarder of a layer further out would judge the lookups by
         * that layer's rules alone. */
        if (has_name_rules(&layers[i]) || layers[i].learn_mode) return -1;
    }
    return -1;
}

/* An address and port as a socket address of the given family, an IPv4
 * address for an IPv6 socket written ::ffff:a.b.c.d. Returns its
 * length. */
static socklen_t make_addr(int domain, int family, const unsigned char *addr, int port, struct sockaddr_storage *ss)
{
    struct sockaddr_in *in4 = (struct sockaddr_in *)ss;
    struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)ss;

    memset(ss, 0, sizeof(*ss));
    if (domain == AF_INET) {
        in4->sin_family = AF_INET;
        in4->sin_port = htons(port);
        memcpy(&in4->sin_addr, addr, 4);
        return sizeof(*in4);
    }
    in6->sin6_family = AF_INET6;
    in6->sin6_port = htons(port);
    if (family == AF_INET) {
        in6->sin6_addr.s6_addr[10] = 0xff;
        in6->sin6_addr.s6_addr[11] = 0xff;
        memcpy(in6->sin6_addr.s6_addr + 12, addr, 4);
    } else {
        memcpy(in6->sin6_addr.s6_addr, addr, 16);
    }
    return sizeof(*in6);
}

/* Where the forwarder stands in for a nameserver, for a socket of the
 * given family. */
static socklen_t forwarder_addr(const struct forward *fw, int domain, int port, struct sockaddr_storage *ss)
{
    return make_addr(domain, fw->via_family, fw->via, port, ss);
}

/* Walk the rules for one address: the verdict, and in *last the rule
 * that decided it or -1 for the default. A name rule matches through
 * the learned table. With WRITTEN only the rules the user wrote count. */
static int walk_rules(const struct layer *l, int src, int family, const unsigned char *addr, int port, int *last, int written)
{
    int allowed = 1;
    int i;

    *last = -1;
    if (deny_by_default(l, src)) allowed = 0;
    for (i = 0; i < l->rule_count; i++) {
        if (l->rules[i].src != src) continue;
        if (written && l->rules[i].implicit) continue;
        if (port < l->rules[i].port_lo || port > l->rules[i].port_hi) continue;
        if (l->rules[i].name != NULL) {
            if (!learned_has(l, i, family, addr)) continue;
        } else if (!rule_matches(&l->rules[i], family, addr, port)) {
            continue;
        }
        allowed = l->rules[i].allow;
        *last = i;
    }
    return allowed;
}

/* Whether a layer holds lookups through nameserver K to the names in
 * its rules. It does when the nameserver is open only because a name rule
 * needs it: a query is a message to whoever runs the nameserver and
 * whoever it asks in turn, and under an allow rule the command sends
 * none but those the rules name. A rule the user wrote that opens the
 * nameserver's port 53, such as --allow :53, lets every lookup pass. */
static int lookups_limited(const struct layer *l, int k)
{
    int last;

    if (l->learn_mode || !has_name_rules(l) || !deny_by_default(l, 0)) return 0;
    return !walk_rules(l, 0, nameservers[k].family, nameservers[k].addr, 53, &last, 1);
}

/* Whether any layer a call from layer LI passes holds lookups so. */
static int chain_limited(int li, int k)
{
    int i;

    for (i = li; i >= 0; i = layers[i].parent) {
        if (lookups_limited(&layers[i], k)) return 1;
    }
    return 0;
}

/* The layer that refuses a lookup of NAME from layer LI, the outermost
 * of those that hold lookups to their rules and have none covering the
 * name; -1 when the lookup may go out. */
static int lookup_refused(int li, int k, const char *name)
{
    int chain[MAX_LAYERS];
    int n = chain_of(li, chain);
    int i;

    for (i = 0; i < n; i++) {
        if (lookups_limited(&layers[chain[i]], k) && !name_covered(&layers[chain[i]], name)) return chain[i];
    }
    return -1;
}

/* Note a name that was looked up, in every layer the lookup passed. */
static void note(const struct report *rep);

static void note_name(int li, struct report *rep)
{
    int chain[MAX_LAYERS];
    int n = chain_of(li, chain);
    int i;

    rep->kind = REPORT_NAME;
    for (i = 0; i < n; i++) {
        rep->layer = chain[i];
        note(rep);
    }
}

/* Turn a query dns_read accepted into the answer "no such name", in
 * place: the header and the question, nothing after them. A resolver
 * takes that as final, where "refused" would send it to the next
 * nameserver and round again. Returns the answer's length. */
static size_t refuse_query(unsigned char *msg)
{
    size_t off = 12;

    while (msg[off] != 0) off += 1 + msg[off];
    msg[2] = 0x80 | (msg[2] & 0x01);
    msg[3] = 0x80 | 3;
    memset(msg + 6, 0, 6);
    return off + 5;
}

/* The log line for a blocked call: the address, and what decided it,
 * which is what to change in the rules. */
static void explain_block(const struct layer *l, int src, int family, const unsigned char *addr, int port, int last)
{
    char text[INET6_ADDRSTRLEN];
    const char *what = src ? "bind to" : "connection to";

    inet_ntop(family, addr, text, sizeof(text));
    if (last >= 0) {
        logline(l, "blocked %s %s port %d (block %s)", what, text, port, l->rules[last].text);
    } else if (!src && has_name_rules(l)) {
        logline(l, "blocked %s %s port %d (no allow rule or allowed name matches)", what, text, port);
    } else {
        logline(l, "blocked %s %s port %d (no allow rule matches)", what, text, port);
    }
}

/* Whether a destination is the forwarder of a layer other than the one
 * that carries this caller's lookups. Those ports are not for reaching
 * by hand: a sandbox would ask through the forwarder of the one around
 * it and so step past its own rules on names. */
static int other_forwarder(int li, int family, const unsigned char *addr, int port)
{
    const struct forward *fw;
    int i;
    int k;

    if (inner_layers == 0) return 0;
    for (i = 0; i < MAX_LAYERS; i++) {
        if (!layers[i].used) continue;
        for (k = 0; k < nameserver_count; k++) {
            fw = &layers[i].forward[k];
            if (fw->udp < 0 || forwarder_of(li, k) == i) continue;
            if (port != fw->udp_port && port != fw->tcp_port) continue;
            if (fw->via_family == family && memcmp(fw->via, addr, addr_len(family)) == 0) return 1;
        }
    }
    return 0;
}

/* Decide for one address on an IP socket: every layer the call passes
 * has to allow it, the outermost asked first, and the one that blocks
 * says so in its log. A layer's rules are about one network, the one
 * its sandbox is on, and a socket in another is none of its business:
 * what such a socket names is inside that namespace, which nothing in
 * the sandbox can join to the host's. A layer in learn mode
 * allows everything and logs it. Otherwise a layer's default is allow,
 * or deny as soon as any --allow exists for that direction. What is
 * not an IPv4 or IPv6 address the kernel would act on is refused, with
 * two exceptions that reach nothing: AF_UNSPEC in a connect, which
 * dissolves the connection, and in a send on an IPv6 socket, which the
 * kernel reads as no address at all. (On an IPv4 socket AF_UNSPEC means
 * IPv4 to the kernel; see plain_family.) */
static int ip_allowed(const struct request *req, const struct sockaddr_storage *ss, socklen_t len, int src)
{
    const unsigned char *addr;
    const unsigned char *match;
    const struct layer *l;
    int chain[MAX_LAYERS];
    int family;
    int port;
    int last;
    int n;
    int i;
    struct report rep;

    if (!ip_parts(ss, len, src, &family, &addr, &match, &port)) {
        if (ss->ss_family != AF_UNSPEC) return 0;
        if (req->notif.data.nr == __NR_connect) return 1;
        return !src && req->domain == AF_INET6;
    }
    if (!src && !req->foreign && other_forwarder(req->layer, family, match, port)) {
        logline(&layers[req->layer], "blocked connection to the forwarder of another sandbox");
        return 0;
    }
    n = chain_of(req->layer, chain);
    for (i = 0; i < n; i++) {
        l = &layers[chain[i]];
        if (l->netns != req->netns) continue;
        if (l->learn_mode) {
            memset(&rep, 0, sizeof(rep));
            rep.kind = REPORT_SEEN;
            rep.layer = chain[i];
            rep.src = src;
            rep.port = port;
            rep.family[0] = family;
            memcpy(rep.addr[0], addr, addr_len(family));
            note(&rep);
            continue;
        }
        if (walk_rules(l, src, family, match, port, &last, 0)) continue;
        explain_block(l, src, family, addr, port, last);
        return 0;
    }
    return 1;
}

/* Decide for one address on a unix socket. Paths are governed by what
 * the mount namespace shows and pass. Abstract names live in the
 * network namespace, where with --net host every service of the host
 * listens, so they are blocked, the empty name included. An address
 * with no path at all (autobind, or AF_UNSPEC) is left to the kernel. */
static int unix_allowed(int li, const struct sockaddr_storage *ss, socklen_t len, int src)
{
    const struct sockaddr_un *un = (const struct sockaddr_un *)ss;
    size_t head = offsetof(struct sockaddr_un, sun_path);
    char name[sizeof(un->sun_path)];
    unsigned char c;
    int n;
    int i;

    if (ss->ss_family != AF_UNIX) return 1;
    if (len <= head) return 1;
    if (un->sun_path[0] != '\0') return 1;
    n = len - head - 1;
    if (n > (int)sizeof(un->sun_path) - 1) n = sizeof(un->sun_path) - 1;
    /* The name is the command's, any bytes at all, and the log is read
     * on a terminal: nothing but printable characters goes there. */
    for (i = 0; i < n; i++) {
        c = un->sun_path[1 + i];
        name[i] = c > 0x20 && c < 0x7f ? c : '?';
    }
    logline(&layers[li], "blocked %s abstract socket @%.*s", src ? "bind to" : "connection to", n, name);
    return 0;
}

/* Abstract unix names are refused for the services of the host that
 * listen on them; in a network namespace of its own a socket finds
 * only the names made there. */
static int address_allowed(const struct request *req, const struct sockaddr_storage *ss, socklen_t len, int src)
{
    if (req->domain != AF_UNIX) return ip_allowed(req, ss, len, src);
    if (req->foreign) return 1;
    return unix_allowed(req->layer, ss, len, src);
}

/* The error a blocked call returns: a bind fails with EACCES, a
 * destination is unreachable, or refused when it is a unix name,
 * which is what a program sees for a socket that is not there. */
static int blocked_error(const struct request *req, int src)
{
    if (src) return -EACCES;
    if (req->domain == AF_UNIX) return -ECONNREFUSED;
    return -ENETUNREACH;
}

/* In a worker: see paths as the command does. A unix path in an
 * address is relative to the command's root and working directory,
 * and a bind creates the socket file under its umask. Returns 0 or
 * -errno. */
static int enter_command_fs(pid_t tid)
{
    char path[64];
    char line[128];
    FILE *f;
    unsigned int mask = 022;
    int root;
    int cwd;

    /* Everything read from /proc before the root changes: the /proc
     * of an inner sandbox is of another pid namespace. */
    snprintf(path, sizeof(path), "/proc/%d/status", tid);
    f = fopen(path, "r");
    while (f != NULL && fgets(line, sizeof(line), f) != NULL) {
        if (sscanf(line, "Umask: %o", &mask) == 1) break;
    }
    if (f != NULL) fclose(f);
    snprintf(path, sizeof(path), "/proc/%d/root", tid);
    root = open(path, O_PATH | O_DIRECTORY);
    if (root < 0) return -errno;
    snprintf(path, sizeof(path), "/proc/%d/cwd", tid);
    cwd = open(path, O_PATH | O_DIRECTORY);
    if (cwd < 0) return -errno;
    if (fchdir(root) < 0 || chroot(".") < 0 || fchdir(cwd) < 0) return -errno;
    close(root);
    close(cwd);
    umask(mask);
    return 0;
}

/* A connect to a nameserver is made to the forwarder instead, so every
 * query and answer on that socket passes through init, however the
 * command writes and reads them. The address was judged by the rules
 * before this. Left alone: an IPv6-only socket when the forwarder is
 * on an IPv4 address, and anything that is not plain UDP or TCP.
 * Returns the length of the address now in *ss. */
static socklen_t redirect_lookup(const struct request *req, struct sockaddr_storage *ss, socklen_t len)
{
    const struct forward *fw;
    socklen_t n = sizeof(int);
    int type;
    int protocol;
    int only = 0;
    int ns;
    int via;

    if (req->domain == AF_UNIX || req->foreign) return len;
    ns = resolver_of(ss, len);
    if (ns < 0) return len;
    via = forwarder_of(req->layer, ns);
    if (via < 0) return len;
    fw = &layers[via].forward[ns];
    if (getsockopt(req->sock, SOL_SOCKET, SO_TYPE, &type, &n) < 0) return len;
    n = sizeof(int);
    if (getsockopt(req->sock, SOL_SOCKET, SO_PROTOCOL, &protocol, &n) < 0) return len;
    if (req->domain == AF_INET && fw->via_family != AF_INET) return len;
    if (req->domain == AF_INET6 && fw->via_family == AF_INET) {
        n = sizeof(int);
        if (getsockopt(req->sock, IPPROTO_IPV6, IPV6_V6ONLY, &only, &n) < 0 || only) return len;
    }
    if (type == SOCK_DGRAM && protocol == IPPROTO_UDP) return forwarder_addr(fw, req->domain, fw->udp_port, ss);
    if (type == SOCK_STREAM && protocol == IPPROTO_TCP) return forwarder_addr(fw, req->domain, fw->tcp_port, ss);
    return len;
}

/* The kernel reads AF_UNSPEC in a bind or a send on an IPv4 socket as
 * AF_INET and acts on the address and port that follow. Written out
 * here, so that the rules, the nameserver checks and the kernel all
 * read the same thing. Not for connect, where it means disconnect. */
static void plain_family(const struct request *req, struct sockaddr_storage *ss, socklen_t len)
{
    if (req->domain == AF_INET && ss->ss_family == AF_UNSPEC && len >= sizeof(struct sockaddr_in)) ss->ss_family = AF_INET;
}

static void do_connect_or_bind(struct request *req, struct seccomp_notif_resp *resp)
{
    struct sockaddr_storage ss;
    socklen_t len = req->notif.data.args[2];
    int is_bind = req->notif.data.nr == __NR_bind;
    int ns;
    int r;

    memset(&ss, 0, sizeof(ss));
    if (len > sizeof(ss)) len = sizeof(ss);
    if (read_mem(req->notif.pid, req->notif.data.args[1], &ss, len) < 0) {
        resp->error = -EFAULT;
        return;
    }
    if (!request_valid(req)) {
        resp->error = -ESRCH;
        return;
    }
    if (is_bind) plain_family(req, &ss, len);
    if (!address_allowed(req, &ss, len, is_bind)) {
        resp->error = blocked_error(req, is_bind);
        return;
    }
    if (!is_bind) {
        ns = resolver_of(&ss, len);
        len = redirect_lookup(req, &ss, len);
        /* Still the nameserver: a socket the forwarder cannot stand in
         * for, whose queries would go out unread. */
        if (!req->foreign && ns >= 0 && chain_limited(req->layer, ns) && resolver_of(&ss, len) == ns) {
            logline(&layers[req->layer], "blocked a connection to the nameserver that cannot pass through the forwarder");
            resp->error = -ENETUNREACH;
            return;
        }
    }
    if (is_bind) {
        r = bind(req->sock, (struct sockaddr *)&ss, len);
    } else {
        r = connect(req->sock, (struct sockaddr *)&ss, len);
    }
    if (r < 0) resp->error = -errno;
}

/* listen on an IP socket that was never bound binds it to a port of the
 * kernel's choice on every address; judge that as a bind to port 0.
 * A bound socket was checked at bind. listen itself carries no address,
 * so it is left to run in the command. */
static void do_listen(struct request *req, struct seccomp_notif_resp *resp)
{
    struct sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    int port = -1;

    memset(&ss, 0, sizeof(ss));
    if (getsockname(req->sock, (struct sockaddr *)&ss, &len) < 0) {
        resp->error = -errno;
        return;
    }
    if (ss.ss_family == AF_INET) port = ((struct sockaddr_in *)&ss)->sin_port;
    if (ss.ss_family == AF_INET6) port = ((struct sockaddr_in6 *)&ss)->sin6_port;
    if (port == 0 && !ip_allowed(req, &ss, len, 1)) {
        resp->error = -EACCES;
        return;
    }
    resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
}

/* Control data copied from the command, made sendable from here. The
 * descriptors of SCM_RIGHTS are the command's: a copy of each is taken
 * and put in its place, and listed in taken for closing afterwards.
 * Returns how many, or -errno with none left open. */
static int translate_control(struct request *req, struct msghdr *mh, int *taken)
{
    struct cmsghdr *cm;
    unsigned char *end = (unsigned char *)mh->msg_control + mh->msg_controllen;
    int *fds;
    size_t count;
    size_t i;
    int n = 0;
    int copy;
    int error = 0;

    for (cm = CMSG_FIRSTHDR(mh); cm != NULL; cm = CMSG_NXTHDR(mh, cm)) {
        /* As sizes, not as pointers: the length is the command's and
         * added to a pointer it can wrap to below the end. */
        if (cm->cmsg_len < CMSG_LEN(0) || cm->cmsg_len > (size_t)(end - (unsigned char *)cm)) {
            error = -EINVAL;
            break;
        }
        if (cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS) continue;
        if (req->domain != AF_UNIX) {
            error = -EOPNOTSUPP;
            break;
        }
        fds = (int *)CMSG_DATA(cm);
        count = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (i = 0; i < count && error == 0; i++) {
            if (n == MAX_FDS) {
                error = -EINVAL;
                break;
            }
            if (req->pidfd >= 0) copy = syscall(SYS_pidfd_getfd, req->pidfd, fds[i], 0);
            else copy = take_fd(req->notif.pid, fds[i]);
            if (copy < 0) {
                error = -EBADF;
                break;
            }
            fds[i] = copy;
            taken[n++] = copy;
        }
        if (error != 0) break;
    }
    if (error == 0) return n;
    while (n > 0) close(taken[--n]);
    return error;
}

/* In a worker: put the command's query to the forwarder and wait for
 * the answer to come back through it, so that its addresses are in
 * init's table before the command has an answer of its own. */
static void shadow_lookup(const struct forward *fw, const unsigned char *msg, size_t len)
{
    struct sockaddr_storage ss;
    struct pollfd pfd;
    unsigned char reply[512];
    socklen_t ss_len;
    int s;

    s = socket(fw->via_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) return;
    ss_len = forwarder_addr(fw, fw->via_family, fw->udp_port, &ss);
    if (connect(s, (struct sockaddr *)&ss, ss_len) == 0 && send(s, msg, len, 0) >= 0) {
        pfd.fd = s;
        pfd.events = POLLIN;
        if (poll(&pfd, 1, SHADOW_WAIT) > 0) recv(s, reply, sizeof(reply), 0);
    }
    close(s);
}

/* A query sent to a nameserver with an address goes out as the command
 * sent it: a resolver that names the server checks where the answer
 * comes from, so the forwarder cannot stand in. For a name a rule
 * covers the same query is put to the forwarder first, which is how
 * its addresses get learned; that waits, so it is a worker's job. Any
 * other name is noted for the log, or where lookups are held to the
 * rules not sent at all: nothing can answer on that socket in the
 * nameserver's place, so the resolver waits out its timeout. Returns
 * 0 to go on with the send, -EAGAIN after asking for a worker, or the
 * error of a send that is refused. */
static int watch_lookup(const struct request *req, const struct sockaddr_storage *ss, socklen_t len, const unsigned char *msg, size_t msg_len)
{
    struct report rep;
    socklen_t n = sizeof(int);
    int type;
    int response;
    int qtype;
    int limited;
    int refuser;
    int covered = 0;
    int via;
    int ns;
    int i;

    if (req->foreign) return 0;
    ns = resolver_of(ss, len);
    if (ns < 0) return 0;
    limited = chain_limited(req->layer, ns);
    if (getsockopt(req->sock, SOL_SOCKET, SO_TYPE, &type, &n) < 0 || type != SOCK_DGRAM) return limited ? -ENETUNREACH : 0;
    if (!dns_read(msg, msg_len, &rep, &response, &qtype) || response) return limited ? -ENETUNREACH : 0;
    refuser = lookup_refused(req->layer, ns, rep.name);
    if (refuser >= 0) {
        rep.kind = REPORT_REFUSED;
        rep.layer = refuser;
        note(&rep);
        return -ENETUNREACH;
    }
    via = forwarder_of(req->layer, ns);
    if (via < 0) return 0;
    if (qtype != 1 && qtype != 28) return 0;
    /* Worth asking twice only where a name rule waits for the answer. */
    for (i = via; i >= 0; i = layers[i].parent) {
        if (!layers[i].learn_mode && name_covered(&layers[i], rep.name)) covered = 1;
    }
    if (!covered) {
        note_name(req->layer, &rep);
        return 0;
    }
    if (!in_worker) {
        wants_worker = 1;
        return -EAGAIN;
    }
    note_name(req->layer, &rep);
    shadow_lookup(&layers[via].forward[ns], msg, msg_len);
    return 0;
}

/* Send data read from the command's memory, to the given address if
 * any, with its control data if any. Returns bytes sent or -errno. */
static long send_pieces(struct request *req, const struct iovec *remote_iov, int count, unsigned long name_addr, socklen_t name_len, unsigned long control_addr, size_t control_len, int flags)
{
    struct sockaddr_storage ss;
    struct iovec local[MAX_IOV];
    struct msghdr mh;
    unsigned char *buf;
    unsigned char *control = NULL;
    int taken[MAX_FDS];
    int fd_count = 0;
    size_t total = 0;
    size_t off = 0;
    long r;
    int i;

    /* Each length on its own first: they are the command's, and two
     * that add up past the end of size_t would pass as a small sum. */
    for (i = 0; i < count; i++) {
        if (remote_iov[i].iov_len > MAX_SEND) return -EMSGSIZE;
        total += remote_iov[i].iov_len;
        if (total > MAX_SEND) return -EMSGSIZE;
    }
    buf = malloc(total + 1);
    if (buf == NULL) return -ENOMEM;
    for (i = 0; i < count; i++) {
        if (read_mem(req->notif.pid, (unsigned long)remote_iov[i].iov_base, buf + off, remote_iov[i].iov_len) < 0) {
            free(buf);
            return -EFAULT;
        }
        local[i].iov_base = buf + off;
        local[i].iov_len = remote_iov[i].iov_len;
        off += remote_iov[i].iov_len;
    }

    memset(&ss, 0, sizeof(ss));
    memset(&mh, 0, sizeof(mh));
    if (name_addr != 0 && name_len > 0) {
        if (name_len > sizeof(ss)) name_len = sizeof(ss);
        if (read_mem(req->notif.pid, name_addr, &ss, name_len) < 0) {
            free(buf);
            return -EFAULT;
        }
        plain_family(req, &ss, name_len);
        mh.msg_name = &ss;
        mh.msg_namelen = name_len;
    }
    if (control_addr != 0 && control_len > 0) {
        if (control_len > MAX_CONTROL) {
            free(buf);
            return -ENOBUFS;
        }
        control = malloc(control_len);
        if (control == NULL || read_mem(req->notif.pid, control_addr, control, control_len) < 0) {
            free(control);
            free(buf);
            return -EFAULT;
        }
        mh.msg_control = control;
        mh.msg_controllen = control_len;
    }
    if (!request_valid(req)) {
        r = -ESRCH;
    } else if (mh.msg_name != NULL && !address_allowed(req, &ss, name_len, 0)) {
        r = blocked_error(req, 0);
    } else {
        r = 0;
    }
    if (r == 0 && mh.msg_name != NULL && req->domain != AF_UNIX) r = watch_lookup(req, &ss, name_len, buf, total);
    if (r == 0 && control != NULL) {
        fd_count = translate_control(req, &mh, taken);
        if (fd_count < 0) {
            r = fd_count;
            fd_count = 0;
        }
    }
    if (r == 0) {
        mh.msg_iov = local;
        mh.msg_iovlen = count;
        r = sendmsg(req->sock, &mh, flags | MSG_NOSIGNAL);
        if (r < 0) r = -errno;
    }
    for (i = 0; i < fd_count; i++) close(taken[i]);
    free(control);
    free(buf);
    return r;
}

/* Bytes sent or -errno into the response. */
static void set_result(struct seccomp_notif_resp *resp, long r)
{
    if (r < 0) resp->error = r;
    else resp->val = r;
}

static void do_sendto(struct request *req, struct seccomp_notif_resp *resp)
{
    struct iovec piece;

    piece.iov_base = (void *)(unsigned long)req->notif.data.args[1];
    piece.iov_len = req->notif.data.args[2];
    set_result(resp, send_pieces(req, &piece, 1, req->notif.data.args[4], req->notif.data.args[5], 0, 0, req->notif.data.args[3]));
}

/* A msghdr already copied from the command; its iov array still has to be. */
static long send_remote_msghdr(struct request *req, const struct msghdr *mh, int flags)
{
    struct iovec remote_iov[MAX_IOV];

    if (mh->msg_iovlen > MAX_IOV) return -EMSGSIZE;
    if (read_mem(req->notif.pid, (unsigned long)mh->msg_iov, remote_iov, mh->msg_iovlen * sizeof(struct iovec)) < 0) return -EFAULT;
    return send_pieces(req, remote_iov, mh->msg_iovlen, (unsigned long)mh->msg_name, mh->msg_namelen, (unsigned long)mh->msg_control, mh->msg_controllen, flags);
}

static void do_sendmsg(struct request *req, struct seccomp_notif_resp *resp)
{
    struct msghdr mh;

    if (read_mem(req->notif.pid, req->notif.data.args[1], &mh, sizeof(mh)) < 0) {
        resp->error = -EFAULT;
        return;
    }
    set_result(resp, send_remote_msghdr(req, &mh, req->notif.data.args[2]));
}

static void do_sendmmsg(struct request *req, struct seccomp_notif_resp *resp)
{
    struct mmsghdr msgs[MAX_MSGS];
    unsigned long base = req->notif.data.args[1];
    unsigned int count = req->notif.data.args[2];
    unsigned int sent = 0;
    unsigned int i;
    long r = 0;

    if (count > MAX_MSGS) count = MAX_MSGS;
    if (read_mem(req->notif.pid, base, msgs, count * sizeof(msgs[0])) < 0) {
        resp->error = -EFAULT;
        return;
    }
    for (i = 0; i < count; i++) {
        r = send_remote_msghdr(req, &msgs[i].msg_hdr, req->notif.data.args[3]);
        if (r < 0) break;
        msgs[i].msg_len = r;
        write_mem(req->notif.pid, base + i * sizeof(msgs[0]) + offsetof(struct mmsghdr, msg_len), &msgs[i].msg_len, sizeof(msgs[i].msg_len));
        sent++;
    }
    /* Messages already sent cannot be done again in a worker; the
     * blocked one comes back on its own in the command's next call. */
    if (sent > 0) wants_worker = 0;
    if (sent == 0 && r < 0) {
        resp->error = r;
    } else {
        resp->val = sent;
    }
}

/* A connected unix stream or seqpacket socket ignores the address in
 * sendmsg and cannot be connected again, so such a send may run in the
 * command as is. An IP stream socket may not: connect(AF_UNSPEC) from
 * another thread would make it connectable again, and a send with
 * MSG_FASTOPEN then connects. */
static int connected_unix_stream(const struct request *req)
{
    struct sockaddr_storage ss;
    socklen_t ss_len = sizeof(ss);
    socklen_t len = sizeof(int);
    int type;

    if (req->domain != AF_UNIX) return 0;
    if (getsockopt(req->sock, SOL_SOCKET, SO_TYPE, &type, &len) < 0) return 0;
    if (type != SOCK_STREAM && type != SOCK_SEQPACKET) return 0;
    return getpeername(req->sock, (struct sockaddr *)&ss, &ss_len) == 0;
}

/* Whether performing the call could block init: bind never does, nor
 * does anything on a non-blocking socket or a send with MSG_DONTWAIT.
 * Unix calls always go to a worker, which enters the command's view
 * of the filesystem for the path. */
static int needs_worker(const struct request *req)
{
    int nr = req->notif.data.nr;
    int flags = 0;
    int fl;

    if (req->domain == AF_UNIX) return 1;
    if (nr == __NR_bind) return 0;
    if (nr == __NR_sendto) flags = req->notif.data.args[3];
    if (nr == __NR_sendmsg) flags = req->notif.data.args[2];
    if (nr == __NR_sendmmsg) flags = req->notif.data.args[3];
    if (flags & MSG_DONTWAIT) return 0;
    fl = fcntl(req->sock, F_GETFL);
    return fl >= 0 && !(fl & O_NONBLOCK);
}

static void dispatch(struct request *req, struct seccomp_notif_resp *resp)
{
    int nr = req->notif.data.nr;

    if (nr == __NR_connect || nr == __NR_bind) {
        do_connect_or_bind(req, resp);
    } else if (nr == __NR_sendto) {
        do_sendto(req, resp);
    } else if (nr == __NR_sendmsg) {
        do_sendmsg(req, resp);
    } else if (nr == __NR_sendmmsg) {
        do_sendmmsg(req, resp);
    } else {
        resp->error = -ENOSYS;
    }
}

static void respond(struct request *req, struct seccomp_notif_resp *resp)
{
    if (req->sock >= 0) close(req->sock);
    if (ioctl(req->listener, SECCOMP_IOCTL_NOTIF_SEND, resp) < 0 && errno != ENOENT) die("seccomp respond");
}

static int is_layer_request(const struct request *req);
static void take_layer(struct request *req, struct seccomp_notif_resp *resp);

/* One request: in init when it cannot block, otherwise in a child of
 * init that answers it and exits. The child lives until the call
 * returns, even if the command gave up meanwhile; the end of the
 * sandbox ends it at the latest. */
static void handle_request(int listener)
{
    struct request req;
    struct seccomp_notif_resp resp;
    socklen_t len = sizeof(int);
    int nr;
    pid_t worker;

    memset(&req, 0, sizeof(req));
    req.pidfd = -1;
    req.listener = listener;
    if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &req.notif) < 0) {
        if (errno == ENOENT || errno == EINTR) return;
        die("seccomp receive");
    }
    memset(&resp, 0, sizeof(resp));
    resp.id = req.notif.id;
    nr = req.notif.data.nr;

    req.sock = take_socket(req.notif.pid, req.notif.data.args[0]);
    if (req.sock < 0) {
        resp.error = -EBADF;
        respond(&req, &resp);
        return;
    }
    if (getsockopt(req.sock, SOL_SOCKET, SO_DOMAIN, &req.domain, &len) < 0) {
        resp.error = -ENOTSOCK;
        respond(&req, &resp);
        return;
    }
    if (req.domain != AF_INET && req.domain != AF_INET6 && req.domain != AF_UNIX) {
        /* Netlink or crypto: whatever the address says, the socket
         * cannot reach a peer, so the call runs as is. */
        resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        respond(&req, &resp);
        return;
    }
    if (is_layer_request(&req)) {
        take_layer(&req, &resp);
        respond(&req, &resp);
        return;
    }
    if (inner_layers > 0) req.layer = layer_of(req.notif.pid);
    if (req.layer < 0) {
        resp.error = -EPERM;
        respond(&req, &resp);
        return;
    }
    req.netns = socket_netns(req.sock);
    req.foreign = req.netns != own_netns;
    if (nr == __NR_listen) {
        if (req.domain == AF_UNIX) resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        else do_listen(&req, &resp);
        respond(&req, &resp);
        return;
    }
    if ((nr == __NR_sendmsg || nr == __NR_sendmmsg) && connected_unix_stream(&req)) {
        resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        respond(&req, &resp);
        return;
    }

    if (!needs_worker(&req)) {
        wants_worker = 0;
        dispatch(&req, &resp);
        if (!wants_worker) {
            respond(&req, &resp);
            return;
        }
        /* A lookup has to go through the forwarder first: nothing
         * was done, so the call is made again in a worker, which can
         * wait for that. */
        memset(&resp, 0, sizeof(resp));
        resp.id = req.notif.id;
    }
    worker = fork();
    if (worker < 0) die("fork");
    if (worker > 0) {
        close(req.sock);
        return;
    }
    in_worker = 1;
    /* The signal handlers stay, but forward nothing from here. */
    forward_to = 0;
    if (req.domain == AF_UNIX) {
        /* Taken first: inside an inner sandbox the command's /proc is
         * of another pid namespace and does not know this pid. */
        req.pidfd = syscall(SYS_pidfd_open, thread_group(req.notif.pid), 0);
        resp.error = enter_command_fs(req.notif.pid);
    }
    if (resp.error == 0) dispatch(&req, &resp);
    respond(&req, &resp);
    _exit(0);
}

/* ---- the forwarder, running in init ---- */

/* A socket of the given type bound to the address, on a port of the
 * kernel's choice returned in *port; -1 if that fails. */
static int bound_socket(int type, int family, const unsigned char *addr, int *port)
{
    struct sockaddr_storage ss;
    socklen_t len;
    int s;

    s = socket(family, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    len = make_addr(family, family, addr, 0, &ss);
    if (bind(s, (struct sockaddr *)&ss, len) < 0 || getsockname(s, (struct sockaddr *)&ss, &len) < 0) {
        close(s);
        return -1;
    }
    if (type == SOCK_STREAM && listen(s, 16) < 0) {
        close(s);
        return -1;
    }
    if (family == AF_INET) *port = ntohs(((struct sockaddr_in *)&ss)->sin_port);
    else *port = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
    return s;
}

/* The forwarder's two sockets for one nameserver on the given address;
 * 0 unless both could be had. */
static int stand_in(struct forward *ns, int family, const unsigned char *addr)
{
    ns->udp = bound_socket(SOCK_DGRAM, family, addr, &ns->udp_port);
    ns->tcp = bound_socket(SOCK_STREAM, family, addr, &ns->tcp_port);
    if (ns->udp >= 0 && ns->tcp >= 0) {
        ns->via_family = family;
        memcpy(ns->via, addr, 16);
        return 1;
    }
    if (ns->udp >= 0) close(ns->udp);
    if (ns->tcp >= 0) close(ns->tcp);
    ns->udp = -1;
    ns->tcp = -1;
    return 0;
}

/* For each nameserver a UDP and a TCP socket that stand in for it: on
 * the nameserver's own address when that is an address of this host (a
 * local resolver such as 127.0.0.53), so that a resolver comparing the
 * address an answer comes from with the one it asked still agrees;
 * otherwise on 127.0.0.1. A nameserver without them is talked to
 * directly, and what is asked of it over a connected socket goes
 * unseen. */
static void open_forwarder(struct layer *l)
{
    static const unsigned char loop4[16] = { 127, 0, 0, 1 };
    char text[INET6_ADDRSTRLEN];
    struct nameserver *ns;
    int i;

    for (i = 0; i < nameserver_count; i++) {
        ns = &nameservers[i];
        if (stand_in(&l->forward[i], ns->family, ns->addr)) continue;
        if (stand_in(&l->forward[i], AF_INET, loop4)) continue;
        inet_ntop(ns->family, ns->addr, text, sizeof(text));
        logline(l, "no forwarder for nameserver %s: lookups through it are not seen", text);
    }
}

/* The nameserver's own address, port 53. Returns its length. */
static socklen_t upstream_addr(int k, struct sockaddr_storage *ss)
{
    return make_addr(nameservers[k].family, nameservers[k].family, nameservers[k].addr, 53, ss);
}

static void drop_pending(int i)
{
    close(pending[i].fd);
    memmove(&pending[i], &pending[i + 1], (pending_count - i - 1) * sizeof(pending[0]));
    pending_count--;
}

static unsigned char dns_buf[65535];

/* Datagrams waiting on the UDP socket a layer's forwarder has for a
 * nameserver: each goes on to the nameserver from a socket of its own,
 * which the answer comes back to. The name asked for is noted for the
 * log. Where lookups are held to the rules, a query for a name none
 * covers is answered here with "no such name", and what is not a query
 * is dropped. */
static void forward_query(int li, int k)
{
    struct forward *ns = &layers[li].forward[k];
    struct sockaddr_storage up;
    struct sockaddr_storage client;
    struct report rep;
    socklen_t client_len;
    socklen_t len;
    ssize_t n;
    int response;
    int qtype;
    int query;
    int refuser;
    int round;
    int fd;

    for (round = 0; round < 16; round++) {
        client_len = sizeof(client);
        n = recvfrom(ns->udp, dns_buf, sizeof(dns_buf), 0, (struct sockaddr *)&client, &client_len);
        if (n < 0) return;
        query = dns_read(dns_buf, n, &rep, &response, &qtype) && !response;
        if (!query && chain_limited(li, k)) continue;
        refuser = query ? lookup_refused(li, k, rep.name) : -1;
        if (refuser >= 0) {
            rep.kind = REPORT_REFUSED;
            rep.layer = refuser;
            apply_report(&rep);
            n = refuse_query(dns_buf);
            sendto(ns->udp, dns_buf, n, 0, (struct sockaddr *)&client, client_len);
            continue;
        }
        if (query && (qtype == 1 || qtype == 28)) note_name(li, &rep);
        fd = socket(nameservers[k].family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        len = upstream_addr(k, &up);
        if (connect(fd, (struct sockaddr *)&up, len) < 0 || send(fd, dns_buf, n, 0) < 0) {
            close(fd);
            continue;
        }
        if (pending_count == MAX_PENDING) drop_pending(0);
        pending[pending_count].fd = fd;
        pending[pending_count].layer = li;
        pending[pending_count].ns = k;
        pending[pending_count].client = client;
        pending[pending_count].client_len = client_len;
        pending[pending_count].expires = now_seconds() + PENDING_LIFETIME;
        pending_count++;
    }
}

/* The answer to a pending query: its addresses are learned, then it
 * goes back to the client, in that order, so the table is ready before
 * the command can connect. */
static void forward_answer(int i)
{
    struct report rep;
    ssize_t n;
    int response;
    int qtype;

    n = recv(pending[i].fd, dns_buf, sizeof(dns_buf), 0);
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
    if (n > 0) {
        if (dns_read(dns_buf, n, &rep, &response, &qtype) && response && rep.count > 0) {
            rep.kind = REPORT_ADDRS;
            rep.layer = pending[i].layer;
            apply_report(&rep);
        }
        sendto(layers[pending[i].layer].forward[pending[i].ns].udp, dns_buf, n, 0, (struct sockaddr *)&pending[i].client, pending[i].client_len);
    }
    drop_pending(i);
}

/* Bytes of a DNS exchange over TCP, one direction: each message has
 * its length in front. */
struct stream {
    unsigned char buf[2 + 65535];
    size_t len;
};

static int send_all(int fd, const unsigned char *data, size_t n);

/* Add bytes to one direction of a stream and note what each complete
 * message says: the name in a query from the command, the addresses in
 * an answer from the nameserver. LI and K are the layer and the
 * nameserver of the forwarder the stream came in on. With UPSTREAM,
 * the command's side where lookups are held to the rules, the messages
 * are also passed on from here, one by one: a query for a name the
 * rules cover to UPSTREAM, "no such name" back to CLIENT for any
 * other, and what is not a query nowhere. Returns -1 when that fails. */
static int stream_feed(struct stream *st, const unsigned char *data, size_t n, int from_command, int li, int k, int client, int upstream)
{
    struct report rep;
    size_t take;
    size_t size;
    size_t answer;
    int response;
    int qtype;
    int query;
    int refuser;

    while (n > 0) {
        take = sizeof(st->buf) - st->len;
        if (take > n) take = n;
        memcpy(st->buf + st->len, data, take);
        st->len += take;
        data += take;
        n -= take;
        for (;;) {
            if (st->len < 2) break;
            size = (st->buf[0] << 8) | st->buf[1];
            if (st->len < 2 + size) break;
            query = dns_read(st->buf + 2, size, &rep, &response, &qtype);
            if (upstream >= 0) {
                refuser = query && !response ? lookup_refused(li, k, rep.name) : -1;
                if (query && !response && refuser < 0) {
                    if (qtype == 1 || qtype == 28) note_name(li, &rep);
                    if (send_all(upstream, st->buf, 2 + size) < 0) return -1;
                } else if (query && !response) {
                    rep.kind = REPORT_REFUSED;
                    rep.layer = refuser;
                    note(&rep);
                    answer = refuse_query(st->buf + 2);
                    st->buf[0] = answer >> 8;
                    st->buf[1] = answer & 0xff;
                    if (send_all(client, st->buf, 2 + answer) < 0) return -1;
                }
            } else if (query) {
                if (from_command && !response && (qtype == 1 || qtype == 28)) note_name(li, &rep);
                if (!from_command && response && rep.count > 0) {
                    rep.kind = REPORT_ADDRS;
                    rep.layer = li;
                    note(&rep);
                }
            }
            memmove(st->buf, st->buf + 2 + size, st->len - 2 - size);
            st->len -= 2 + size;
        }
    }
    return 0;
}

static int send_all(int fd, const unsigned char *data, size_t n)
{
    ssize_t r;

    while (n > 0) {
        r = send(fd, data, n, MSG_NOSIGNAL);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return -1;
        data += r;
        n -= r;
    }
    return 0;
}

/* In a child of init: carry one TCP connection between the command and
 * the nameserver until both sides are done or it falls silent. What an
 * answer says is reported to init before the answer is passed on. */
static void relay_stream(int client, int li, int k)
{
    static struct stream streams[2];
    unsigned char buf[16384];
    struct sockaddr_storage up;
    struct pollfd fds[2];
    socklen_t len;
    ssize_t n;
    int fd[2];
    int open_sides = 2;
    int limited = chain_limited(li, k);
    int ready;
    int i;

    fd[0] = client;
    fd[1] = socket(nameservers[k].family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd[1] < 0) return;
    len = upstream_addr(k, &up);
    if (connect(fd[1], (struct sockaddr *)&up, len) < 0) return;
    for (i = 0; i < 2; i++) {
        fds[i].fd = fd[i];
        fds[i].events = POLLIN;
    }
    while (open_sides > 0) {
        fds[0].revents = 0;
        fds[1].revents = 0;
        ready = poll(fds, 2, STREAM_IDLE);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) return;
        for (i = 0; i < 2; i++) {
            if (fds[i].revents == 0) continue;
            n = read(fd[i], buf, sizeof(buf));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                /* This side is done sending; tell the other. */
                shutdown(fd[1 - i], SHUT_WR);
                fds[i].fd = -1;
                open_sides--;
                continue;
            }
            if (i == 0 && limited) {
                if (stream_feed(&streams[i], buf, n, 1, li, k, fd[0], fd[1]) < 0) return;
                continue;
            }
            stream_feed(&streams[i], buf, n, i == 0, li, k, -1, -1);
            if (send_all(fd[1 - i], buf, n) < 0) return;
        }
    }
}

/* A TCP connection to a nameserver's stand-in: a child of init relays
 * it, since it may last and may block. */
static void accept_lookup(int li, int k)
{
    pid_t child;
    int client;

    client = accept4(layers[li].forward[k].tcp, NULL, NULL, SOCK_CLOEXEC);
    if (client < 0) return;
    child = fork();
    if (child < 0) {
        close(client);
        return;
    }
    if (child > 0) {
        close(client);
        return;
    }
    in_worker = 1;
    forward_to = 0;
    relay_stream(client, li, k);
    _exit(0);
}

/* ---- rules handed in by a sandbox inside ---- */

/* An inner sand's init hands its rules over with one call that only a
 * broker answers: a datagram to the abstract unix name below. No
 * command can reach an abstract name under a filter, so the name is
 * free, and the call comes to init like every send with an address:
 * with the caller's pid from the kernel and the message read out of
 * its memory. The answer is a number no send returns. Without a
 * broker above, nobody has the name and the kernel refuses. */
#define LAYER_NAME "sand"
#define LAYER_MAGIC 0x73616e64u
#define LAYER_TAKEN 0x73616e64
#define RULE_TEXT 128

struct wire_rule {
    int allow;
    int src;
    int family;
    int prefix;
    int port_lo;
    int port_hi;
    int wildcard;
    unsigned char addr[16];
    char name[MAX_NAME + 1];
    char text[RULE_TEXT];
};

struct wire_layer {
    unsigned int magic;
    unsigned int size;      /* of a wire_rule: another build of sand differs */
    int learn;
    int log_fd;             /* the sender's descriptor for its log */
    int log_pid;
    int count;
    struct wire_rule rules[MAX_RULES];
};

static socklen_t layer_address(struct sockaddr_un *un)
{
    memset(un, 0, sizeof(*un));
    un->sun_family = AF_UNIX;
    memcpy(un->sun_path + 1, LAYER_NAME, strlen(LAYER_NAME));
    return offsetof(struct sockaddr_un, sun_path) + 1 + strlen(LAYER_NAME);
}

/* In an inner sand's init: offer the rules to the sandbox around this
 * one. Returns 1 when its broker took them, 0 when there is none. */
static int hand_over_rules(void)
{
    static struct wire_layer w;
    struct sockaddr_un un;
    socklen_t len = layer_address(&un);
    const struct rule *r;
    struct wire_rule *o;
    long sent;
    int saved;
    int s;
    int i;

    memset(&w, 0, sizeof(w));
    w.magic = LAYER_MAGIC;
    w.size = sizeof(struct wire_rule);
    w.learn = own->learn_mode;
    w.log_fd = own->log_fd >= 0 ? own->log_fd : 2;
    w.log_pid = sand_pid;
    /* The nameserver rules stay behind: the broker adds its own, for
     * the nameservers its forwarder stands in for. */
    for (i = 0; i < own->rule_count; i++) {
        r = &own->rules[i];
        if (r->implicit) continue;
        o = &w.rules[w.count++];
        o->allow = r->allow;
        o->src = r->src;
        o->family = r->family;
        o->prefix = r->prefix;
        o->port_lo = r->port_lo;
        o->port_hi = r->port_hi;
        o->wildcard = r->wildcard;
        memcpy(o->addr, r->addr, 16);
        if (r->name != NULL) snprintf(o->name, sizeof(o->name), "%s", r->name);
        snprintf(o->text, sizeof(o->text), "%s", r->text);
    }
    s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) return 0;
    sent = sendto(s, &w, offsetof(struct wire_layer, rules) + w.count * sizeof(w.rules[0]), 0, (struct sockaddr *)&un, len);
    saved = errno;
    close(s);
    if (sent == LAYER_TAKEN) return 1;
    /* Refused by the kernel, or by a sand from before layers, whose
     * filter then says so; or delivered to some socket of that name. */
    if (sent >= 0 || saved == ECONNREFUSED) return 0;
    if (saved == EXDEV) fail("rules by name and --learn net work through the sandbox around this one, on its network; this sandbox has been given another");
    errno = saved;
    die("the sandbox around this one did not take the rules");
    return 0;
}

static int is_layer_request(const struct request *req)
{
    struct sockaddr_un want;
    struct sockaddr_un un;
    socklen_t len = layer_address(&want);

    if (req->notif.data.nr != __NR_sendto || req->domain != AF_UNIX) return 0;
    if (req->notif.data.args[5] != len) return 0;
    memset(&un, 0, sizeof(un));
    if (read_mem(req->notif.pid, req->notif.data.args[4], &un, len) < 0) return 0;
    return memcmp(&un, &want, len) == 0;
}

/* Whether a process is the init of its pid namespace, and not a thread
 * of it: the last number on the NSpid line of its status is its pid in
 * the innermost namespace. */
static int is_namespace_init(pid_t pid)
{
    char path[64];
    char line[256];
    char *last;
    FILE *f;
    int inner = -1;
    int tgid = -1;

    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    f = fopen(path, "r");
    if (f == NULL) return 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        sscanf(line, "Tgid: %d", &tgid);
        if (strncmp(line, "NSpid:", 6) != 0) continue;
        last = line + strlen(line);
        while (last > line + 6 && strchr(" \t\n", last[-1]) != NULL) *--last = '\0';
        while (last > line + 6 && last[-1] >= '0' && last[-1] <= '9') last--;
        inner = atoi(last);
    }
    fclose(f);
    return inner == 1 && tgid == pid;
}

/* A rule as it came from an inner sandbox, checked field by field:
 * the sender is the program being confined. 0, or -1 for one that
 * sand's own parser would not have produced. */
static int unwire_rule(const struct wire_rule *w, struct rule *r)
{
    size_t label = 0;
    size_t i;
    char c;

    memset(r, 0, sizeof(*r));
    if ((w->allow | 1) != 1 || (w->src | 1) != 1 || (w->wildcard | 1) != 1) return -1;
    if (w->port_lo < 0 || w->port_hi > 65535 || w->port_lo > w->port_hi) return -1;
    if (w->family == 0 && w->prefix != 0) return -1;
    if (w->family != 0 && w->family != AF_INET && w->family != AF_INET6) return -1;
    if (w->prefix < 0 || w->prefix > (w->family == AF_INET ? 32 : 128)) return -1;
    if (memchr(w->name, '\0', sizeof(w->name)) == NULL) return -1;
    if (memchr(w->text, '\0', sizeof(w->text)) == NULL) return -1;
    if (w->name[0] == '\0' && w->wildcard) return -1;
    if (w->name[0] != '\0' && (w->src || w->family != 0)) return -1;
    for (i = 0; w->name[i] != '\0'; i++) {
        c = w->name[i];
        if (c == '.') {
            if (label == 0) return -1;
            label = 0;
            continue;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return -1;
        label++;
    }
    if (w->name[0] != '\0' && label == 0) return -1;

    r->allow = w->allow;
    r->src = w->src;
    r->family = w->family;
    r->prefix = w->prefix;
    r->port_lo = w->port_lo;
    r->port_hi = w->port_hi;
    r->wildcard = w->wildcard;
    memcpy(r->addr, w->addr, 16);
    if (w->name[0] != '\0') {
        r->name = strdup(w->name);
        if (r->name == NULL) return -1;
    }
    /* The text is only ever printed, in the log. */
    r->text = strdup(w->text);
    if (r->text == NULL) {
        free(r->name);
        return -1;
    }
    for (i = 0; r->text[i] != '\0'; i++) {
        if (r->text[i] < 0x20 || r->text[i] > 0x7e) r->text[i] = '?';
    }
    return 0;
}

static void drop_pending(int i);
static void open_forwarder(struct layer *l);
static int nameserver_rules(struct layer *l);
static int append_rule(struct layer *l, const struct rule *r);

static void free_layer(struct layer *l)
{
    int li = l - layers;
    int i;

    for (i = pending_count - 1; i >= 0; i--) {
        if (pending[i].layer == li) drop_pending(i);
    }
    for (i = 0; i < l->rule_count; i++) {
        free(l->rules[i].name);
        free(l->rules[i].text);
    }
    for (i = 0; i < MAX_NS; i++) {
        if (l->forward[i].udp >= 0) close(l->forward[i].udp);
        if (l->forward[i].tcp >= 0) close(l->forward[i].tcp);
    }
    if (l->log_fd >= 0) close(l->log_fd);
    if (l->pidfd >= 0) close(l->pidfd);
    if (l->nsfd >= 0) close(l->nsfd);
    clear_layer(l);
}

/* A layer lasts as long as the init that handed it in: when that
 * exits, its pid namespace and everything in it goes with it. */
static void drop_dead_layers(void)
{
    struct pollfd pfd;
    int i;

    for (i = 1; i < MAX_LAYERS; i++) {
        if (!layers[i].used) continue;
        pfd.fd = layers[i].pidfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, 0) <= 0) continue;
        free_layer(&layers[i]);
        inner_layers--;
    }
}

/* The rules in a layer request, made the layer of the caller's pid
 * namespace. Only the init of a namespace may hand in its layer, once:
 * that ties the rules to the sandbox that asked for them and to its
 * lifetime. Rules only ever narrow, so there is nothing to gain by
 * handing them in, and what is malformed is turned away with an error
 * for the caller; nothing here may end init. */
static void take_layer(struct request *req, struct seccomp_notif_resp *resp)
{
    static struct wire_layer w;
    size_t head = offsetof(struct wire_layer, rules);
    size_t size = req->notif.data.args[2];
    pid_t pid = req->notif.pid;
    struct layer *l = NULL;
    struct rule r;
    struct stat st;
    char path[64];
    int nsfd = -1;
    int parent;
    int error = -EPROTO;
    int i;

    if (size < head || size > sizeof(w)) goto refuse;
    error = -EFAULT;
    if (read_mem(pid, req->notif.data.args[1], &w, size) < 0) goto refuse;
    error = -EPROTO;
    if (w.magic != LAYER_MAGIC || w.size != sizeof(struct wire_rule)) goto refuse;
    if (w.count < 0 || w.count > MAX_RULES || size != head + w.count * sizeof(w.rules[0])) goto refuse;
    error = -EINVAL;
    if ((w.learn != 0) == (w.count != 0)) goto refuse;
    error = -ESRCH;
    if (!request_valid(req)) goto refuse;

    error = -EPERM;
    if (!is_namespace_init(pid)) goto refuse;
    snprintf(path, sizeof(path), "/proc/%d/ns/pid", pid);
    nsfd = open(path, O_RDONLY | O_CLOEXEC);
    if (nsfd < 0 || fstat(nsfd, &st) < 0 || st.st_ino == own_pidns) goto refuse;
    drop_dead_layers();
    error = -EEXIST;
    for (i = 1; i < MAX_LAYERS; i++) {
        if (layers[i].used && layers[i].pidns == st.st_ino) goto refuse;
    }
    error = -EPERM;
    parent = layer_of(pid);
    if (parent < 0) goto refuse;
    error = -ENOSPC;
    for (i = 1; i < MAX_LAYERS && layers[i].used; i++) continue;
    if (i == MAX_LAYERS) goto refuse;

    l = &layers[i];
    clear_layer(l);
    for (i = 0; i < w.count; i++) {
        error = -EINVAL;
        if (unwire_rule(&w.rules[i], &r) < 0) goto refuse;
        error = -E2BIG;
        if (r.name != NULL && !has_name_rules(l) && nameserver_rules(l) < 0) {
            free(r.name);
            free(r.text);
            goto refuse;
        }
        if (append_rule(l, &r) < 0) {
            free(r.name);
            free(r.text);
            goto refuse;
        }
    }
    /* The forwarder is on init's network, where a sandbox with a
     * network of its own cannot reach it, nor it that one's nameserver. */
    snprintf(path, sizeof(path), "/proc/%d/ns/net", pid);
    l->netns = namespace_of(path);
    error = -EPERM;
    if (l->netns == 0) goto refuse;
    error = -EXDEV;
    if (l->netns != own_netns && (has_name_rules(l) || w.learn != 0)) goto refuse;
    error = -EINVAL;
    if (w.log_pid <= 0) goto refuse;
    error = -ESRCH;
    l->pidfd = syscall(SYS_pidfd_open, pid, 0);
    if (l->pidfd < 0) goto refuse;
    /* Everything above went by the pid's number: it must still be the
     * caller's, or the layer would be tied to some other process. */
    if (!request_valid(req)) goto refuse;
    l->learn_mode = w.learn != 0;
    l->log_fd = take_fd(pid, w.log_fd);
    l->log_pid = w.log_pid;
    l->parent = parent;
    l->pidns = st.st_ino;
    l->nsfd = nsfd;
    l->used = 1;
    inner_layers++;
    if (has_name_rules(l) || l->learn_mode) open_forwarder(l);
    resp->val = LAYER_TAKEN;
    return;

refuse:
    /* The layer does not hold nsfd before it is taken. */
    if (l != NULL) free_layer(l);
    if (nsfd >= 0) close(nsfd);
    resp->error = error;
}

/* Reap until the command exits, serving broker requests meanwhile when
 * there is a listener (-1 otherwise); returns the command's wait status.
 * The reaping also collects the request workers. */
static int supervise(int listener, pid_t child)
{
    struct pollfd fds[3 + 2 * MAX_NS * MAX_LAYERS + MAX_PENDING];
    struct signalfd_siginfo info;
    long now;
    int count;
    int first;
    int waiting;
    int li;
    int i;
    sigset_t chld;
    int status;
    pid_t pid;

    /* SIGCHLD is blocked since before the fork, so the signalfd sees
     * every exit and stop of the command. */
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    fds[0].fd = listener;
    fds[0].events = POLLIN;
    fds[1].fd = signalfd(-1, &chld, SFD_CLOEXEC);
    fds[1].events = POLLIN;
    if (fds[1].fd < 0) die("signalfd");
    fds[2].fd = report_pipe[0];
    fds[2].events = POLLIN;

    for (;;) {
        /* After the three fixed ones: two sockets per nameserver for
         * each layer, a layer not in use having none, then one per
         * query whose answer is due. */
        if (inner_layers > 0) drop_dead_layers();
        count = 3;
        for (li = 0; li < MAX_LAYERS; li++) {
            for (i = 0; i < MAX_NS; i++) {
                fds[count++].fd = layers[li].used ? layers[li].forward[i].udp : -1;
                fds[count++].fd = layers[li].used ? layers[li].forward[i].tcp : -1;
            }
        }
        first = count;
        waiting = pending_count;
        for (i = 0; i < waiting; i++) fds[count++].fd = pending[i].fd;
        for (i = 0; i < count; i++) {
            fds[i].events = POLLIN;
            fds[i].revents = 0;
        }
        if (poll(fds, count, waiting > 0 ? 1000 : -1) < 0) {
            if (errno == EINTR) continue;
            die("poll");
        }
        /* A child reports before it answers the command, so what it
         * saw is in the pipe before the command's next call. */
        drain_reports();
        /* Answers before requests, so a connect that follows a lookup
         * finds its addresses; from the last, since each one handled
         * leaves the list. Then queries nobody answered. */
        now = now_seconds();
        for (i = waiting - 1; i >= 0; i--) {
            if (fds[first + i].revents != 0) forward_answer(i);
            else if (pending[i].expires <= now) drop_pending(i);
        }
        for (li = 0; li < MAX_LAYERS; li++) {
            for (i = 0; i < MAX_NS; i++) {
                if (fds[3 + 2 * (li * MAX_NS + i)].revents & POLLIN) forward_query(li, i);
                if (fds[3 + 2 * (li * MAX_NS + i) + 1].revents & POLLIN) accept_lookup(li, i);
            }
        }
        if (fds[0].revents & POLLIN) handle_request(listener);
        if (fds[1].revents & POLLIN) {
            if (read(fds[1].fd, &info, sizeof(info)) < 0) die("read signalfd");
        }
        for (;;) {
            pid = waitpid(-1, &status, WNOHANG | WUNTRACED);
            if (pid <= 0) break;
            if (pid != child) continue;
            if (WIFSTOPPED(status)) report_stop(status);
            else return status;
        }
    }
}

/* Environment variables the command inherits from the host by default.
 * Everything else is dropped unless named with --env: the host environment
 * may hold secrets, and prompt hooks pointing at files that do not exist
 * inside break the shell. */
static const char *kept_env[] = {
    "PATH",
    "TERM",
    "HOME",
    "USER",
    "LANG",
    "SHELL",
    NULL,
};

/* Add a NAME=VALUE entry to env, replacing an entry of the same name:
 * with duplicates a shell would take the last and libc the first. */
static void set_env(char **env, int *count, char *entry)
{
    size_t name_len = strcspn(entry, "=");
    int i;

    for (i = 0; i < *count; i++) {
        if (strncmp(env[i], entry, name_len) != 0) continue;
        if (env[i][name_len] != '=') continue;
        env[i] = entry;
        return;
    }
    env[*count] = entry;
    *count = *count + 1;
}

/* A one-line sysctl, or -1 when the kernel has no such knob. */
static int read_sysctl(const char *path)
{
    char text[16] = "";
    int fd = open(path, O_RDONLY);

    if (fd < 0) return -1;
    if (read(fd, text, sizeof(text) - 1) < 0) text[0] = '\0';
    close(fd);
    return atoi(text);
}

/* "Operation not permitted" from unshare has two known causes besides
 * a kernel built without user namespaces; name the one in force. */
static void unshare_failed(void)
{
    int saved = errno;

    if (saved == EPERM && read_sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") == 1) {
        fail("unshare: Operation not permitted\n"
             "sand: AppArmor restricts user namespaces here (Ubuntu 23.10 and later);\n"
             "sand: install the profile from apparmor/sand, see the README");
    }
    if (saved == EPERM && read_sysctl("/proc/sys/kernel/unprivileged_userns_clone") == 0) {
        fail("unshare: Operation not permitted\n"
             "sand: user namespaces are off here: sudo sysctl kernel.unprivileged_userns_clone=1");
    }
    errno = saved;
    die("unshare (are unprivileged user namespaces enabled?)");
}

/* Make a user namespace with our own uid/gid mapped to the same
 * numbers, or with RENAME to ANON_ID: a single id of our own, to any
 * number, is the one mapping an unprivileged process may write. The ids
 * are read first: inside the new namespace, before the map, they read
 * as the overflow id. */
static void own_user_namespace(int flags, int rename)
{
    uid_t uid = getuid();
    gid_t gid = getgid();
    char map[64];

    if (unshare(CLONE_NEWUSER | flags) < 0) unshare_failed();
    write_file("/proc/self/setgroups", "deny");
    snprintf(map, sizeof(map), "%u %u 1", rename ? ANON_ID : gid, gid);
    write_file("/proc/self/gid_map", map);
    snprintf(map, sizeof(map), "%u %u 1", rename ? ANON_ID : uid, uid);
    write_file("/proc/self/uid_map", map);
}

static void find_host_command(const char *cwd)
{
    const char *path;
    const char *p;
    const char *end;
    char *candidate;

    if (command == NULL) return;
    if (strchr(command[0], '/') != NULL) {
        if (command[0][0] == '/') candidate = strdup(command[0]);
        else if (asprintf(&candidate, "%s/%s", cwd, command[0]) < 0) die("asprintf");
        if (candidate == NULL) die("strdup");
        if (access(candidate, X_OK) == 0) host_command = candidate;
        else free(candidate);
        return;
    }
    path = getenv("PATH");
    if (path == NULL) return;
    for (p = path; ; p = end + 1) {
        end = strchrnul(p, ':');
        /* An empty entry means the cwd, as it does for execvp. */
        if (end == p) {
            if (asprintf(&candidate, "%s/%s", cwd, command[0]) < 0) die("asprintf");
        } else if (*p != '/') {
            if (asprintf(&candidate, "%s/%.*s/%s", cwd, (int)(end - p), p, command[0]) < 0) die("asprintf");
        } else {
            if (asprintf(&candidate, "%.*s/%s", (int)(end - p), p, command[0]) < 0) die("asprintf");
        }
        if (access(candidate, X_OK) == 0) {
            host_command = candidate;
            return;
        }
        free(candidate);
        if (*end == '\0') return;
    }
}

/* After an exec that failed with ENOENT. PATH is inherited, so a
 * program under the home directory or /opt is found by the host and
 * missing inside without a word about why; say where it is. A program
 * that is present inside fails with ENOENT when its #! interpreter is
 * not. */
static void explain_missing(void)
{
    if (host_command == NULL) return;
    if (access(host_command, F_OK) < 0) {
        fprintf(stderr, "sand: on the host it is %s; pass --ro %s\n", host_command, host_command);
    } else {
        fprintf(stderr, "sand: %s is visible; what is missing is its interpreter, the program on its #! line\n", host_command);
    }
}

/* --identity none: PATH without the entries the sandbox does not show.
 * They are of no use inside, and those under another home directory
 * (on WSL, the Windows user's) carry a name. */
static char *visible_path(const char *path)
{
    char *out = malloc(strlen(path) + 1);
    char *entry;
    const char *p;
    const char *end;
    size_t n = 0;

    if (out == NULL) die("malloc");
    for (p = path; ; p = end + 1) {
        end = strchrnul(p, ':');
        entry = strndup(p, end - p);
        if (entry == NULL) die("strndup");
        if (access(entry, F_OK) == 0) {
            if (n > 0) out[n++] = ':';
            memcpy(out + n, entry, end - p);
            n += end - p;
        }
        free(entry);
        if (*end == '\0') break;
    }
    out[n] = '\0';
    return out;
}

static void run_command(void)
{
    const char *shell = getenv("SHELL");
    const char **name;
    const char *value;
    char *env[16 + MAX_ENV];
    char *entry;
    int n = 0;
    int i;
    int listener;
    char ack;
    sigset_t chld;

    for (name = kept_env; *name != NULL; name++) {
        value = getenv(*name);
        if (anonymous && strcmp(*name, "USER") == 0) value = ANON_NAME;
        if (value == NULL) continue;
        if (anonymous && strcmp(*name, "PATH") == 0) value = visible_path(value);
        if (asprintf(&entry, "%s=%s", *name, value) < 0) die("asprintf");
        set_env(env, &n, entry);
    }
    for (i = 0; i < extra_env_count; i++) {
        set_env(env, &n, extra_env[i]);
    }
    set_env(env, &n, "SAND=1");
    env[n] = NULL;

    /* Blocked in init for its signalfd; the mask survives exec. */
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    sigprocmask(SIG_UNBLOCK, &chld, NULL);

    /* One user namespace below init: see the note at the top. Inherited
     * non-dumpable from init, which would make /proc/self root's;
     * exec resets it anyway. */
    if (prctl(PR_SET_DUMPABLE, 1) < 0) die("prctl");
    own_user_namespace(0, 0);

    install_guard();
    if (filtered() && !delegated) {
        /* Tell init the listener's fd number, wait until it has taken a
         * copy, then drop ours so the command never holds it. */
        listener = install_filter();
        if (write(notify_socket[1], &listener, sizeof(listener)) != sizeof(listener)) die("write to init");
        if (read(notify_socket[1], &ack, 1) != 1) die("read from init");
        close(listener);
        close(notify_socket[1]);
    }

    if (command != NULL) {
        execvpe(command[0], command, env);
        /* Same codes a shell uses, so callers can tell these apart. */
        i = errno;
        fprintf(stderr, "sand: %s: %s\n", command[0], strerror(i));
        if (i != ENOENT) exit(126);
        explain_missing();
        exit(127);
    }
    if (shell != NULL) execle(shell, shell, (char *)NULL, env);
    execle("/bin/sh", "/bin/sh", (char *)NULL, env);
    die("exec shell");
}

/* The new network namespace starts with loopback down; bring it up so
 * programs can talk to themselves on 127.0.0.1. Nothing else exists
 * in that namespace, so this grants no access to the host. */
static void loopback_up(void)
{
    struct ifreq ifr;
    int sock;

    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) die("socket");
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "lo");
    if (ioctl(sock, SIOCGIFFLAGS, &ifr) < 0) die("get loopback flags");
    ifr.ifr_flags |= IFF_UP;
    if (ioctl(sock, SIOCSIFFLAGS, &ifr) < 0) die("bring loopback up");
    close(sock);
}

/* pid 1 inside the sandbox: start the command, reap, exit when it exits. */
static int run_init(const char *cwd)
{
    pid_t child;
    int number;
    int pidfd;
    int listener = -1;
    int i;
    sigset_t chld;

    /* If sand goes away, even by SIGKILL, so does the sandbox: killing
     * pid 1 of the namespace kills everything in it. The check covers
     * sand dying before the prctl took effect. */
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0) die("pdeathsig");
    if (getppid() != sand_pid) raise(SIGKILL);

    /* Out of the command's reach, see the note at the top: with this
     * the same uid is not enough to ptrace init or open its /proc files. */
    if (prctl(PR_SET_DUMPABLE, 0) < 0) die("prctl");

    /* An empty session keyring in place of the user's. The command
     * cannot make the calls that would use either (see install_guard);
     * this is so that the user's is not even what it holds. A kernel
     * without keys has nothing to replace. */
    syscall(SYS_keyctl, 1 /* KEYCTL_JOIN_SESSION_KEYRING */, NULL);

    /* Own process group, holding the terminal if sand did: see the
     * terminal note at the top. Done before the command exists so it
     * inherits the group. */
    if (tty_fd >= 0) {
        if (setpgid(0, 0) < 0) die("setpgid");
        if (foreground && give_terminal(getpid()) < 0) die("tcsetpgrp");
        close(stop_pipe[0]);
    }
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    sigprocmask(SIG_BLOCK, &chld, NULL);

    if (!host_network) loopback_up();
    build_root(cwd);
    if (sethostname("sand", 4) < 0) die("sethostname");
    if (anonymous) {
        if (setdomainname("(none)", 6) < 0) die("setdomainname");
        /* /proc/1/cmdline is readable by the command, and holds every
         * path and profile name sand was started with. */
        for (i = 0; i < own_argc; i++) {
            memset(own_argv[i], 0, strlen(own_argv[i]));
        }
    }

    /* Inside a sandbox that filters, the rules go to its broker and
     * the command runs under that filter; otherwise the filter and the
     * broker are this sand's own. The pipe is for the children of init
     * to report on, for these rules and for any handed in later. */
    if (filtered()) delegated = hand_over_rules();
    if (filtered() && !delegated) {
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, notify_socket) < 0) die("socketpair");
        if (pipe2(report_pipe, O_CLOEXEC) < 0) die("pipe");
        if (fcntl(report_pipe[0], F_SETFL, O_NONBLOCK) < 0) die("fcntl");
        own_pidns = namespace_of("/proc/self/ns/pid");
        own_netns = namespace_of("/proc/self/ns/net");
        if (own_pidns == 0 || own_netns == 0) die("read /proc/self/ns");
        own->netns = own_netns;
        if (has_name_rules(own) || own->learn_mode) open_forwarder(own);
    }

    child = fork();
    if (child < 0) die("fork");
    if (child == 0) run_command();

    forward_to = child;
    install_signal_handlers();

    if (filtered() && !delegated) {
        close(notify_socket[1]);
        if (read(notify_socket[0], &number, sizeof(number)) == sizeof(number)) {
            pidfd = syscall(SYS_pidfd_open, child, 0);
            if (pidfd < 0) die("pidfd_open");
            listener = syscall(SYS_pidfd_getfd, pidfd, number, 0);
            if (listener < 0) die("take seccomp listener");
            close(pidfd);
            if (write(notify_socket[0], "", 1) != 1) die("write to command");
        }
        close(notify_socket[0]);
    }
    return exit_status(supervise(listener, child));
}

static void enter_namespaces(void)
{
    int flags = CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS;

    if (!host_network) flags |= CLONE_NEWNET;
    /* Renamed here, in the outer namespace: the command's uid_map then
     * shows the new id on both sides. */
    own_user_namespace(flags, anonymous);
    /* /proc/self/cgroup then reads "/" in place of the host's path,
     * which on a desktop holds the user's id and the name of the
     * session. A kernel without cgroups has nothing to show. */
    if (unshare(CLONE_NEWCGROUP) < 0 && errno != EINVAL && errno != ENOSYS) die("unshare cgroup namespace");
}

/* A leading ~ stands for the home directory, for paths written in a
 * profile where no shell expands them. */
static char *expand_home(const char *arg)
{
    const char *home;
    char *path;

    if (arg[0] != '~' || (arg[1] != '\0' && arg[1] != '/')) {
        path = strdup(arg);
        if (path == NULL) die("strdup");
        return path;
    }
    home = getenv("HOME");
    if (home == NULL) fail("%s: HOME is not set", arg);
    if (asprintf(&path, "%s%s", home, arg + 1) < 0) die("asprintf");
    return path;
}

/* The absolute path ARG names, with everything but the last component
 * resolved: where a symlink given on the command line is, as opposed
 * to where it points. */
static char *link_path(const char *arg)
{
    char *dir_copy;
    char *base_copy;
    char *dir;
    char *path;

    dir_copy = strdup(arg);
    base_copy = strdup(arg);
    if (dir_copy == NULL || base_copy == NULL) die("strdup");
    dir = realpath(dirname(dir_copy), NULL);
    if (dir == NULL) die("%s", arg);
    if (asprintf(&path, "%s/%s", strcmp(dir, "/") == 0 ? "" : dir, basename(base_copy)) < 0) die("asprintf");
    free(dir);
    free(dir_copy);
    free(base_copy);
    return path;
}

static void add_path(const char *arg, int read_only, int hide)
{
    char *expanded;
    char *path;
    char *link = NULL;
    struct stat st;

    if (bind_count == MAX_BINDS) fail("too many paths (max %d)", MAX_BINDS);
    expanded = expand_home(arg);
    /* A symlink keeps its name: the target is bound at its own path and
     * the link recreated at the path given, so an installer's
     * ~/.local/bin/x -> ~/.local/share/x/bin/x works as it does outside.
     * A trailing slash follows the link, as lstat does. */
    if (lstat(expanded, &st) == 0 && S_ISLNK(st.st_mode)) link = link_path(expanded);
    path = realpath(expanded, NULL);
    free(expanded);
    /* A path that does not exist is already invisible. */
    if (path == NULL && hide && errno == ENOENT) return;
    if (path == NULL) die("%s", arg);
    if (strcmp(path, "/") == 0) fail("refusing to bind the root directory");
    binds[bind_count].path = path;
    binds[bind_count].dst = path;
    binds[bind_count].link = link;
    binds[bind_count].read_only = read_only;
    binds[bind_count].hide = hide;
    bind_count++;
}

/* /etc/resolv.conf is often a symlink to a file outside the system dirs
 * (/run/systemd/resolve/stub-resolv.conf, /mnt/wsl/resolv.conf). Inside
 * the sandbox that link would dangle and name lookup would fail. Bind the
 * real file at the path the link points to, so the link resolves again. */
static void add_resolv_conf(void)
{
    char link[PATH_MAX];
    char *path;
    char *dst;
    ssize_t n;

    n = readlink("/etc/resolv.conf", link, sizeof(link) - 1);
    if (n < 0) return;
    link[n] = '\0';
    path = realpath("/etc/resolv.conf", NULL);
    if (path == NULL) return;

    if (link[0] == '/') dst = strdup(link);
    else if (asprintf(&dst, "/etc/%s", link) < 0) die("asprintf");
    if (dst == NULL) die("strdup");
    if (bind_count == MAX_BINDS) fail("too many paths (max %d)", MAX_BINDS);

    binds[bind_count].path = path;
    binds[bind_count].dst = dst;
    binds[bind_count].read_only = 1;
    bind_count++;
    resolv_path = dst;
}

static int parse_number(const char *text, int lo, int hi, const char *what)
{
    char *end;
    long value;

    errno = 0;
    value = strtol(text, &end, 10);
    if (*text == '\0' || *end != '\0' || value < lo || value > hi) fail("bad %s: %s", what, text);
    return value;
}

static void parse_address(char *text, struct rule *r)
{
    char *slash;
    int max;

    if (strcmp(text, "all") == 0) return;
    slash = strchr(text, '/');
    if (slash != NULL) *slash = '\0';
    if (inet_pton(AF_INET, text, r->addr) == 1) {
        r->family = AF_INET;
        max = 32;
    } else if (inet_pton(AF_INET6, text, r->addr) == 1) {
        r->family = AF_INET6;
        max = 128;
    } else {
        fail("bad address: %s", text);
    }
    r->prefix = max;
    if (slash != NULL) r->prefix = parse_number(slash + 1, 0, max, "prefix");
}

static void parse_ports(char *text, struct rule *r)
{
    char *dash = strchr(text, '-');

    if (dash == NULL) {
        r->port_lo = parse_number(text, 0, 65535, "port");
        r->port_hi = r->port_lo;
        return;
    }
    *dash = '\0';
    r->port_lo = parse_number(text, 0, 65535, "port");
    r->port_hi = parse_number(dash + 1, 0, 65535, "port");
    if (r->port_lo > r->port_hi) fail("bad port range: %s-%s", text, dash + 1);
}

/* A host name: letters, digits, - and _ in dot-separated labels, with
 * an optional *. in front for the name and everything below it. */
static void parse_name(const char *text, struct rule *r)
{
    const char *p = text;
    size_t label = 0;
    size_t i;
    char c;

    if (strncmp(p, "*.", 2) == 0) {
        r->wildcard = 1;
        p += 2;
    }
    if (*p == '\0' || strlen(p) > MAX_NAME) fail("bad name: %s", text);
    for (i = 0; p[i] != '\0'; i++) {
        c = p[i];
        if (c == '.') {
            if (label == 0) fail("bad name: %s", text);
            label = 0;
            continue;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) fail("bad name: %s", text);
        label++;
    }
    if (label == 0) fail("bad name: %s", text);
    r->name = strdup(p);
    if (r->name == NULL) die("strdup");
    for (i = 0; r->name[i] != '\0'; i++) {
        if (r->name[i] >= 'A' && r->name[i] <= 'Z') r->name[i] += 'a' - 'A';
    }
}

/* Whether the address part of a rule is a name: not an address, which
 * has only digits, dots and a prefix, and not the word all. */
static int looks_like_name(const char *text)
{
    if (strcmp(text, "all") == 0) return 0;
    return strspn(text, "0123456789./") != strlen(text);
}

/* -1 when the layer is full. */
static int append_rule(struct layer *l, const struct rule *r)
{
    if (l->rule_count == MAX_RULES) return -1;
    l->rules[l->rule_count] = *r;
    l->rule_count++;
    return 0;
}

/* A name rule can only work if the command can look names up, so the
 * first one lets port 53 through to the nameservers in /etc/resolv.conf
 * (the same file the sandbox sees), and nowhere else. -1 when the
 * layer has no room for them. */
static int nameserver_rules(struct layer *l)
{
    char text[INET6_ADDRSTRLEN];
    struct rule r;
    int i;

    read_nameservers();
    for (i = 0; i < nameserver_count; i++) {
        memset(&r, 0, sizeof(r));
        r.family = nameservers[i].family;
        memcpy(r.addr, nameservers[i].addr, 16);
        r.prefix = r.family == AF_INET ? 32 : 128;
        r.allow = 1;
        r.implicit = 1;
        r.port_lo = 53;
        r.port_hi = 53;
        inet_ntop(r.family, r.addr, text, sizeof(text));
        if (asprintf(&r.text, "nameserver %s", text) < 0) return -1;
        if (append_rule(l, &r) < 0) {
            free(r.text);
            return -1;
        }
    }
    return 0;
}

/* RULE = [src:][ADDR[/PREFIX] | NAME][:PORT[-PORT]] | all
 * An IPv6 address followed by a port needs brackets: [::1]:53.
 * A bare number or range is a port: 443, 8000-9000, src:5000-5100.
 * A name stands for the addresses it resolves to; *.NAME covers the
 * names below it too. */
static void add_rule(const char *arg, int allow)
{
    char text[256];
    char *p;
    char *addr = NULL;
    char *ports = NULL;
    char *end;
    int maybe_name = 0;
    struct rule r;

    memset(&r, 0, sizeof(r));
    r.allow = allow;
    r.port_hi = 65535;
    r.text = strdup(arg);
    if (r.text == NULL) die("strdup");

    snprintf(text, sizeof(text), "%s", arg);
    p = text;
    if (strncmp(p, "src:", 4) == 0) {
        r.src = 1;
        p += 4;
    }

    if (*p == '[') {
        addr = p + 1;
        end = strchr(addr, ']');
        if (end == NULL) fail("bad rule: %s", arg);
        *end = '\0';
        ports = end + 1;
        if (*ports == ':') ports++;
    } else if (strspn(p, "0123456789-") == strlen(p)) {
        ports = p;
    } else if (strchr(p, ':') != NULL && strchr(p, ':') != strrchr(p, ':')) {
        addr = p;
    } else {
        addr = p;
        maybe_name = 1;
        end = strchr(p, ':');
        if (end != NULL) {
            *end = '\0';
            ports = end + 1;
        }
    }

    if (addr != NULL && *addr != '\0' && maybe_name && looks_like_name(addr)) {
        if (r.src) fail("bad rule: %s (src: rules take addresses, not names)", arg);
        parse_name(addr, &r);
        if (!has_name_rules(own) && nameserver_rules(own) < 0) fail("too many rules (max %d)", MAX_RULES);
    } else if (addr != NULL && *addr != '\0') {
        parse_address(addr, &r);
    }
    if (ports != NULL && *ports != '\0') parse_ports(ports, &r);
    if ((addr == NULL || *addr == '\0') && (ports == NULL || *ports == '\0')) fail("bad rule: %s", arg);
    if (append_rule(own, &r) < 0) fail("too many rules (max %d)", MAX_RULES);
}

/* --env NAME passes the host's value through, --env NAME=VALUE sets one. */
static void add_env(const char *arg)
{
    const char *value;
    char *entry;

    if (extra_env_count == MAX_ENV) fail("too many --env entries (max %d)", MAX_ENV);
    if (strchr(arg, '=') != NULL) {
        entry = strdup(arg);
        if (entry == NULL) die("strdup");
    } else {
        value = getenv(arg);
        if (value == NULL) return;
        if (asprintf(&entry, "%s=%s", arg, value) < 0) die("asprintf");
    }
    extra_env[extra_env_count] = entry;
    extra_env_count++;
}

/* --net none after --allow/--block rules or --learn drops them: a later
 * flag wins, and without the host's network there is nothing to see. */
static void set_net(const char *arg)
{
    if (strcmp(arg, "none") == 0) {
        host_network = 0;
        own->learn_mode = 0;
        own->rule_count = 0;
        return;
    }
    if (strcmp(arg, "host") == 0) {
        host_network = 1;
        return;
    }
    fail("--net: expected none or host, got %s", arg);
}

/* --learn net: the host's network with nothing blocked, logging what is
 * reached. It replaces rules written before it. */
static void set_learn(const char *arg)
{
    if (strcmp(arg, "net") != 0) fail("--learn: expected net, got %s", arg);
    host_network = 1;
    own->learn_mode = 1;
    own->rule_count = 0;
}

/* --identity none|host: see the note at `anonymous`. */
static void set_identity(const char *arg)
{
    if (strcmp(arg, "none") == 0) {
        anonymous = 1;
        return;
    }
    if (strcmp(arg, "host") == 0) {
        anonymous = 0;
        return;
    }
    fail("--identity: expected none or host, got %s", arg);
}

/* Init wipes sand's arguments, which is where the command's words are:
 * give the command a copy of its own. */
static void copy_command(void)
{
    char **copy;
    int count = 0;
    int i;

    if (command == NULL) return;
    while (command[count] != NULL) count++;
    copy = calloc(count + 1, sizeof(*copy));
    if (copy == NULL) die("calloc");
    for (i = 0; i < count; i++) {
        copy[i] = strdup(command[i]);
        if (copy[i] == NULL) die("strdup");
    }
    command = copy;
}

/* Profiles are files of flags under $XDG_CONFIG_HOME/sand, by default
 * ~/.config/sand. One flag per line, the same words as on the command
 * line with or without the dashes; `profile NAME` includes another
 * file. The profile named `default` is loaded first when it exists. */
#define MAX_PROFILE_DEPTH 8

static int profile_depth = 0;

static int apply_flag(const char *name, const char *value);

static char *profile_path(const char *name)
{
    const char *base;
    const char *home;
    char *path;

    if (name[0] == '\0' || strchr(name, '/') != NULL) fail("profile: expected a plain name, got %s", name);
    base = getenv("XDG_CONFIG_HOME");
    if (base != NULL && base[0] != '\0') {
        if (asprintf(&path, "%s/sand/%s", base, name) < 0) die("asprintf");
        return path;
    }
    home = getenv("HOME");
    if (home == NULL) fail("profile %s: HOME is not set", name);
    if (asprintf(&path, "%s/.config/sand/%s", home, name) < 0) die("asprintf");
    return path;
}

static void load_profile(const char *name, int required)
{
    char *path;
    FILE *file;
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    int lineno = 0;
    char *flag;
    char *value;

    if (profile_depth == MAX_PROFILE_DEPTH) fail("profile %s: nested too deep (a loop?)", name);
    path = profile_path(name);
    file = fopen(path, "r");
    if (file == NULL) {
        if (!required && errno == ENOENT) {
            free(path);
            return;
        }
        die("profile %s", path);
    }
    profile_depth++;
    while ((len = getline(&line, &cap, file)) >= 0) {
        lineno++;
        while (len > 0 && strchr(" \t\r\n", line[len - 1]) != NULL) {
            len--;
            line[len] = '\0';
        }
        flag = line + strspn(line, " \t");
        if (*flag == '\0' || *flag == '#') continue;
        if (strncmp(flag, "--", 2) == 0) flag += 2;
        value = flag + strcspn(flag, " \t");
        if (*value != '\0') {
            *value = '\0';
            value++;
            value += strspn(value, " \t");
        }
        if (*value == '\0') fail("%s:%d: %s needs a value", path, lineno, flag);
        if (!apply_flag(flag, value)) fail("%s:%d: unknown flag %s", path, lineno, flag);
    }
    if (ferror(file)) die("profile %s", path);
    profile_depth--;
    free(line);
    free(path);
    fclose(file);
}

/* One flag, named without the dashes, from the command line or from a
 * profile. Returns 0 for a flag it does not know. */
static int apply_flag(const char *name, const char *value)
{
    if (strcmp(name, "ro") == 0) {
        add_path(value, 1, 0);
        return 1;
    }
    if (strcmp(name, "rw") == 0) {
        add_path(value, 0, 0);
        return 1;
    }
    if (strcmp(name, "hide") == 0) {
        add_path(value, 1, 1);
        return 1;
    }
    if (strcmp(name, "env") == 0) {
        add_env(value);
        return 1;
    }
    if (strcmp(name, "net") == 0) {
        set_net(value);
        return 1;
    }
    if (strcmp(name, "learn") == 0) {
        set_learn(value);
        return 1;
    }
    if (strcmp(name, "identity") == 0) {
        set_identity(value);
        return 1;
    }
    if (strcmp(name, "allow") == 0) {
        add_rule(value, 1);
        return 1;
    }
    if (strcmp(name, "block") == 0) {
        add_rule(value, 0);
        return 1;
    }
    if (strcmp(name, "profile") == 0) {
        load_profile(value, 1);
        return 1;
    }
    return 0;
}

static void usage(void)
{
    fprintf(stderr, "usage: sand [-p NAME | --ro PATH | --rw PATH | --hide PATH | --env NAME[=VALUE] | --net none|host | --learn net | --allow RULE | --block RULE | --identity none|host]... [COMMAND [ARG]...]\n");
    fprintf(stderr, "  -p, --profile NAME load the flags in ~/.config/sand/NAME\n");
    fprintf(stderr, "  --ro PATH          also make PATH visible, read-only\n");
    fprintf(stderr, "  --rw PATH          also make PATH visible, writable\n");
    fprintf(stderr, "  --hide PATH        make a visible PATH appear empty\n");
    fprintf(stderr, "  --env NAME         pass the host's NAME through to the command\n");
    fprintf(stderr, "  --env NAME=VALUE   set NAME for the command\n");
    fprintf(stderr, "  --net none|host    no network (default), or the host's\n");
    fprintf(stderr, "  --allow RULE       with --net host: allow matching traffic\n");
    fprintf(stderr, "  --block RULE       with --net host: block matching traffic\n");
    fprintf(stderr, "  --learn net        the host's network, nothing blocked, every destination and lookup logged\n");
    fprintf(stderr, "  --identity none    a user called user on a machine called sand; host (default) keeps yours\n");
    fprintf(stderr, "  COMMAND [ARG]...   run COMMAND instead of $SHELL; -- before it if it starts with -\n");
    fprintf(stderr, "RULE = [src:][ADDR[/PREFIX]][:PORT[-PORT]] | all, e.g. :443, 10.0.0.0/8, [::1]:53, src:8080.\n");
    fprintf(stderr, "Flags may repeat; a later flag wins. Use --rw . for a writable cwd.\n");
    fprintf(stderr, "The profile ~/.config/sand/default, if present, is loaded first.\n");
    fprintf(stderr, "Blocked calls and what --learn sees are logged to $SAND_LOG or /tmp/sand.log.\n");
    exit(2);
}

/* Descriptors sand was started with, beyond the usual three, reach the
 * command: that is how a file or a pipe is handed to it on purpose
 * (sand cmd 3<file). A directory is a way around the whole sandbox,
 * every file below it and above it within reach of openat, and a
 * socket a line to whatever is at its other end; programs that start
 * others leak both without meaning to. Those are closed at exec, like
 * anything else that is not a file, a pipe or a terminal-like device. */
static void close_stray_descriptors(void)
{
    struct dirent *entry;
    struct stat st;
    DIR *dir = opendir("/proc/self/fd");
    int fd;

    if (dir == NULL) die("open /proc/self/fd");
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;
        fd = atoi(entry->d_name);
        if (fd < 3 || fd == dirfd(dir)) continue;
        if (fstat(fd, &st) < 0) continue;
        if (S_ISREG(st.st_mode) || S_ISFIFO(st.st_mode) || S_ISCHR(st.st_mode)) continue;
        if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) die("close descriptor %d at exec", fd);
    }
    closedir(dir);
}

int main(int argc, char **argv)
{
    char cwd[PATH_MAX];
    pid_t init;
    int status;
    int i;
    const char *name;

    close_stray_descriptors();
    if (getcwd(cwd, sizeof(cwd)) == NULL) die("getcwd");
    if (strcmp(cwd, "/") == 0) fail("refusing to sandbox the root directory");
    add_path(cwd, 1, 0);
    add_resolv_conf();
    sand_pid = getpid();
    clear_layer(own);
    own->used = 1;
    own->log_pid = sand_pid;
    own_argc = argc;
    own_argv = argv;

    load_profile("default", 0);

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            if (i + 1 == argc) usage();
            command = argv + i + 1;
            break;
        }
        if (argv[i][0] != '-') {
            command = argv + i;
            break;
        }
        if (strcmp(argv[i], "-p") == 0) {
            name = "profile";
        } else if (strncmp(argv[i], "--", 2) == 0) {
            name = argv[i] + 2;
        } else {
            usage();
        }
        if (i + 1 == argc) usage();
        if (!apply_flag(name, argv[i + 1])) usage();
        i++;
    }

    if (own->rule_count > 0 && !host_network) fail("--allow and --block need --net host");
    if (own->rule_count > 0 && own->learn_mode) fail("--allow and --block do not apply with --learn, which allows everything and logs it");
    if (filtered()) open_log();
    if (anonymous) copy_command();
    /* Read before the namespaces are entered, also for the rules a
     * sandbox inside may hand in. */
    if (filtered()) read_nameservers();

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) die("no_new_privs");
    find_host_command(cwd);
    find_terminal();
    if (tty_fd >= 0) {
        if (pipe2(stop_pipe, O_CLOEXEC) < 0) die("pipe");
    }
    enter_namespaces();

    /* unshare(CLONE_NEWPID) only applies to children: fork to get pid 1. */
    init = fork();
    if (init < 0) die("fork");
    if (init == 0) exit(run_init(cwd));

    forward_to = init;
    install_signal_handlers();

    if (tty_fd >= 0) close(stop_pipe[1]);
    status = wait_for_init(init);
    if (foreground) give_terminal(tty_pgrp);
    return exit_status(status);
}
