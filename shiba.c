// shiba: watch IMAP mailboxes and run mbsync when they change.
#include "core.c"
#include "config.c"
#include "pass.c"
#include "imap.c"
#include "imapcon.c"
#include "watch.c"

//////////////

static const Str VERSION = SC(
	"shiba v0.0.1\n"
	"Watch IMAP mailboxes and run mbsync when they change.\n"
	"License: GPLv3+ <https://gnu.org/licenses/gpl.html>\n"
);

static const Str USAGE = SC(
	"usage: shiba [OPTIONS] TARGET\n"
	"\n"
	"Options:\n"
	"  -C, --config PATH    configuration file path\n"
	"  -L, --lock-dir DIR   lock directory; overrides config `lock_dir`\n"
	"                       (default ${TMPDIR:-/tmp}/shiba if neither is set)\n"
	"      --log-lvl LVL    comma separated log levels: fatal, error, warn, info, debug, color, all\n"
	"  -h, --help           print this message and exit\n"
	"  -v, --version        print version and exit\n"
);

// log_fatal always exits 1; a usage error must exit 2. It is an [ERROR] message
// like any other, so `--log-lvl -error` may silence it: the status still says
// what happened, and overriding the level the user asked for is not our call.
static int
cli_error(Out *eout, Str *sv, Size n)
{
	log_(eout, LOG_ERROR, sv, n);
	return 2;
}
#define cli_error(O, ...) cli_error((O), (Str []){  __VA_ARGS__ }, ARRLEN((Str []){ __VA_ARGS__ }))

// Apply a comma separated list of log levels. Returns the exit status.
static int
log_lvl_apply(Out *eout, Str list)
{
	do {
		StrPair res = str_tokenize(list, S(","));
		Str name = res.head;
		list = res.tail;

		LogLVL bit = 0;
		bool negate = str_match(name, S("-"), STR_MATCH_PREFIX);
		name = str_shave_head(name, negate);
		if (name.len == 0) {
			return cli_error(eout, S("log lvl cannot be empty"));
		}
		for (int i = 0; i < ARRLEN(LOG_MAP); ++i) {
			if (str_nocase_eq(name, LOG_MAP[i].name)) {
				bit = LOG_MAP[i].lvl;
				break;
			}
		}
		if (bit == 0) {
			return cli_error(eout, S("unknown log lvl: "), name);
		}
		if (negate) {
			eout->lvl &= ~bit;
		} else {
			eout->lvl |= bit;
		}
	} while (list.len > 0);
	return 0;
}

// The config file: `-C`, else $XDG_CONFIG_HOME/shiba/shiba.conf, else
// $HOME/.config/shiba/shiba.conf. A relative $XDG_CONFIG_HOME is an error
// unless `-C` supplies the path. `ok` is false when no path is available.
typedef struct {
	Str  path;
	Str  err;
	bool ok;
} CfgPath;
static CfgPath
cfg_path(AppCtx *ctx, Str cli)
{
	CfgPath ret = {0};
	if (cli.len > 0) {
		ret.path = cli; // as given, relative to the working directory
		ret.ok = true;
		return ret;
	}
	Str xdg = ctx->env.XDG_CONFIG_HOME;
	if (xdg.len > 0) {
		if (!str_match(xdg, S("/"), STR_MATCH_PREFIX)) {
			ret.err = S("$XDG_CONFIG_HOME must be absolute");
			return ret;
		}
		Str dir = str_cat(&ctx->mem, xdg, S("/shiba"));
		ret.path = str_cat(&ctx->mem, dir, S("/shiba.conf"));
		ret.ok = true;
		return ret;
	}
	Str home = ctx->env.HOME;
	if (home.len > 0) {
		Str dir = str_cat(&ctx->mem, home, S("/.config/shiba"));
		ret.path = str_cat(&ctx->mem, dir, S("/shiba.conf"));
		ret.ok = true;
		return ret;
	}
	return ret;
}

// The lock directory: `--lock-dir`, else the config's `lock_dir`, else
// ${TMPDIR:-/tmp}/shiba. A relative or empty $TMPDIR is ignored.
static HomeExpand
lock_dir_resolve(Arena *a, AppCtx *ctx, Str cli, Str cfg)
{
	if (cli.len > 0) {
		return home_expand(a, ctx, cli);
	}
	if (cfg.s != NULL) {
		return home_expand(a, ctx, cfg);
	}
	Str tmp = ctx->env.TMPDIR;
	if (!str_match(tmp, S("/"), STR_MATCH_PREFIX)) {
		return (HomeExpand){ .path = S("/tmp/shiba"), .ok = true };
	}
	return (HomeExpand){ .path = str_cat(a, tmp, S("/shiba")), .ok = true };
}

// `<dir>/<str_hash(channel) as 16 uppercase hex digits>.lock`
static Str
lock_path(Arena *a, Str dir, Str channel)
{
	static const u8 hex[] = "0123456789ABCDEF";
	u64 h = str_hash(channel);
	Str num = { arena_array(a, u8, 16), 16 };
	for (Size i = 0; i < 16; ++i) {
		num.s[15 - i] = hex[h & 0xf];
		h >>= 4;
	}
	Str file = str_cat(a, num, S(".lock"));
	Str head = str_cat(a, dir, S("/"));
	return str_cat(a, head, file);
}

// The resolved target at --log-lvl=debug: what someone running shiba as a
// service needs to see. The password source is logged as the kind it is, never
// the file path or the command text, so no credential material can reach a log.
static void
log_target(Out *eout, Target *t)
{
	u8 ms[24]; // one number per log call: str_from_i64 fills it in place
	log(eout, LOG_DEBUG, S("host: `"), t->host, S("`"));
	log(eout, LOG_DEBUG, S("user: `"), t->user, S("`"));
	log(eout, LOG_DEBUG, S("port: "), str_from_i64(ms, SIZEOF(ms), t->port));
	log(eout, LOG_DEBUG, S("password: "), t->password_file.s ? S("file") : S("command"));
	log(eout, LOG_DEBUG, S("mbsync channel: `"), t->mbsync_channel, S("`"));
	if (t->mbsync_config.s != NULL) { // unset means mbsync's own default
		log(eout, LOG_DEBUG, S("mbsync config: `"), t->mbsync_config, S("`"));
	}
	log(eout, LOG_DEBUG, S("maildir: `"), t->maildir, S("`"));
	for (Size i = 0; i < t->nidle; ++i) {
		log(eout, LOG_DEBUG, S("idle: `"), t->idle[i], S("`"));
	}
	log(eout, LOG_DEBUG, S("safety_net_interval: "),
		str_from_i64(ms, SIZEOF(ms), t->safety_net_ms), S("ms"));
	log(eout, LOG_DEBUG, S("debounce: "),
		str_from_i64(ms, SIZEOF(ms), t->debounce_ms), S("ms"));
	log(eout, LOG_DEBUG, S("debounce_max: "),
		str_from_i64(ms, SIZEOF(ms), t->debounce_max_ms), S("ms"));
	log(eout, LOG_DEBUG, S("cooldown: "),
		str_from_i64(ms, SIZEOF(ms), t->cooldown_ms), S("ms"));
	log(eout, LOG_DEBUG, S("mbsync_timeout: "),
		str_from_i64(ms, SIZEOF(ms), t->mbsync_timeout_ms), S("ms"));
	log(eout, LOG_DEBUG, S("retry_backoff: "),
		str_from_i64(ms, SIZEOF(ms), t->retry_backoff_ms), S("ms"));
}

//////////////////// Event loop

typedef struct { OsCmd sync; } Cmds;

// One fixed slot per configured mailbox. `active` owns the fd and the nopen
// count; an inactive slot may still owe a retry.
typedef struct {
	ImapCon con;
	Str ca_file;
	bool active, up;
	bool retry_armed, goodbye;
	bool stable_armed;
	i64 retry_ms, backoff_ms, stable_ms;
} Conn;

// A deadline, not a duration: the absolute os_now_ms value it is due at, so it
// cannot be mistaken for a delay. A saturating add keeps the arithmetic clear.
typedef struct { bool armed; i64 due_ms; } Timer;

enum {
	// The goodbye after a termination signal: fixed, not a config key. When it
	// runs out everything is force-closed.
	GRACE_MS = 30 * 1000,
	// How long a connection must stay past LOGIN before its backoff resets.
	CONN_STABLE_MS = 60 * 1000,
	// How long a child gets to die from SIGTERM before SIGKILL.
	KILL_GRACE_MS = 4 * 1000,
	// The timers the loop scans. The connections add their own slots (one
	// renewal and one read deadline each) when they land.
	TIMER_GRACE = 0, TIMER_SAFETY = 1, TIMER_CHILD = 2, TIMER_KILL = 3,
	TIMER_QUIET = 4, TIMER_DEBOUNCE_MAX = 5, TIMER_COOLDOWN = 6,
	TIMER_RETRY = 7, TIMER_SAFETY_NET = 8,
	N_TIMERS = 9,
};

// What the loop owns. No registry, no callbacks, no userdata: one struct and a
// fixed dispatch order over the components that exist.
typedef struct {
	Out  *eout;
	int   sigfd;   // the self-pipe's read end
	Watch *watch;  // the local watcher and its fixed table
	Target *tgt;   // borrowed connection settings
	Str   pass;    // borrowed, one locked page shared by every connection
	Conn *cons; Size ncons; // one per configured mailbox, fixed for the loop
	OsConnTls **tls; // one carved TLS slot per configured mailbox
	Cmds  cmds;
	bool  dirty;   // local changes waiting for the trigger layer
	bool  pending;  // a sync run is owed
	bool  safety;  // the safety net is due: retry_backoff must not hold it
	bool  debouncing; // a quiet deadline is running
	Size  failures; // consecutive failed runs
	i64   debounce_ms, debounce_max_ms, cooldown_ms;
	i64   backoff_ms, backoff_base_ms, safety_net_ms;
	i64   safety_ms;
	Size  nopen;   // components that must be told goodbye before the loop ends
	OsPid child_pid;  // 0 when no child is running
	i64   child_start_ms;
	i64   child_timeout_ms;
	bool  force;   // the grace period ran out, or a second signal arrived
	bool  stop;
	int   signo;   // the first termination signal
	int   status;  // 128 + signo
	Timer timers[N_TIMERS];
} Daemon;

// the signal pipe, the watcher, then one slot per configured mailbox
enum { POLL_SIG = 0, POLL_WATCH = 1, POLL_CON = 2 };

static void
timer_arm(Timer *t, i64 now, i64 ms)
{
	t->armed  = true;
	t->due_ms = (now > INT64_MAX - ms) ? INT64_MAX : now + ms;
}

// The milliseconds until the nearest armed deadline, -1 when none is armed,
// which `os_poll` reads as "wait until something happens".
static i64
timer_next_ms(Timer *ts, Size n, i64 now)
{
	i64 next = -1;
	for (Size i = 0; i < n; ++i) {
		if (!ts[i].armed) {
			continue;
		}
		i64 ms = (ts[i].due_ms > now) ? ts[i].due_ms - now : 0;
		if (next < 0 || ms < next) {
			next = ms;
		}
	}
	return next;
}

// A transient connection failure doubles its own delay, capped by the safety
// net. Nothing here touches the sync child's backoff.
static void
daemon_conn_retry(Daemon *d, Conn *c, i64 now)
{
	i64 cap = d->safety_net_ms;
	i64 delay = MIN(c->backoff_ms, cap);
	c->retry_armed = true;
	c->retry_ms = (now > INT64_MAX - delay) ? INT64_MAX : now + delay;
	if (c->backoff_ms > cap / 2) {
		c->backoff_ms = cap;
	} else {
		c->backoff_ms *= 2;
	}
	if (c->backoff_ms > cap) {
		c->backoff_ms = cap;
	}
}

static void
daemon_conn_release(Daemon *d, Conn *c)
{
	if (!c->active) {
		return;
	}
	imap_con_stop(&c->con);
	c->active = false;
	c->goodbye = false;
	ASSERT(d->nopen > 0);
	--d->nopen;
}

// Harvest observed changes and terminal states. A reconnect is not itself a
// change: only facts the session saw can reach the channel's dirty flag.
static void
daemon_conn_harvest(Daemon *d, Size i, i64 now)
{
	Conn *c = &d->cons[i];
	if (!c->active) {
		return;
	}
	if (c->con.dirty) {
		c->con.dirty = false;
		d->dirty = true;
	}
	ImapConState st = c->con.state;
	if (!c->stable_armed && (st == IMAP_CON_IDLE_SENT || st == IMAP_CON_IDLE)) {
		c->stable_armed = true;
		c->stable_ms = (now > INT64_MAX - CONN_STABLE_MS)
			? INT64_MAX : now + CONN_STABLE_MS;
	}
	if (c->stable_armed && now >= c->stable_ms) {
		c->stable_armed = false;
		c->backoff_ms = d->tgt->retry_backoff_ms;
	}
	if (!c->up && st == IMAP_CON_IDLE) {
		c->up = true;
		log(d->eout, LOG_INFO, S("IMAP `"), c->con.mailbox,
			S("`: connected"));
	}
	if (st == IMAP_CON_FAILED || st == IMAP_CON_NO_IDLE) {
		bool permanent = c->con.permanent || st == IMAP_CON_NO_IDLE;
		daemon_conn_release(d, c);
		if (!permanent && !d->stop) {
			daemon_conn_retry(d, c, now);
		}
		return;
	}
	if (d->stop && c->goodbye && st != IMAP_CON_DONE_SENT) {
		daemon_conn_release(d, c);
	}
}

static void
daemon_conn_start(Daemon *d, Arena scratch, Size i, i64 now)
{
	Conn *c = &d->cons[i];
	Target *t = d->tgt;
	ASSERT(!c->active && !d->stop);
	c->retry_armed = false;
	c->goodbye = false;
	c->stable_armed = false;
	c->up = false;
	OsConn conn = {0};
	if (!os_conn_connect(&conn, t->host, t->port, scratch, d->tls[i])) {
		Str why = os_conn_err(&conn);
		log(d->eout, LOG_WARN, S("IMAP `"), t->idle[i], S("`: "),
			why.len > 0 ? why : S("cannot connect"));
		os_conn_close(&conn);
		daemon_conn_retry(d, c, now);
		return;
	}
	imap_con_start(&c->con, conn, t->user, d->pass, t->idle[i], d->eout, now);
	c->active = true;
	++d->nopen;
}

static void
daemon_conns_retry(Daemon *d, Arena scratch, i64 now)
{
	if (d->stop) {
		return;
	}
	for (Size i = 0; i < d->ncons; ++i) {
		Conn *c = &d->cons[i];
		if (!c->active && c->retry_armed && now >= c->retry_ms) {
			daemon_conn_start(d, scratch, i, now);
		}
	}
}

static void
daemon_conns_tick(Daemon *d, i64 now)
{
	for (Size i = 0; i < d->ncons; ++i) {
		Conn *c = &d->cons[i];
		if (c->active) {
			imap_con_tick(&c->con, now);
			daemon_conn_harvest(d, i, now);
		}
	}
}

// On the first signal, an idling connection sends DONE and stays counted until
// its completion. Everything else is released now; force releases the rest.
static void
daemon_conns_stop(Daemon *d, i64 now)
{
	if (!d->stop) {
		return;
	}
	for (Size i = 0; i < d->ncons; ++i) {
		Conn *c = &d->cons[i];
		if (!c->active) {
			c->retry_armed = false;
			continue;
		}
		if (d->force) {
			daemon_conn_release(d, c);
			continue;
		}
		if (c->goodbye) {
			continue;
		}
		if (c->con.state == IMAP_CON_IDLE) {
			c->goodbye = true;
			imap_con_leave_idle(&c->con, now);
			daemon_conn_harvest(d, i, now);
		} else {
			daemon_conn_release(d, c);
		}
	}
}

static void
daemon_conns_ready(Daemon *d, OsPoll *set, i64 now)
{
	for (Size i = 0; i < d->ncons; ++i) {
		Conn *c = &d->cons[i];
		if (set[POLL_CON + i].rev && c->active) {
			imap_con_ready(&c->con, now);
			daemon_conn_harvest(d, i, now);
		}
	}
}

// Connections add their own deadlines and retry times to the loop's wait.
static i64
daemon_conns_next_ms(Daemon *d, i64 now)
{
	i64 next = -1;
	for (Size i = 0; i < d->ncons; ++i) {
		Conn *c = &d->cons[i];
		i64 ms;
		if (c->active) {
			ms = imap_con_next_ms(&c->con, now);
		} else if (c->retry_armed) {
			ms = (c->retry_ms > now) ? c->retry_ms - now : 0;
		} else {
			continue;
		}
		if (ms >= 0 && (next < 0 || ms < next)) {
			next = ms;
		}
	}
	return next;
}

// Consecutive failures wait longer, up to the safety-net interval. A success
// resets both the count and the delay in daemon_child_done.
static void
daemon_fail(Daemon *d, i64 now)
{
	i64 ms = d->backoff_ms;
	if (d->failures == 0) {
		ms = d->backoff_base_ms;
	} else if (ms > d->safety_net_ms / 2) {
		ms = d->safety_net_ms;
	} else {
		ms *= 2;
	}
	if (ms > d->safety_net_ms) {
		ms = d->safety_net_ms;
	}
	d->backoff_ms = ms;
	++d->failures;
	timer_arm(&d->timers[TIMER_RETRY], now, ms);
}

// Consume one dirty event and turn it into a pending run. A run already owed
// waits out its backoff or cooldown; otherwise the quiet deadline restarts and
// the max deadline is armed only for the first event of a burst.
static void
daemon_pending(Daemon *d, i64 now)
{
	if (!d->dirty) {
		return;
	}
	d->dirty = false;
	if (d->stop) {
		return;
	}
	d->pending = true;
	if (d->child_pid || d->timers[TIMER_COOLDOWN].armed ||
	    (!d->safety && d->timers[TIMER_RETRY].armed)) {
		return;
	}
	if (!d->debouncing) {
		timer_arm(&d->timers[TIMER_DEBOUNCE_MAX], now, d->debounce_max_ms);
		d->debouncing = true;
	}
	timer_arm(&d->timers[TIMER_QUIET], now, d->debounce_ms);
}

static void
daemon_child_begin(Daemon *d, i64 now)
{
	if (d->stop || d->child_pid || !d->pending) {
		return;
	}
	Timer *ts = d->timers;
	if (ts[TIMER_QUIET].armed || ts[TIMER_DEBOUNCE_MAX].armed ||
	    ts[TIMER_COOLDOWN].armed || (!d->safety && ts[TIMER_RETRY].armed)) {
		return;
	}
	d->pending = false;
	if (d->safety) {
		ts[TIMER_RETRY].armed = false;
	}
	d->safety = false;
	ts[TIMER_QUIET].armed = false;
	ts[TIMER_DEBOUNCE_MAX].armed = false;
	d->debouncing = false;
	OsSpawn spawned = os_spawn(d->cmds.sync);
	OsPid pid = spawned.pid;
	if (pid < 0) {
		Str ch = d->tgt->mbsync_channel;
		log(d->eout, LOG_ERROR, S("sync child: cannot start `"), ch, S("`"));
		d->pending = true;
		daemon_fail(d, now);
		return;
	}
	Str ch = d->tgt->mbsync_channel;
	log(d->eout, LOG_INFO, S("sync child: starting `"), ch, S("`"));
	d->child_pid = pid;
	d->child_start_ms = now;
	++d->nopen;
	timer_arm(&ts[TIMER_CHILD], now, d->child_timeout_ms);
}

static bool
daemon_child_done(Daemon *d, i64 now, Str cause)
{
	u8 num[24], dur[24];
	int raw = 0;
	if (!os_wait(d->child_pid, &raw)) {
		return false;
	}
	int status = os_status_code(raw);
	i64 ms = (now > d->child_start_ms) ? now - d->child_start_ms : 0;
	log(d->eout, (status == 0) ? LOG_INFO : LOG_WARN,
		S("sync child: "), cause, S(" with status "),
		str_from_i64(num, SIZEOF(num), status), S(" after "),
		str_from_i64(dur, SIZEOF(dur), ms), S("ms"));
	d->timers[TIMER_CHILD].armed = false;
	d->timers[TIMER_KILL].armed = false;
	d->child_pid = 0;
	--d->nopen;
	if (status != 0) {
		d->pending = true;
		daemon_fail(d, now);
		return true;
	}
	d->failures = 0;
	d->backoff_ms = d->backoff_base_ms;
	if (d->dirty || d->pending) {
		d->dirty = false;
		d->pending = true;
	}
	timer_arm(&d->timers[TIMER_COOLDOWN], now, d->cooldown_ms);
	return true;
}

static void
daemon_signal(Daemon *d, i64 now, int signo)
{
	if (d->stop) { // a second signal skips the rest of the goodbye
		d->force = true;
		return;
	}
	u8 num[24];
	d->stop   = true;
	d->signo  = signo;
	d->status = 128 + signo;
	timer_arm(&d->timers[TIMER_GRACE], now, GRACE_MS);
	log(d->eout, LOG_INFO, S("signal "), str_from_i64(num, SIZEOF(num), signo),
		S(": shutting down"));
	if (d->child_pid) {
		d->timers[TIMER_CHILD].armed = false;
		os_kill(d->child_pid, OS_SIG_TERM);
		timer_arm(&d->timers[TIMER_KILL], now, KILL_GRACE_MS);
	}
}

// Drain the self-pipe: one byte per event, a signal number or 0 for SIGCHLD.
static int
daemon_signals(Daemon *d, i64 now)
{
	u8 b;
	for (;;) {
		OsIo r = os_read(d->sigfd, &b, 1);
		if (r.err == OS_IO_AGAIN) {
			return 0;
		}
		if (r.err != OS_IO_OK) {
			// EOF cannot happen while this process lives, and reading it
			// forever would spin, so it is a failure either way
			log(d->eout, LOG_FATAL, S("the signal pipe is closed"));
			return 1;
		}
		if (b == 0) {
			(void)daemon_child_done(d, now, S("exited"));
		} else {
			daemon_signal(d, now, b);
		}
	}
}

static void
daemon_timers(Daemon *d, i64 now)
{
	Timer *g = &d->timers[TIMER_GRACE];
	if (g->armed && now >= g->due_ms) {
		g->armed = false;
		d->force = true;
		log(d->eout, LOG_WARN, S("stopping: grace period expired"));
	}
	Timer *s = &d->timers[TIMER_SAFETY];
	if (s->armed && now >= s->due_ms) {
		timer_arm(s, now, d->safety_ms); // retries are driven by the safety net
		if (d->watch) {
			watch_tick(d->watch);
		}
	}
	Timer *q = &d->timers[TIMER_QUIET];
	Timer *m = &d->timers[TIMER_DEBOUNCE_MAX];
	if ((q->armed && now >= q->due_ms) || (m->armed && now >= m->due_ms)) {
		q->armed = false;
		m->armed = false;
		d->debouncing = false;
	}
	Timer *cd = &d->timers[TIMER_COOLDOWN];
	if (cd->armed && now >= cd->due_ms) {
		cd->armed = false;
	}
	Timer *rt = &d->timers[TIMER_RETRY];
	if (rt->armed && now >= rt->due_ms) {
		rt->armed = false;
	}
	Timer *sn = &d->timers[TIMER_SAFETY_NET];
	if (sn->armed && now >= sn->due_ms) {
		timer_arm(sn, now, d->safety_net_ms);
		d->dirty = true;
		d->safety = true;
	}
	Timer *c = &d->timers[TIMER_CHILD];
	if (c->armed && now >= c->due_ms) {
		c->armed = false;
		log(d->eout, LOG_WARN, S("sync child: timed out"));
		os_kill(d->child_pid, OS_SIG_TERM);
		timer_arm(&d->timers[TIMER_KILL], now, KILL_GRACE_MS);
	}
	Timer *k = &d->timers[TIMER_KILL];
	if (k->armed && now >= k->due_ms) {
		k->armed = false;
		os_kill(d->child_pid, OS_SIG_KILL);
		if (!daemon_child_done(d, now, S("killed"))) {
			timer_arm(k, now, KILL_GRACE_MS);
		}
	}
}

static Size
daemon_pollset(Daemon *d, OsPoll *set)
{
	set[POLL_SIG] = (OsPoll){ .fd = d->sigfd, .ev = OS_READ };
	set[POLL_WATCH] = (OsPoll){ .fd = -1 };
	if (d->watch && d->watch->fd >= 0) {
		set[POLL_WATCH] = (OsPoll){ .fd = d->watch->fd, .ev = OS_READ };
	}
	ASSERT(d->ncons <= MAX_CONS);
	for (Size i = 0; i < d->ncons; ++i) {
		Conn *c = &d->cons[i];
		OsPoll *p = &set[POLL_CON + i];
		if (c->active) {
			imap_con_poll(&c->con, p);
		} else {
			*p = (OsPoll){ .fd = -1 };
		}
	}
	Size n = POLL_CON + d->ncons;
	ASSERT(n <= MAX_POLL);
	return n;
}

static int
daemon_loop(Daemon *d, Arena mem)
{
	OsPoll set[MAX_POLL];
	for (;;) {
		i64 now = os_now_ms();
		daemon_conns_retry(d, mem, now);
		Size n = daemon_pollset(d, set);
		i64 timeout = timer_next_ms(d->timers, N_TIMERS, now);
		i64 conn_ms = daemon_conns_next_ms(d, now);
		if (conn_ms >= 0 && (timeout < 0 || conn_ms < timeout)) {
			timeout = conn_ms;
		}
		int r = os_poll(set, n, timeout);
		if (r == OS_POLL_ERR) {
			log(d->eout, LOG_FATAL, S("poll failed"));
			return 1;
		}
		if (r == OS_POLL_INTR) {
			continue; // a signal: go round and look
		}
		now = os_now_ms(); // the wait may have been long
		// fixed order: signals first, so a shutdown is honored before more
		// work is started, then the timers, then the fds
		if (set[POLL_SIG].rev & OS_READ) {
			int st = daemon_signals(d, now);
			if (st) {
				return st;
			}
		}
		daemon_timers(d, now);
		daemon_conns_stop(d, now);
		daemon_conns_tick(d, now);
		// fixed order: signals first, then timers, then the ready fds
		if (set[POLL_WATCH].rev & OS_READ) {
			watch_drain(d->watch);
		}
		daemon_conns_ready(d, set, now);
		// fds can set dirty; handling it here stops the next poll from sleeping on it
		daemon_pending(d, now);
		daemon_child_begin(d, now);
		// the loop ends once a shutdown has been asked for and nothing is left
		// to tell goodbye, or the grace period has run out
		if (d->stop && (d->nopen == 0 || d->force)) {
			if (d->child_pid) {
				os_kill(d->child_pid, OS_SIG_KILL);
				int status = 0;
				(void)os_wait(d->child_pid, &status);
				d->child_pid = 0;
				d->dirty = false;
				--d->nopen;
			}
			break;
		}
	}
	return d->status;
}

static int
daemon_run(AppCtx *ctx, Out *eout, Str password, Target *t, Watch *watch, Cmds cmds)
{
	TlsSlots tls = os_tls_init(eout, t->ca_file, &ctx->mem, t->nidle);
	if (!tls.ok) {
		return 1;
	}
	int sigfd = os_signal_init();
	if (sigfd < 0) {
		log(eout, LOG_FATAL, S("cannot create the signal pipe"));
		return 1;
	}
	Daemon d = { .eout = eout, .sigfd = sigfd, .tls = tls.slots,
		.tgt = t, .pass = password, .safety_ms = t->safety_net_ms,
		.child_timeout_ms = t->mbsync_timeout_ms, .cmds = cmds,
		.debounce_ms = t->debounce_ms, .debounce_max_ms = t->debounce_max_ms,
		.cooldown_ms = t->cooldown_ms, .backoff_base_ms = t->retry_backoff_ms,
		.backoff_ms = t->retry_backoff_ms,
		.safety_net_ms = t->safety_net_ms };
	// the startup line: the only thing a supervisor or the end-to-end test sees
	log(eout, LOG_INFO, S("watching channel `"), t->mbsync_channel, S("`"));
	d.watch = watch;
	watch_init(watch, eout, t->maildir, &d.dirty);
	timer_arm(&d.timers[TIMER_SAFETY], os_now_ms(), d.safety_ms);
	timer_arm(&d.timers[TIMER_SAFETY_NET], os_now_ms(), d.safety_net_ms);
	watch_start(watch);
	ASSERT(t->nidle <= MAX_CONS);
	d.cons = arena_array(&ctx->mem, Conn, t->nidle);
	d.ncons = t->nidle;
	i64 now = os_now_ms();
	for (Size i = 0; i < d.ncons; ++i) {
		d.cons[i] = (Conn){ .backoff_ms = t->retry_backoff_ms,
			.ca_file = t->ca_file };
		daemon_conn_start(&d, ctx->mem, i, now);
	}
	int status = daemon_loop(&d, ctx->mem);
	watch_close(watch);
	os_close(d.sigfd);
	return status;
}

static int
shiba_run(AppCtx *ctx, Str *args, Size nargs)
{
	enum { EOUT_SIZE = 1 << 10, CMD_NONE, CMD_HELP, CMD_VERSION };
	Str confpath = {0}, lockdir = {0};
	int want = CMD_NONE;
	Out *eout = out_create(&ctx->mem, 2, EOUT_SIZE);
	Out *sout = out_create(&ctx->mem, 1, EOUT_SIZE);
	Watch *watch = arena_item(&ctx->mem, Watch);

	eout->lvl = LOG_FATAL | LOG_ERROR | LOG_WARN | LOG_INFO;
#ifdef DEBUG
	eout->lvl |= LOG_DEBUG;
#endif
	if (os_isatty(eout->fd) && ctx->env.NO_COLOR.len == 0) {
		eout->lvl |= LOG_COLOR;
	}

	// an unmatched flag is reported by the next opt_next call
	OptCtx o[1] = {{ .args = args, .nargs = nargs }};
	while (opt_next(o)) {
		Str arg;
		if (opt(o, 'C', S("config")) && opt_arg(o, &arg)) {
			if (arg.len == 0) {
				return cli_error(eout, S("config path cannot be empty"));
			}
			confpath = arg;
		} else if (opt(o, 'L', S("lock-dir")) && opt_arg(o, &arg)) {
			if (arg.len == 0) {
				return cli_error(eout, S("lock dir cannot be empty"));
			}
			lockdir = arg;
		} else if (opt(o, 0x0, S("log-lvl")) && opt_arg(o, &arg)) {
			int status = log_lvl_apply(eout, arg);
			if (status != 0) {
				return status;
			}
		} else if (opt(o, 'h', S("help"))) {
			want = CMD_HELP;
		} else if (opt(o, 'v', S("version"))) {
			want = CMD_VERSION;
		}
	}
	if (o->err) {
		return cli_error(eout, S("option `"), o->flag, S("`: "), OPT_ERR[o->err]);
	}
	// acted on after parsing, so that `--help=x` is an error instead of help
	if (want != CMD_NONE) {
		out_str(sout, (want == CMD_HELP) ? USAGE : VERSION);
		out_flush(sout);
		return sout->err ? 1 : 0;
	}
	if (o->nargs > 1) {
		return cli_error(eout, S("excess argument: "), o->args[1]);
	}
	if (o->nargs < 1 || o->args[0].len == 0) {
		log(eout, LOG_ERROR, S("missing target"));
		// keep the block plain; log_ would wrap it in color and an [ERROR] prefix
		out_str(eout, USAGE);
		out_flush(eout);
		return 2;
	}
	Str target = o->args[0];
	log(eout, LOG_DEBUG, S("target: `"), target, S("`"));
	if (ctx->secure_err.s != NULL) {
		log(eout, LOG_FATAL, S("password memory: "), ctx->secure_err);
		return 1;
	}

	if (confpath.s != NULL) {
		HomeExpand hc = home_expand(&ctx->mem, ctx, confpath);
		if (!hc.ok) {
			return cli_error(eout, S("cannot expand `"), hc.path,
				S("`: $HOME is unset or not absolute"));
		}
		confpath = hc.path;
	}
	CfgPath conf = cfg_path(ctx, confpath);
	if (!conf.ok) {
		return cli_error(eout, conf.err.len > 0 ? conf.err :
			S("cannot find the config file; set $XDG_CONFIG_HOME or $HOME, or pass -C"));
	}
	log(eout, LOG_INFO, S("config file: `"), conf.path, S("`"));

	OsFile file = os_read_file(&ctx->mem, conf.path);
	if (file.err != OS_FILE_OK) {
		return cli_error(eout, S("cannot read config `"), conf.path, S("`"));
	}
	CfgLoad cfg = cfg_load(&ctx->mem, eout, conf.path, file.text, target);
	if (!cfg.ok) {
		return 2; // the reason went out at LOG_ERROR, with its own line
	}
	HomeExpand hm = home_expand(&ctx->mem, ctx, cfg.tgt.maildir);
	if (!hm.ok) {
		return cli_error(eout, S("cannot expand `"), hm.path,
			S("`: $HOME is unset or not absolute"));
	}
	cfg.tgt.maildir = hm.path;
	if (cfg.tgt.mbsync_config.s != NULL) {
		hm = home_expand(&ctx->mem, ctx, cfg.tgt.mbsync_config);
		if (!hm.ok) {
			return cli_error(eout, S("cannot expand `"), hm.path,
				S("`: $HOME is unset or not absolute"));
		}
		cfg.tgt.mbsync_config = hm.path;
	}
	if (cfg.tgt.ca_file.s != NULL && cfg.tgt.ca_file.len > 0) {
		hm = home_expand(&ctx->mem, ctx, cfg.tgt.ca_file);
		if (!hm.ok) {
			return cli_error(eout, S("cannot expand `"), hm.path,
				S("`: $HOME is unset or not absolute"));
		}
		cfg.tgt.ca_file = hm.path;
	}
	// no connection or sync starts until the password is loaded; its Str stays
	// local here until the IMAP LOGIN step uses it
	PassLoad loaded = pass_load(ctx, eout, &cfg.tgt, ctx->secure);
	if (!loaded.ok) {
		return 1;
	}
	Str password = loaded.pass;
	Cmds cmds = {0};
	if (!imap_login_fits(cfg.tgt.user, password)) {
		return cli_error(eout, S("LOGIN command is too long"));
	}
	Strs sync = {0};
	*vec_push(&sync, &ctx->mem) = S("mbsync");
	*vec_push(&sync, &ctx->mem) = S("-q");
	if (cfg.tgt.mbsync_config.s != NULL) {
		*vec_push(&sync, &ctx->mem) = S("-c");
		*vec_push(&sync, &ctx->mem) = cfg.tgt.mbsync_config;
	}
	*vec_push(&sync, &ctx->mem) = S("--");
	*vec_push(&sync, &ctx->mem) = cfg.tgt.mbsync_channel;
	cmds.sync = os_cmd_build(&ctx->mem, sync);

	// the lock path and its directory name are scratch: nothing below keeps
	// them, so use a copy of the arena and leave ctx->mem for what lasts
	Arena scratch = ctx->mem;
	HomeExpand hd = lock_dir_resolve(&scratch, ctx, lockdir, cfg.tgt.lock_dir);
	if (!hd.ok) {
		return cli_error(eout, S("cannot expand `"), hd.path,
			S("`: $HOME is unset or not absolute"));
	}
	Str ldir = hd.path;
	if (!str_match(ldir, S("/"), STR_MATCH_PREFIX)) {
		return cli_error(eout, S("lock dir `"), ldir, S("` must be absolute"));
	}
	Str lpath = lock_path(&scratch, ldir, cfg.tgt.mbsync_channel);
	OsLock lock = os_lock_acquire(scratch, ldir, lpath, cfg.tgt.mbsync_channel);
	if (lock.fd < 0) {
		log(eout, LOG_FATAL, S("channel `"), cfg.tgt.mbsync_channel,
			S("`: "), lock.err, S(" (`"), ldir, S("`)"));
		return 1;
	}
	log(eout, LOG_DEBUG, S("lock: `"), lpath, S("`"));

	log_target(eout, &cfg.tgt);

	// from here the lock is held and the loop owns the process
	return daemon_run(ctx, eout, password, &cfg.tgt, watch, cmds);
}
