/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2027 RenkuOS Contributors
 * All rights reserved.
 *
 * Async-signal-safe fatal crash diagnostics for venus_guestd.
 * Captures the active init/runtime stage, faulting registers (RIP/RSP/caller RA),
 * and matching /proc/self/maps module offsets using only raw syscalls and
 * non-faulting kernel copies before re-raising with SIG_DFL.
 */

#ifndef _RENKU_VENUS_CRASH_DIAG_H_
#define _RENKU_VENUS_CRASH_DIAG_H_

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdalign.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__) && defined(__x86_64__)
#include <ucontext.h>
#endif

struct venus_crash_map_entry {
	uint64_t start;
	uint64_t end;
	uint64_t file_offset;
	bool readable;
	bool writable;
	bool is_private;
	char path[192];
};

static inline size_t
venus_crash_format_hex_u64(uint64_t val, char *buf, size_t buf_len)
{
	static const char kHex[] = "0123456789abcdef";
	if (buf == NULL || buf_len == 0)
		return 0;

	char tmp[20];
	size_t n = 0;
	if (val == 0) {
		tmp[n++] = '0';
	} else {
		while (val != 0 && n < sizeof(tmp)) {
			tmp[n++] = kHex[val & 0xFU];
			val >>= 4;
		}
	}

	size_t pos = 0;
	if (pos + 1 < buf_len)
		buf[pos++] = '0';
	if (pos + 1 < buf_len)
		buf[pos++] = 'x';
	while (n > 0 && pos + 1 < buf_len)
		buf[pos++] = tmp[--n];
	buf[pos] = '\0';
	return pos;
}

static inline size_t
venus_crash_format_dec_i64(int64_t val, char *buf, size_t buf_len)
{
	if (buf == NULL || buf_len == 0)
		return 0;

	uint64_t mag;
	size_t pos = 0;
	if (val < 0) {
		if (pos + 1 < buf_len)
			buf[pos++] = '-';
		mag = (uint64_t)(-(val + 1)) + 1ULL;
	} else {
		mag = (uint64_t)val;
	}

	char tmp[24];
	size_t n = 0;
	if (mag == 0) {
		tmp[n++] = '0';
	} else {
		while (mag != 0 && n < sizeof(tmp)) {
			tmp[n++] = (char)('0' + (mag % 10ULL));
			mag /= 10ULL;
		}
	}

	while (n > 0 && pos + 1 < buf_len)
		buf[pos++] = tmp[--n];
	buf[pos] = '\0';
	return pos;
}

static inline bool
venus_crash_parse_hex_field(const char **p, uint64_t *out)
{
	const char *s = *p;
	uint64_t v = 0;
	size_t digits = 0;
	while (*s != '\0') {
		uint64_t d;
		if (*s >= '0' && *s <= '9')
			d = (uint64_t)(*s - '0');
		else if (*s >= 'a' && *s <= 'f')
			d = (uint64_t)(10 + (*s - 'a'));
		else if (*s >= 'A' && *s <= 'F')
			d = (uint64_t)(10 + (*s - 'A'));
		else
			break;
		if (digits >= 16)
			return false;
		v = (v << 4) | d;
		digits++;
		s++;
	}
	if (digits == 0)
		return false;
	*p = s;
	*out = v;
	return true;
}

static inline bool
venus_crash_parse_maps_line(const char *line, struct venus_crash_map_entry *out)
{
	if (line == NULL || out == NULL)
		return false;
	memset(out, 0, sizeof(*out));

	const char *p = line;
	if (!venus_crash_parse_hex_field(&p, &out->start))
		return false;
	if (*p != '-')
		return false;
	p++;
	if (!venus_crash_parse_hex_field(&p, &out->end))
		return false;
	if (out->end <= out->start || *p != ' ')
		return false;
	while (*p == ' ')
		p++;

	/* Permissions: r/w/x/p|s */
	if (p[0] == '\0' || p[1] == '\0' || p[2] == '\0' || p[3] == '\0')
		return false;
	out->readable = (p[0] == 'r');
	out->writable = (p[1] == 'w');
	out->is_private = (p[3] == 'p');
	p += 4;
	if (*p != ' ')
		return false;
	while (*p == ' ')
		p++;

	/* File offset */
	if (!venus_crash_parse_hex_field(&p, &out->file_offset))
		return false;

	/* Skip dev and inode fields */
	for (int field = 0; field < 2; field++) {
		if (*p != ' ')
			return false;
		while (*p == ' ')
			p++;
		if (*p == '\0')
			return false;
		while (*p != '\0' && *p != ' ' && *p != '\t')
			p++;
	}
	while (*p == ' ' || *p == '\t')
		p++;

	/* Copy path while scrubbing control/non-ASCII bytes to prevent log injection */
	size_t plen = 0;
	while (*p != '\0' && *p != '\n' && *p != '\r' && plen + 1 < sizeof(out->path)) {
		unsigned char c = (unsigned char)*p++;
		out->path[plen++] = (c >= 0x20U && c <= 0x7EU) ? (char)c : '?';
	}
	out->path[plen] = '\0';
	return true;
}

static inline bool
venus_crash_is_safe_stack_map(const struct venus_crash_map_entry *e)
{
	if (e == NULL || !e->readable || !e->writable || !e->is_private)
		return false;
	return e->path[0] == '\0' || strcmp(e->path, "[stack]") == 0;
}

struct venus_crash_map_query {
	uint64_t addr;
	size_t size;
	bool found;
	struct venus_crash_map_entry entry;
};

static inline void
venus_crash_match_line_queries(const char *line,
	struct venus_crash_map_query *queries, size_t count)
{
	struct venus_crash_map_entry e;
	if (!venus_crash_parse_maps_line(line, &e))
		return;
	for (size_t q = 0; q < count; q++) {
		if (queries[q].found || queries[q].addr == 0 || queries[q].size == 0)
			continue;
		if (queries[q].addr > UINT64_MAX - (uint64_t)queries[q].size)
			continue;
		uint64_t addr_end = queries[q].addr + (uint64_t)queries[q].size;
		if (queries[q].addr >= e.start && addr_end <= e.end) {
			queries[q].entry = e;
			queries[q].found = true;
		}
	}
}

static inline void
venus_crash_find_maps_in_fd(int fd, struct venus_crash_map_query *queries,
	size_t count)
{
	if (fd < 0 || queries == NULL || count == 0)
		return;

	char io_buf[512];
	char line[512];
	size_t line_len = 0;

	for (;;) {
		bool all_done = true;
		for (size_t q = 0; q < count; q++) {
			if (!queries[q].found && queries[q].addr != 0 && queries[q].size != 0) {
				all_done = false;
				break;
			}
		}
		if (all_done)
			return;

		ssize_t n;
		do {
			n = read(fd, io_buf, sizeof(io_buf));
		} while (n < 0 && errno == EINTR);
		if (n <= 0)
			break;
		for (ssize_t i = 0; i < n; i++) {
			char c = io_buf[i];
			if (c == '\n') {
				if (line_len > 0) {
					line[line_len] = '\0';
					venus_crash_match_line_queries(line, queries, count);
				}
				line_len = 0;
			} else if (line_len + 1 < sizeof(line)) {
				/* Truncate overly long paths smoothly without dropping the VMA */
				line[line_len++] = c;
			}
		}
	}

	if (line_len > 0) {
		line[line_len] = '\0';
		venus_crash_match_line_queries(line, queries, count);
	}
}

static inline bool
venus_crash_find_map_in_fd(int fd, uint64_t addr, size_t size,
	struct venus_crash_map_entry *out)
{
	if (fd < 0 || out == NULL || size == 0 || addr == 0)
		return false;
	struct venus_crash_map_query q;
	memset(&q, 0, sizeof(q));
	q.addr = addr;
	q.size = size;
	venus_crash_find_maps_in_fd(fd, &q, 1);
	if (!q.found)
		return false;
	*out = q.entry;
	return true;
}

static inline bool
venus_crash_safe_read_u64(uint64_t addr, uint64_t *out)
{
	if (out == NULL || addr < 4096ULL || (addr & 7ULL) != 0)
		return false;
	int pfd[2] = { -1, -1 };
#if defined(__linux__)
	if (pipe2(pfd, O_CLOEXEC | O_NONBLOCK) != 0)
		return false;
#else
	if (pipe(pfd) != 0)
		return false;
#endif
	uint64_t val = 0;
	ssize_t wn;
	do {
		wn = write(pfd[1], (const void *)(uintptr_t)addr, sizeof(val));
	} while (wn < 0 && errno == EINTR);
	bool ok = false;
	if (wn == (ssize_t)sizeof(val)) {
		ssize_t rn;
		do {
			rn = read(pfd[0], &val, sizeof(val));
		} while (rn < 0 && errno == EINTR);
		if (rn == (ssize_t)sizeof(val)) {
			*out = val;
			ok = true;
		}
	}
	close(pfd[0]);
	close(pfd[1]);
	return ok;
}

struct venus_crash_buf {
	char data[512];
	size_t len;
};

static inline void
venus_crash_buf_append_str(struct venus_crash_buf *b, const char *s)
{
	if (b == NULL || s == NULL)
		return;
	while (*s != '\0' && b->len + 1 < sizeof(b->data))
		b->data[b->len++] = *s++;
	b->data[b->len] = '\0';
}

static inline void
venus_crash_buf_append_hex(struct venus_crash_buf *b, const char *key,
	uint64_t val)
{
	char num[24];
	venus_crash_buf_append_str(b, key);
	venus_crash_format_hex_u64(val, num, sizeof(num));
	venus_crash_buf_append_str(b, num);
}

static inline void
venus_crash_buf_append_dec(struct venus_crash_buf *b, const char *key,
	int64_t val)
{
	char num[24];
	venus_crash_buf_append_str(b, key);
	venus_crash_format_dec_i64(val, num, sizeof(num));
	venus_crash_buf_append_str(b, num);
}

static inline void
venus_crash_buf_flush(struct venus_crash_buf *b)
{
	if (b == NULL || b->len == 0)
		return;
	size_t off = 0;
	while (off < b->len) {
		ssize_t n = write(STDERR_FILENO, b->data + off, b->len - off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;
		off += (size_t)n;
	}
	b->len = 0;
}

static inline void
venus_crash_emit_map_line(const char *label, uint64_t addr,
	const struct venus_crash_map_entry *e)
{
	if (e == NULL || addr < e->start)
		return;
	uint64_t delta = addr - e->start;
	uint64_t rel = (delta <= UINT64_MAX - e->file_offset)
		? (delta + e->file_offset) : UINT64_MAX;
	struct venus_crash_buf b;
	b.len = 0;
	venus_crash_buf_append_str(&b, "venus_guestd: FATAL map[");
	venus_crash_buf_append_str(&b, label);
	venus_crash_buf_append_str(&b, "]: ");
	venus_crash_buf_append_str(&b, e->path[0] != '\0' ? e->path : "<anon>");
	venus_crash_buf_append_hex(&b, "+", rel);
	venus_crash_buf_append_hex(&b, " (base=", e->start);
	venus_crash_buf_append_hex(&b, " off=", e->file_offset);
	venus_crash_buf_append_str(&b, ")\n");
	venus_crash_buf_flush(&b);
}

static const char *g_venus_crash_stage = "startup";
static long g_venus_crash_owner_tid = 0;
static alignas(16) unsigned char g_venus_crash_altstack[65536];

static inline void
venus_crash_set_stage(const char *stage)
{
	__atomic_store_n(&g_venus_crash_stage,
		stage != NULL ? stage : "unknown", __ATOMIC_RELEASE);
}

static inline const char *
venus_crash_get_stage(void)
{
	const char *s = __atomic_load_n(&g_venus_crash_stage, __ATOMIC_ACQUIRE);
	return s != NULL ? s : "unknown";
}

static inline long
venus_crash_current_tid(void)
{
#if defined(__linux__) && defined(SYS_gettid)
	return (long)syscall(SYS_gettid);
#else
	return (long)getpid();
#endif
}

static void
venus_crash_signal_handler(int sig, siginfo_t *info, void *uctx)
{
	long self_tid = venus_crash_current_tid();
	if (self_tid <= 0)
		self_tid = 1;
	long expected = 0;
	if (!__atomic_compare_exchange_n(&g_venus_crash_owner_tid, &expected,
	    self_tid, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
		if (expected != self_tid) {
			/* Let the primary crashing thread finish flushing stderr first. */
			struct timespec ts = { 0, 100000000L };
			(void)nanosleep(&ts, NULL);
		}
		_exit(128 + (sig > 0 && sig < 64 ? sig : SIGSEGV));
	}

	const char *stage = venus_crash_get_stage();
	uint64_t fault_addr = (info != NULL) ? (uint64_t)(uintptr_t)info->si_addr : 0ULL;
	int si_code = (info != NULL) ? info->si_code : 0;

	uint64_t rip = 0, rsp = 0, rbp = 0, rax = 0, rdi = 0, rsi = 0;
#if defined(__linux__) && defined(__x86_64__) && defined(REG_RIP)
	if (uctx != NULL) {
		const ucontext_t *uc = (const ucontext_t *)uctx;
		rip = (uint64_t)uc->uc_mcontext.gregs[REG_RIP];
		rsp = (uint64_t)uc->uc_mcontext.gregs[REG_RSP];
		rbp = (uint64_t)uc->uc_mcontext.gregs[REG_RBP];
		rax = (uint64_t)uc->uc_mcontext.gregs[REG_RAX];
		rdi = (uint64_t)uc->uc_mcontext.gregs[REG_RDI];
		rsi = (uint64_t)uc->uc_mcontext.gregs[REG_RSI];
	}
#else
	(void)uctx;
#endif

	struct venus_crash_buf line;
	line.len = 0;
	venus_crash_buf_append_str(&line, "venus_guestd: FATAL");
	venus_crash_buf_append_dec(&line, " sig=", sig);
	venus_crash_buf_append_dec(&line, " code=", si_code);
	venus_crash_buf_append_str(&line, " stage=");
	venus_crash_buf_append_str(&line, stage);
	venus_crash_buf_append_hex(&line, " addr=", fault_addr);
	venus_crash_buf_append_hex(&line, " rip=", rip);
	venus_crash_buf_append_hex(&line, " rsp=", rsp);
	venus_crash_buf_append_hex(&line, " rbp=", rbp);
	venus_crash_buf_append_hex(&line, " rax=", rax);
	venus_crash_buf_append_hex(&line, " rdi=", rdi);
	venus_crash_buf_append_hex(&line, " rsi=", rsi);
	venus_crash_buf_append_str(&line, "\n");
	venus_crash_buf_flush(&line);

	/* Single pass over /proc/self/maps for both rip and rsp; log map[rip] first. */
	struct venus_crash_map_query q[2];
	memset(q, 0, sizeof(q));
	q[0].addr = rip;
	q[0].size = (rip != 0) ? 1 : 0;
	q[1].addr = (rsp >= 4096ULL && (rsp & 7ULL) == 0) ? rsp : 0;
	q[1].size = (q[1].addr != 0) ? sizeof(uintptr_t) : 0;

	int mfd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
	if (mfd >= 0) {
		venus_crash_find_maps_in_fd(mfd, q, 2);
		close(mfd);
	}

	if (q[0].found)
		venus_crash_emit_map_line("rip", rip, &q[0].entry);

	/* Only read *(uintptr_t*)rsp via non-faulting pipe2 copy on private rw-p stack. */
	uint64_t caller_ra = 0;
	if (q[1].found && venus_crash_is_safe_stack_map(&q[1].entry) &&
	    venus_crash_safe_read_u64(rsp, &caller_ra) && caller_ra != 0) {
		line.len = 0;
		venus_crash_buf_append_str(&line, "venus_guestd: FATAL");
		venus_crash_buf_append_hex(&line, " caller_ra=", caller_ra);
		venus_crash_buf_append_str(&line, "\n");
		venus_crash_buf_flush(&line);

		int cfd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
		if (cfd >= 0) {
			struct venus_crash_map_entry ce;
			if (venus_crash_find_map_in_fd(cfd, caller_ra, 1, &ce))
				venus_crash_emit_map_line("caller", caller_ra, &ce);
			close(cfd);
		}
	}

	/* Unblock sig and re-raise on this thread with SIG_DFL (SA_RESETHAND reset action). */
	sigset_t unblock;
	sigemptyset(&unblock);
	sigaddset(&unblock, sig);
	(void)pthread_sigmask(SIG_UNBLOCK, &unblock, NULL);
#if defined(__linux__) && defined(SYS_tgkill) && defined(SYS_gettid)
	(void)syscall(SYS_tgkill, (long)getpid(), self_tid, (long)sig);
#else
	(void)kill(getpid(), sig);
#endif
	_exit(128 + (sig > 0 && sig < 64 ? sig : SIGSEGV));
}

static inline void
venus_crash_install_handlers(void)
{
	stack_t ss;
	memset(&ss, 0, sizeof(ss));
	ss.ss_sp = g_venus_crash_altstack;
	ss.ss_size = sizeof(g_venus_crash_altstack);
	ss.ss_flags = 0;
	int alt_ok = (sigaltstack(&ss, NULL) == 0);

	static const int kFatalSigs[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT };
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = venus_crash_signal_handler;
	sigemptyset(&sa.sa_mask);
	for (size_t i = 0; i < sizeof(kFatalSigs) / sizeof(kFatalSigs[0]); i++)
		sigaddset(&sa.sa_mask, kFatalSigs[i]);
	sa.sa_flags = SA_SIGINFO | SA_RESETHAND | (alt_ok ? SA_ONSTACK : 0);

	for (size_t i = 0; i < sizeof(kFatalSigs) / sizeof(kFatalSigs[0]); i++)
		(void)sigaction(kFatalSigs[i], &sa, NULL);
}

#endif /* _RENKU_VENUS_CRASH_DIAG_H_ */
