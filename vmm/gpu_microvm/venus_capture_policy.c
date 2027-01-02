/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 */

#ifndef __HAIKU__
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include "venus_capture_policy.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __HAIKU__
#include <dlfcn.h>
#include <pthread.h>
#include <sys/statvfs.h>
#endif

static _Atomic uint64_t g_state_tmp_seq = 0;

static const char *const kBuiltinSystemServers[] = {
	"/boot/system/servers/app_server",
	"/boot/system/servers/media_addon_server",
};

static const char *const kDefaultAllowedApps[] = {
	"/boot/system/apps/Cast",
	"/boot/system/apps/Capture",
	"/boot/system/apps/HaikuRemoteDesktop/HaikuRemoteDesktop",
};

static const char *const kAllowedAppPrefixes[] = {
	"/boot/system/apps/",
	"/boot/system/non-packaged/apps/",
	"/boot/home/config/apps/",
	"/boot/home/config/non-packaged/apps/",
};

bool
venus_capture_is_builtin_system_server(const char *path)
{
	if (path == NULL)
		return false;
	for (size_t i = 0; i < sizeof(kBuiltinSystemServers) / sizeof(kBuiltinSystemServers[0]); i++) {
		if (strcmp(path, kBuiltinSystemServers[i]) == 0)
			return true;
	}
	return false;
}

static bool
venus_capture_is_default_app(const char *path)
{
	if (path == NULL)
		return false;
	for (size_t i = 0; i < sizeof(kDefaultAllowedApps) / sizeof(kDefaultAllowedApps[0]); i++) {
		if (strcmp(path, kDefaultAllowedApps[i]) == 0)
			return true;
	}
	return false;
}

bool
venus_capture_path_is_valid_app(const char *path)
{
	if (path == NULL)
		return false;
	size_t len = strnlen(path, VENUS_CAPTURE_MAX_PATH_LEN);
	if (len == 0 || len >= VENUS_CAPTURE_MAX_PATH_LEN)
		return false;
	if (path[0] != '/' || path[len - 1] == '/')
		return false;

	bool prefix_ok = false;
	size_t prefix_len = 0;
	for (size_t i = 0; i < sizeof(kAllowedAppPrefixes) / sizeof(kAllowedAppPrefixes[0]); i++) {
		size_t plen = strlen(kAllowedAppPrefixes[i]);
		if (len > plen && strncmp(path, kAllowedAppPrefixes[i], plen) == 0) {
			prefix_ok = true;
			prefix_len = plen;
			break;
		}
	}
	if (!prefix_ok || len <= prefix_len)
		return false;

	/* Reject control chars, double slashes, and `.` / `..` segments */
	for (size_t i = 0; i < len; i++) {
		unsigned char ch = (unsigned char)path[i];
		if (ch < 0x20U || ch == 0x7FU)
			return false;
		if (ch == '/' && i + 1 < len && path[i + 1] == '/')
			return false;
	}

	const char *seg = path + 1;
	while (*seg != '\0') {
		const char *slash = strchr(seg, '/');
		size_t slen = (slash != NULL) ? (size_t)(slash - seg) : strlen(seg);
		if (slen == 0)
			return false;
		if ((slen == 1 && seg[0] == '.') || (slen == 2 && seg[0] == '.' && seg[1] == '.'))
			return false;
		if (slash == NULL)
			break;
		seg = slash + 1;
	}

	return true;
}

static int
open_verified_parent_dir(const char *file_path, bool require_root_owned,
	const char **base_out)
{
	if (file_path == NULL || file_path[0] != '/')
		return -1;
	const char *slash = strrchr(file_path, '/');
	if (slash == NULL || slash == file_path || slash[1] == '\0')
		return -1;
	size_t dir_len = (size_t)(slash - file_path);
	if (dir_len >= VENUS_CAPTURE_MAX_PATH_LEN)
		return -1;

	char dir_path[VENUS_CAPTURE_MAX_PATH_LEN];
	memcpy(dir_path, file_path, dir_len);
	dir_path[dir_len] = '\0';

	int dir_fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dir_fd < 0)
		return -1;

	struct stat st;
	if (fstat(dir_fd, &st) != 0 || !S_ISDIR(st.st_mode) ||
	    (st.st_mode & 0022U) != 0 ||
	    (require_root_owned && st.st_uid != 0U)) {
		close(dir_fd);
		return -1;
	}
	*base_out = slash + 1;
	return dir_fd;
}

/* --- Minimal strict JSON reader for {"version":1,"apps":[{"path":"...","allowed":true}]} --- */

struct json_cursor {
	const char *p;
	const char *end;
};

static void
json_skip_ws(struct json_cursor *c)
{
	while (c->p < c->end) {
		char ch = *c->p;
		if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n')
			c->p++;
		else
			break;
	}
}

static bool
json_consume_char(struct json_cursor *c, char expected)
{
	json_skip_ws(c);
	if (c->p >= c->end || *c->p != expected)
		return false;
	c->p++;
	return true;
}

static bool
json_parse_string(struct json_cursor *c, char *out, size_t out_cap)
{
	json_skip_ws(c);
	if (c->p >= c->end || *c->p != '"')
		return false;
	c->p++;

	size_t len = 0;
	while (c->p < c->end) {
		unsigned char ch = (unsigned char)*c->p++;
		if (ch == '"') {
			if (out != NULL && out_cap > 0)
				out[len] = '\0';
			return true;
		}
		if (ch < 0x20U)
			return false;
		if (ch == '\\') {
			if (c->p >= c->end)
				return false;
			char esc = *c->p++;
			switch (esc) {
			case '"':  ch = '"'; break;
			case '\\': ch = '\\'; break;
			case '/':  ch = '/'; break;
			case 'b':  ch = '\b'; break;
			case 'f':  ch = '\f'; break;
			case 'n':  ch = '\n'; break;
			case 'r':  ch = '\r'; break;
			case 't':  ch = '\t'; break;
			default:
				/* Reject unsupported escapes (e.g. \uXXXX) in path policy */
				return false;
			}
		}
		if (out != NULL && out_cap > 0) {
			if (len + 1 >= out_cap)
				return false;
			out[len++] = (char)ch;
		}
	}
	return false;
}

static bool
json_parse_bool(struct json_cursor *c, bool *out)
{
	json_skip_ws(c);
	size_t rem = (size_t)(c->end - c->p);
	if (rem >= 4 && memcmp(c->p, "true", 4) == 0) {
		c->p += 4;
		*out = true;
		return true;
	}
	if (rem >= 5 && memcmp(c->p, "false", 5) == 0) {
		c->p += 5;
		*out = false;
		return true;
	}
	return false;
}

static bool json_skip_value(struct json_cursor *c, int depth);

static bool
json_skip_value(struct json_cursor *c, int depth)
{
	if (depth > 8)
		return false;
	json_skip_ws(c);
	if (c->p >= c->end)
		return false;

	char ch = *c->p;
	if (ch == '"')
		return json_parse_string(c, NULL, 0);
	if (ch == '{') {
		c->p++;
		json_skip_ws(c);
		if (c->p < c->end && *c->p == '}') {
			c->p++;
			return true;
		}
		for (;;) {
			if (!json_parse_string(c, NULL, 0))
				return false;
			if (!json_consume_char(c, ':'))
				return false;
			if (!json_skip_value(c, depth + 1))
				return false;
			json_skip_ws(c);
			if (c->p >= c->end)
				return false;
			if (*c->p == ',') {
				c->p++;
				continue;
			}
			if (*c->p == '}') {
				c->p++;
				return true;
			}
			return false;
		}
	}
	if (ch == '[') {
		c->p++;
		json_skip_ws(c);
		if (c->p < c->end && *c->p == ']') {
			c->p++;
			return true;
		}
		for (;;) {
			if (!json_skip_value(c, depth + 1))
				return false;
			json_skip_ws(c);
			if (c->p >= c->end)
				return false;
			if (*c->p == ',') {
				c->p++;
				continue;
			}
			if (*c->p == ']') {
				c->p++;
				return true;
			}
			return false;
		}
	}
	size_t rem = (size_t)(c->end - c->p);
	if (rem >= 4 && memcmp(c->p, "true", 4) == 0) {
		c->p += 4;
		return true;
	}
	if (rem >= 5 && memcmp(c->p, "false", 5) == 0) {
		c->p += 5;
		return true;
	}
	if (rem >= 4 && memcmp(c->p, "null", 4) == 0) {
		c->p += 4;
		return true;
	}
	if (ch == '-' || isdigit((unsigned char)ch)) {
		if (ch == '-')
			c->p++;
		if (c->p >= c->end || !isdigit((unsigned char)*c->p))
			return false;
		while (c->p < c->end && isdigit((unsigned char)*c->p))
			c->p++;
		if (c->p < c->end && *c->p == '.') {
			c->p++;
			if (c->p >= c->end || !isdigit((unsigned char)*c->p))
				return false;
			while (c->p < c->end && isdigit((unsigned char)*c->p))
				c->p++;
		}
		if (c->p < c->end && (*c->p == 'e' || *c->p == 'E')) {
			c->p++;
			if (c->p < c->end && (*c->p == '+' || *c->p == '-'))
				c->p++;
			if (c->p >= c->end || !isdigit((unsigned char)*c->p))
				return false;
			while (c->p < c->end && isdigit((unsigned char)*c->p))
				c->p++;
		}
		return true;
	}
	return false;
}

static bool
json_parse_uint(struct json_cursor *c, uint64_t *out)
{
	json_skip_ws(c);
	if (c->p >= c->end || !isdigit((unsigned char)*c->p))
		return false;
	uint64_t val = 0;
	while (c->p < c->end && isdigit((unsigned char)*c->p)) {
		uint64_t d = (uint64_t)(*c->p - '0');
		if (val > (UINT64_MAX - d) / 10U)
			return false;
		val = val * 10U + d;
		c->p++;
	}
	*out = val;
	return true;
}

static bool
parse_policy_json(const char *buf, size_t len, const char *target_app, bool *out_allowed)
{
	struct json_cursor c = { buf, buf + len };
	*out_allowed = false;

	if (!json_consume_char(&c, '{'))
		return false;

	bool saw_version = false;
	bool saw_apps = false;
	bool matched_allow = false;
	bool matched_deny = false;

	json_skip_ws(&c);
	if (c.p < c.end && *c.p == '}') {
		c.p++;
		return false; /* Missing "version" and "apps" */
	}

	for (;;) {
		char key[64];
		if (!json_parse_string(&c, key, sizeof(key)))
			return false;
		if (!json_consume_char(&c, ':'))
			return false;

		if (strcmp(key, "version") == 0) {
			if (saw_version)
				return false;
			uint64_t ver = 0;
			if (!json_parse_uint(&c, &ver) || ver != 1U)
				return false;
			saw_version = true;
		} else if (strcmp(key, "apps") == 0) {
			if (saw_apps)
				return false;
			saw_apps = true;
			if (!json_consume_char(&c, '['))
				return false;
			json_skip_ws(&c);
			if (c.p < c.end && *c.p == ']') {
				c.p++;
			} else {
				size_t count = 0;
				for (;;) {
					if (++count > VENUS_CAPTURE_MAX_ENTRIES)
						return false;
					if (!json_consume_char(&c, '{'))
						return false;
					char entry_path[VENUS_CAPTURE_MAX_PATH_LEN];
					entry_path[0] = '\0';
					bool has_path = false;
					bool has_allowed = false;
					bool entry_allowed = false;

					json_skip_ws(&c);
					if (c.p < c.end && *c.p == '}') {
						c.p++;
						return false; /* Empty entry object is malformed */
					}
					for (;;) {
						char ekey[64];
						if (!json_parse_string(&c, ekey, sizeof(ekey)))
							return false;
						if (!json_consume_char(&c, ':'))
							return false;
						if (strcmp(ekey, "path") == 0) {
							if (has_path)
								return false; /* Reject duplicate "path" key */
							if (!json_parse_string(&c, entry_path, sizeof(entry_path)))
								return false;
							has_path = true;
						} else if (strcmp(ekey, "allowed") == 0) {
							if (has_allowed)
								return false; /* Reject duplicate "allowed" key */
							if (!json_parse_bool(&c, &entry_allowed))
								return false;
							has_allowed = true;
						} else {
							if (!json_skip_value(&c, 2))
								return false;
						}
						json_skip_ws(&c);
						if (c.p >= c.end)
							return false;
						if (*c.p == ',') {
							c.p++;
							continue;
						}
						if (*c.p == '}') {
							c.p++;
							break;
						}
						return false;
					}

					if (!has_path || !has_allowed)
						return false;

					if (venus_capture_path_is_valid_app(entry_path) &&
					    strcmp(entry_path, target_app) == 0) {
						if (entry_allowed)
							matched_allow = true;
						else
							matched_deny = true;
					}

					json_skip_ws(&c);
					if (c.p >= c.end)
						return false;
					if (*c.p == ',') {
						c.p++;
						continue;
					}
					if (*c.p == ']') {
						c.p++;
						break;
					}
					return false;
				}
			}
		} else {
			if (!json_skip_value(&c, 1))
				return false;
		}

		json_skip_ws(&c);
		if (c.p >= c.end)
			return false;
		if (*c.p == ',') {
			c.p++;
			continue;
		}
		if (*c.p == '}') {
			c.p++;
			break;
		}
		return false;
	}

	json_skip_ws(&c);
	if (c.p != c.end || !saw_version || !saw_apps)
		return false;

	/* Deny wins if duplicate entries disagree. */
	*out_allowed = matched_allow && !matched_deny;
	return true;
}

bool
venus_capture_policy_check_file(const char *policy_path,
	const char *app_path, bool require_root_owned)
{
	if (app_path == NULL)
		return false;
	if (venus_capture_is_builtin_system_server(app_path))
		return true;
	if (!venus_capture_path_is_valid_app(app_path))
		return false;

	const char *path = (policy_path != NULL && policy_path[0] != '\0')
		? policy_path : VENUS_CAPTURE_POLICY_DEFAULT_PATH;

	const char *base = NULL;
	int dir_fd = open_verified_parent_dir(path, require_root_owned, &base);
	if (dir_fd < 0) {
		if (errno == ENOENT)
			return venus_capture_is_default_app(app_path);
		return false;
	}

	int fd = openat(dir_fd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	int open_err = errno;
	close(dir_fd);
	if (fd < 0) {
		if (open_err == ENOENT)
			return venus_capture_is_default_app(app_path);
		return false;
	}

	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
	    st.st_size < 0 || (uint64_t)st.st_size > VENUS_CAPTURE_MAX_POLICY_BYTES ||
	    (st.st_mode & 0022U) != 0 ||
	    (require_root_owned && st.st_uid != 0U)) {
		close(fd);
		return false;
	}

	size_t fsize = (size_t)st.st_size;
	char *buf = (char *)malloc(fsize + 1U);
	if (buf == NULL) {
		close(fd);
		return false;
	}

	size_t total = 0;
	while (total < fsize) {
		ssize_t n = read(fd, buf + total, fsize - total);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			free(buf);
			close(fd);
			return false;
		}
		if (n == 0)
			break;
		total += (size_t)n;
	}
	close(fd);
	buf[total] = '\0';

	bool allowed = false;
	bool parsed = parse_policy_json(buf, total, app_path, &allowed);
	free(buf);
	return parsed && allowed;
}

static bool
append_escaped_json_str(char *out, size_t cap, size_t *pos, const char *s)
{
	if (*pos + 1 >= cap)
		return false;
	out[(*pos)++] = '"';
	for (const char *p = s; *p != '\0'; p++) {
		unsigned char ch = (unsigned char)*p;
		if (ch < 0x20U || ch == 0x7FU)
			continue;
		if (ch == '"' || ch == '\\') {
			if (*pos + 2 >= cap)
				return false;
			out[(*pos)++] = '\\';
			out[(*pos)++] = (char)ch;
		} else {
			if (*pos + 1 >= cap)
				return false;
			out[(*pos)++] = (char)ch;
		}
	}
	if (*pos + 1 >= cap)
		return false;
	out[(*pos)++] = '"';
	out[*pos] = '\0';
	return true;
}

static bool
append_lit(char *out, size_t cap, size_t *pos, const char *lit)
{
	size_t n = strlen(lit);
	if (*pos + n >= cap)
		return false;
	memcpy(out + *pos, lit, n);
	*pos += n;
	out[*pos] = '\0';
	return true;
}

static int
venus_neg_errno(int e)
{
	if (e > 0)
		return -e;
	if (e < 0)
		return e;
	return -1;
}

int
venus_capture_state_write_atomic(const char *state_path,
	const struct venus_capture_active_entry *active, size_t active_count,
	const struct venus_capture_denied_entry *denied, size_t denied_count)
{
	const char *path = (state_path != NULL && state_path[0] != '\0')
		? state_path : VENUS_CAPTURE_STATE_DEFAULT_PATH;

	const char *base = NULL;
	int dir_fd = open_verified_parent_dir(path, (geteuid() == 0), &base);
	if (dir_fd < 0)
		return venus_neg_errno(EPERM);

	if (active == NULL)
		active_count = 0;
	if (denied == NULL)
		denied_count = 0;
	if (active_count > 32U)
		active_count = 32U;
	if (denied_count > VENUS_CAPTURE_MAX_DENIED)
		denied_count = VENUS_CAPTURE_MAX_DENIED;

	const size_t cap = 64U * 1024U;
	char *buf = (char *)malloc(cap);
	if (buf == NULL) {
		close(dir_fd);
		return venus_neg_errno(ENOMEM);
	}

	size_t pos = 0;
	buf[0] = '\0';
	bool ok = append_lit(buf, cap, &pos, "{\"version\":1,\"active\":[");
	for (size_t i = 0; ok && i < active_count; i++) {
		if (i > 0)
			ok = append_lit(buf, cap, &pos, ",");
		char num[96];
		snprintf(num, sizeof(num), ",\"pid\":%u,\"since\":%llu}",
			active[i].pid, (unsigned long long)active[i].since_sec);
		ok = ok && append_lit(buf, cap, &pos, "{\"path\":")
			&& append_escaped_json_str(buf, cap, &pos, active[i].path)
			&& append_lit(buf, cap, &pos, num);
	}
	ok = ok && append_lit(buf, cap, &pos, "],\"recent_denied\":[");
	for (size_t i = 0; ok && i < denied_count; i++) {
		if (i > 0)
			ok = append_lit(buf, cap, &pos, ",");
		char num[96];
		snprintf(num, sizeof(num), ",\"pid\":%u,\"at\":%llu}",
			denied[i].pid, (unsigned long long)denied[i].at_sec);
		ok = ok && append_lit(buf, cap, &pos, "{\"path\":")
			&& append_escaped_json_str(buf, cap, &pos, denied[i].path)
			&& append_lit(buf, cap, &pos, num);
	}
	ok = ok && append_lit(buf, cap, &pos, "]}\n");
	if (!ok) {
		free(buf);
		close(dir_fd);
		return venus_neg_errno(ENOSPC);
	}

	uint64_t seq = atomic_fetch_add_explicit(&g_state_tmp_seq, 1U,
		memory_order_relaxed);
	char tmp_name[256];
	int tn = snprintf(tmp_name, sizeof(tmp_name), ".%s.tmp.%u.%llu",
		base, (unsigned int)getpid(), (unsigned long long)seq);
	if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) {
		free(buf);
		close(dir_fd);
		return venus_neg_errno(ENAMETOOLONG);
	}

	int fd = openat(dir_fd, tmp_name,
		O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0) {
		int err = venus_neg_errno(errno);
		free(buf);
		close(dir_fd);
		return err;
	}
	if (fchmod(fd, 0644) != 0) {
		int err = venus_neg_errno(errno);
		close(fd);
		(void)unlinkat(dir_fd, tmp_name, 0);
		close(dir_fd);
		free(buf);
		return err;
	}

	size_t written = 0;
	while (written < pos) {
		ssize_t n = write(fd, buf + written, pos - written);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			int err = venus_neg_errno(errno);
			close(fd);
			(void)unlinkat(dir_fd, tmp_name, 0);
			close(dir_fd);
			free(buf);
			return err;
		}
		written += (size_t)n;
	}
	close(fd);
	free(buf);

	if (renameat(dir_fd, tmp_name, dir_fd, base) != 0) {
		int err = venus_neg_errno(errno);
		(void)unlinkat(dir_fd, tmp_name, 0);
		close(dir_fd);
		return err;
	}
	close(dir_fd);
	return 0;
}

bool
venus_privacy_should_enforce_probe(bool installed, int32_t ping_status)
{
	if (!installed)
		return false;
	if (ping_status == VENUS_PRIVACY_B_UNSUPPORTED)
		return false;
	return true;
}

#ifdef __HAIKU__
/* ABI constants matching RenkuPrivacy include/PrivacyProtocol.h */
#define VENUS_PRIVACY_CAP_SCREEN_RECORDING 0
#define VENUS_PRIVACY_EVENT_MASK_REVOKED   (1U << 0)
#define VENUS_PRIVACY_LIB_PATH             "/boot/system/lib/libprivacy.so"

typedef bool (*venus_fn_privacy_is_installed_t)(void);
typedef int32_t (*venus_fn_privacy_ping_t)(int64_t timeout);
typedef int32_t (*venus_fn_privacy_check_t)(int32_t team, int32_t cap, bool trigger_prompt);
typedef int32_t (*venus_fn_privacy_session_begin_t)(int32_t team, int32_t cap, uint64_t *out_sid);
typedef int32_t (*venus_fn_privacy_session_end_t)(uint64_t sid);
typedef int32_t (*venus_fn_privacy_subscribe_t)(int32_t port, uint32_t mask);
typedef int32_t (*venus_fn_privacy_unsubscribe_t)(int32_t port);
typedef bool (*venus_fn_privacy_is_verified_server_team_t)(int32_t team);

struct venus_privacy_lib {
	void *handle;
	venus_fn_privacy_is_installed_t is_installed;
	venus_fn_privacy_ping_t ping;
	venus_fn_privacy_check_t check_access;
	venus_fn_privacy_session_begin_t session_begin;
	venus_fn_privacy_session_end_t session_end;
	venus_fn_privacy_subscribe_t subscribe;
	venus_fn_privacy_unsubscribe_t unsubscribe;
	venus_fn_privacy_is_verified_server_team_t is_verified_server_team;
};

static pthread_mutex_t g_privacy_lock = PTHREAD_MUTEX_INITIALIZER;
static struct venus_privacy_lib g_privacy_lib;

static bool
venus_is_readonly_package_file(const char *path)
{
	struct stat st;
	if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
		return false;
	if (st.st_uid != 0U || (st.st_mode & 0022U) != 0U)
		return false;
	struct stat sys_st;
	if (stat("/boot/system", &sys_st) != 0 || st.st_dev != sys_st.st_dev)
		return false;
	struct statvfs sv;
	if (statvfs(path, &sv) != 0)
		return false;
	return (sv.f_flag & ST_RDONLY) != 0;
}

static bool
venus_privacy_ensure_loaded(void)
{
	pthread_mutex_lock(&g_privacy_lock);
	if (g_privacy_lib.handle != NULL) {
		pthread_mutex_unlock(&g_privacy_lock);
		return true;
	}
	if (!venus_is_readonly_package_file(VENUS_PRIVACY_LIB_PATH)) {
		pthread_mutex_unlock(&g_privacy_lock);
		return false;
	}
	void *h = dlopen(VENUS_PRIVACY_LIB_PATH, RTLD_LAZY | RTLD_LOCAL);
	if (h == NULL) {
		pthread_mutex_unlock(&g_privacy_lock);
		return false;
	}
	g_privacy_lib.is_installed =
		(venus_fn_privacy_is_installed_t)dlsym(h, "privacy_is_installed");
	g_privacy_lib.ping = (venus_fn_privacy_ping_t)dlsym(h, "privacy_ping");
	g_privacy_lib.check_access =
		(venus_fn_privacy_check_t)dlsym(h, "privacy_check_access");
	g_privacy_lib.session_begin =
		(venus_fn_privacy_session_begin_t)dlsym(h, "privacy_session_begin");
	g_privacy_lib.session_end =
		(venus_fn_privacy_session_end_t)dlsym(h, "privacy_session_end");
	g_privacy_lib.subscribe =
		(venus_fn_privacy_subscribe_t)dlsym(h, "privacy_subscribe");
	g_privacy_lib.unsubscribe =
		(venus_fn_privacy_unsubscribe_t)dlsym(h, "privacy_unsubscribe");
	g_privacy_lib.is_verified_server_team =
		(venus_fn_privacy_is_verified_server_team_t)dlsym(
			h, "privacy_is_verified_server_team");
	if (g_privacy_lib.ping == NULL || g_privacy_lib.check_access == NULL ||
	    g_privacy_lib.session_begin == NULL || g_privacy_lib.session_end == NULL ||
	    g_privacy_lib.subscribe == NULL || g_privacy_lib.unsubscribe == NULL) {
		dlclose(h);
		memset(&g_privacy_lib, 0, sizeof(g_privacy_lib));
		pthread_mutex_unlock(&g_privacy_lock);
		return false;
	}
	g_privacy_lib.handle = h;
	pthread_mutex_unlock(&g_privacy_lock);
	return true;
}

bool
venus_privacy_server_available(void)
{
	if (!venus_privacy_ensure_loaded())
		return false;
	bool installed = (g_privacy_lib.is_installed != NULL)
		? g_privacy_lib.is_installed()
		: true;
	int32_t ping_rc = g_privacy_lib.ping(300000);
	return venus_privacy_should_enforce_probe(installed, ping_rc);
}

bool
venus_privacy_check_screen_recording(uint32_t peer_pid, bool trigger_prompt)
{
	if (!venus_privacy_ensure_loaded() || peer_pid == 0U)
		return false;
	return g_privacy_lib.check_access((int32_t)peer_pid,
		VENUS_PRIVACY_CAP_SCREEN_RECORDING, trigger_prompt) == 0;
}

bool
venus_privacy_session_begin(uint32_t peer_pid, uint64_t *out_session_id)
{
	if (out_session_id != NULL)
		*out_session_id = 0;
	if (!venus_privacy_ensure_loaded() || peer_pid == 0U || out_session_id == NULL)
		return false;
	return g_privacy_lib.session_begin((int32_t)peer_pid,
		VENUS_PRIVACY_CAP_SCREEN_RECORDING, out_session_id) == 0;
}

void
venus_privacy_session_end(uint64_t session_id)
{
	if (session_id == 0)
		return;
	if (venus_privacy_ensure_loaded())
		(void)g_privacy_lib.session_end(session_id);
}

int32_t
venus_privacy_subscribe_revoked(int32_t notify_port)
{
	if (!venus_privacy_ensure_loaded() || notify_port < 0)
		return -1;
	return g_privacy_lib.subscribe(notify_port, VENUS_PRIVACY_EVENT_MASK_REVOKED);
}

void
venus_privacy_unsubscribe(int32_t notify_port)
{
	if (venus_privacy_ensure_loaded() && notify_port >= 0)
		(void)g_privacy_lib.unsubscribe(notify_port);
}

bool
venus_privacy_is_verified_server_team(int32_t team)
{
	if (!venus_privacy_ensure_loaded() || team <= 0)
		return false;
	if (g_privacy_lib.is_verified_server_team == NULL)
		return true;
	return g_privacy_lib.is_verified_server_team(team);
}
#else
bool
venus_privacy_server_available(void)
{
	return false;
}

bool
venus_privacy_check_screen_recording(uint32_t peer_pid, bool trigger_prompt)
{
	(void)peer_pid;
	(void)trigger_prompt;
	return false;
}

bool
venus_privacy_session_begin(uint32_t peer_pid, uint64_t *out_session_id)
{
	(void)peer_pid;
	if (out_session_id != NULL)
		*out_session_id = 0;
	return false;
}

void
venus_privacy_session_end(uint64_t session_id)
{
	(void)session_id;
}

int32_t
venus_privacy_subscribe_revoked(int32_t notify_port)
{
	(void)notify_port;
	return -1;
}

void
venus_privacy_unsubscribe(int32_t notify_port)
{
	(void)notify_port;
}

bool
venus_privacy_is_verified_server_team(int32_t team)
{
	(void)team;
	return false;
}
#endif
