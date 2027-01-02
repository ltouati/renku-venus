/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 *
 * Dynamic screen-capture allowlist policy and runtime state publisher for
 * Reverse-Venus (VENUS_CHAN_CLASS_CAPTURE). Shared with RenkuOS Privacy
 * preferences (/boot/system/settings/Renku/screen_capture_policy.json).
 */

#ifndef _GPU_MICROVM_VENUS_CAPTURE_POLICY_H_
#define _GPU_MICROVM_VENUS_CAPTURE_POLICY_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VENUS_CAPTURE_POLICY_DEFAULT_PATH \
	"/boot/system/settings/Renku/screen_capture_policy.json"
#define VENUS_CAPTURE_STATE_DEFAULT_PATH \
	"/var/run/venus/capture_state.json"

#define VENUS_CAPTURE_MAX_PATH_LEN	512U
#define VENUS_CAPTURE_MAX_POLICY_BYTES	(64U * 1024U)
#define VENUS_CAPTURE_MAX_ENTRIES	128U
#define VENUS_CAPTURE_MAX_DENIED	16U

struct venus_capture_active_entry {
	char path[VENUS_CAPTURE_MAX_PATH_LEN];
	uint32_t pid;
	uint64_t since_sec;
};

struct venus_capture_denied_entry {
	char path[VENUS_CAPTURE_MAX_PATH_LEN];
	uint32_t pid;
	uint64_t at_sec;
};

/* Returns true for core system servers that are always authorized. */
bool venus_capture_is_builtin_system_server(const char *path);

/*
 * Validates that `path` is a canonical absolute application executable path
 * under one of RenkuOS's trusted app roots (no `..`, no control chars, no
 * trailing slash, length < VENUS_CAPTURE_MAX_PATH_LEN).
 */
bool venus_capture_path_is_valid_app(const char *path);

/*
 * Evaluates whether `app_path` is permitted to attach to VENUS_CHAN_CLASS_CAPTURE
 * according to `policy_path` (or VENUS_CAPTURE_POLICY_DEFAULT_PATH if NULL).
 *
 * Security invariants:
 * - Built-in core servers (app_server, media_addon_server) are always allowed.
 * - If `policy_path` does not exist (ENOENT), falls back to built-in default
 *   RenkuOS screen-sharing apps (Cast, Capture, HaikuRemoteDesktop).
 * - If `policy_path` exists, opens with O_NOFOLLOW, verifies regular file,
 *   bounded size, non-group/world-writable mode, and (when `require_root_owned`
 *   is true) uid 0 on both file and parent directory. Any violation fails closed.
 * - Deny-wins on duplicate entries for the same path.
 */
bool venus_capture_policy_check_file(const char *policy_path,
	const char *app_path, bool require_root_owned);

/*
 * Atomically writes the current active capture sessions and recently denied
 * capture requests to `state_path` (or VENUS_CAPTURE_STATE_DEFAULT_PATH if NULL)
 * using O_CREAT|O_EXCL|O_NOFOLLOW temp file + rename.
 * Returns 0 on success, negative errno on failure.
 */
int venus_capture_state_write_atomic(const char *state_path,
	const struct venus_capture_active_entry *active, size_t active_count,
	const struct venus_capture_denied_entry *denied, size_t denied_count);

#define VENUS_PRIVACY_B_UNSUPPORTED	(-2147459058) /* Haiku B_UNSUPPORTED */

/*
 * Pure decision helper: determines whether gpu_microvm should enforce screen
 * capture via libprivacy.so (true) or fall back to legacy file-based policy
 * (false). Fails closed when renku_privacy is installed on RenkuOS even if
 * privacy_server was killed, while falling back cleanly when renku_privacy is
 * absent or running on stock Haiku without RenkuOS enforcer hooks.
 */
bool venus_privacy_should_enforce_probe(bool installed, int32_t ping_status);

/*
 * Dynamic runtime bridge to RenkuOS libprivacy.so (privacy_server).
 * Returns false / no-op on non-Haiku hosts or images without libprivacy.so so
 * gpu_microvm builds cleanly without a hard link dependency and falls back to
 * file-based policy where needed.
 */
bool venus_privacy_server_available(void);
bool venus_privacy_check_screen_recording(uint32_t peer_pid, bool trigger_prompt);
bool venus_privacy_session_begin(uint32_t peer_pid, uint64_t *out_session_id);
void venus_privacy_session_end(uint64_t session_id);
int32_t venus_privacy_subscribe_revoked(int32_t notify_port);
void venus_privacy_unsubscribe(int32_t notify_port);
bool venus_privacy_is_verified_server_team(int32_t team);

#ifdef __cplusplus
}
#endif

#endif /* _GPU_MICROVM_VENUS_CAPTURE_POLICY_H_ */
