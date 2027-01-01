/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Minimal static C PID-1 /init for the RenkuOS Reverse Venus Linux GPU
 * microVM. Eliminates /bin/busybox and /bin/sh from the production initramfs,
 * loads renku_venus.ko, locks /proc/sys/kernel/modules_disabled=1, delegates
 * GPU/audio/SHM device nodes to an unprivileged UID/GID, drops all root
 * capabilities, sets PR_SET_NO_NEW_PRIVS, and execs /bin/venus_guestd.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <graphics/venus/venus_protocol.h>
#include "venus_s3_helpers.h"

#define GUESTD_UID	1000U
#define GUESTD_GID	1000U
#define RENKU_VENUS_IOC_MAGIC	'V'
#define RENKU_VENUS_IOC_GET_STATUS _IOR(RENKU_VENUS_IOC_MAGIC, 2, uint32_t)

#ifndef GUEST_INIT_GPU_MODE
#define GUEST_INIT_GPU_MODE "auto"
#endif

static bool
write_sysctl(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	size_t len = strlen(val);
	ssize_t wr = write(fd, val, len);
	close(fd);
	return wr == (ssize_t)len;
}

static bool
load_module_file(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return false;
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		close(fd);
		return false;
	}
	long rc = syscall(SYS_finit_module, fd, "", 0);
	int saved_errno = errno;
	close(fd);
	if (rc != 0 && saved_errno != EEXIST) {
		fprintf(stderr, "renku-venus-init: finit_module(%s) failed (errno=%d)\n",
			path, saved_errno);
		return false;
	}
	return true;
}

static bool
is_safe_kmod_name(const char *name)
{
	size_t len = strlen(name);
	if (len < 4 || len >= 128)
		return false;
	if (strcmp(name + len - 3, ".ko") != 0)
		return false;
	if (name[0] == '.' || strstr(name, "..") != NULL)
		return false;
	for (size_t i = 0; i < len; i++) {
		char c = name[i];
		bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
		if (!ok)
			return false;
	}
	return true;
}

static void
load_initramfs_modules(void)
{
	bool loaded_renku = false;
	int fd = open("/lib/modules/load.order", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd >= 0) {
		struct stat st;
		FILE *fp = NULL;
		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
			fp = fdopen(fd, "r");
		if (fp != NULL) {
			char line[160];
			while (fgets(line, sizeof(line), fp) != NULL) {
				size_t len = strlen(line);
				if (len > 0 && line[len - 1] != '\n' && !feof(fp)) {
					int ch;
					while ((ch = fgetc(fp)) != EOF && ch != '\n')
						;
					continue;
				}
				while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
					line[--len] = '\0';
				if (!is_safe_kmod_name(line))
					continue;
				char path[192];
				int n = snprintf(path, sizeof(path), "/lib/modules/%s", line);
				if (n > 0 && (size_t)n < sizeof(path)) {
					(void)load_module_file(path);
					if (strcmp(line, "renku_venus.ko") == 0)
						loaded_renku = true;
				}
			}
			fclose(fp);
		} else {
			close(fd);
		}
	}
	if (!loaded_renku)
		(void)load_module_file("/lib/modules/renku_venus.ko");
}

static void
chown_dir_entries(const char *dir_path, uid_t uid, gid_t gid)
{
	DIR *d = opendir(dir_path);
	if (d == NULL)
		return;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] == '.')
			continue;
		char p[256];
		int n = snprintf(p, sizeof(p), "%s/%s", dir_path, de->d_name);
		if (n > 0 && (size_t)n < sizeof(p)) {
			if (chown(p, uid, gid) == 0)
				(void)chmod(p, 0660);
		}
	}
	closedir(d);
}

static bool
read_hex_u32(const char *path, uint32_t *out)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	char buf[32];
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return false;
	buf[n] = '\0';
	*out = (uint32_t)strtoul(buf, NULL, 16);
	return true;
}

static bool
has_pcm_playback_node(void)
{
	DIR *d = opendir("/dev/snd");
	if (d == NULL)
		return false;
	bool found = false;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		size_t len = strlen(de->d_name);
		if (len >= 6 && strncmp(de->d_name, "pcmC", 4) == 0 &&
		    de->d_name[len - 1] == 'p') {
			found = true;
			break;
		}
	}
	closedir(d);
	return found;
}

static void
probe_pci_presence(bool *has_gpu, bool *has_hda)
{
	*has_gpu = false;
	*has_hda = false;
	DIR *d = opendir("/sys/bus/pci/devices");
	if (d == NULL)
		return;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] == '.')
			continue;
		char path[384];
		uint32_t cls = 0, vid = 0, did = 0;
		snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/class", de->d_name);
		if (!read_hex_u32(path, &cls))
			continue;
		snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/vendor", de->d_name);
		(void)read_hex_u32(path, &vid);
		snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/device", de->d_name);
		(void)read_hex_u32(path, &did);
		if (vid == 0x1B36U && did == 0x5645U)
			continue;
		if (((cls >> 16) & 0xFFU) == 0x03U)
			*has_gpu = true;
		if (((cls >> 8) & 0xFFFFU) == 0x0403U)
			*has_hda = true;
	}
	closedir(d);
}

static void
chown_best_effort(const char *path, uid_t uid, gid_t gid)
{
	if (chown(path, uid, gid) != 0)
		return;
}

static void
delegate_venus_pci_sysfs(uid_t uid, gid_t gid)
{
	DIR *d = opendir("/sys/bus/pci/devices");
	if (d == NULL)
		return;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] == '.')
			continue;
		char path[384];
		uint32_t vid = 0, did = 0;
		snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/vendor", de->d_name);
		if (!read_hex_u32(path, &vid))
			continue;
		snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/device", de->d_name);
		if (!read_hex_u32(path, &did))
			continue;

		/* Enable & grant access to Renku Venus virtual PCI device (1B36:5645).
		 * PCI sysfs enable_store requires CAP_SYS_ADMIN, so enable while root. */
		if (vid == 0x1B36U && did == 0x5645U) {
			snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/enable",
				de->d_name);
			write_sysctl(path, "1\n");

			static const char *const kFiles[] = {
				"enable", "resource0", "resource2", "resource2_wc",
				"resource4", "resource4_wc"
			};
			for (size_t i = 0; i < sizeof(kFiles) / sizeof(kFiles[0]); i++) {
				snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/%s",
					de->d_name, kFiles[i]);
				chown_best_effort(path, uid, gid);
			}
		}

		/* Grant runtime PM & read-only Intel BAR0 KDL scanout probe access for GPUs */
		uint32_t cls = 0;
		snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/class", de->d_name);
		if (!read_hex_u32(path, &cls))
			continue;

		if (((cls >> 16) & 0xFFU) == 0x03U) {
			snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/power/control",
				de->d_name);
			chown_best_effort(path, uid, gid);
			snprintf(path, sizeof(path),
				"/sys/bus/pci/devices/%s/power/autosuspend_delay_ms",
				de->d_name);
			chown_best_effort(path, uid, gid);

			if (vid == 0x8086U) {
				snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/resource0",
					de->d_name);
				/* Keep root as owner (0:gid, 0440) so unprivileged venus_guestd
				 * can read BAR0 for KDL probe but cannot chmod(0600) it RW. */
				if (chown(path, 0, gid) == 0)
					(void)chmod(path, 0440);
			}
		} else if (((cls >> 8) & 0xFFFFU) == 0x0403U) {
			/* Companion HDMI/HDA controller runtime PM controls.
			 * Enable runtime autosuspend while root so idle HDMI HDA releases
			 * i915 Power Well 2 and allows deeper Package C-states. */
			snprintf(path, sizeof(path),
				"/sys/bus/pci/devices/%s/power/autosuspend_delay_ms",
				de->d_name);
			(void)write_sysctl(path, "1000\n");
			chown_best_effort(path, uid, gid);
			snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/power/control",
				de->d_name);
			(void)write_sysctl(path, "auto\n");
			chown_best_effort(path, uid, gid);
		}
	}
	closedir(d);
}

static void
delegate_backlight_sysfs(uid_t uid, gid_t gid)
{
	DIR *d = opendir("/sys/class/backlight");
	if (d == NULL)
		return;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] == '.')
			continue;
		char path[384];
		snprintf(path, sizeof(path), "/sys/class/backlight/%s/brightness",
			de->d_name);
		if (chown(path, uid, gid) != 0)
			continue;
	}
	closedir(d);
}

int
main(int argc, char **argv)
{
	(void)argc;
	(void)argv;

	(void)mkdir("/proc", 0555);
	(void)mkdir("/sys", 0555);
	(void)mkdir("/dev", 0755);
	(void)mkdir("/tmp", 01777);

	if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL) != 0 &&
	    errno != EBUSY) {
		fprintf(stderr, "renku-venus-init: failed to mount /proc (%s)\n",
			strerror(errno));
		return 1;
	}
	(void)mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
	(void)mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, NULL);
	(void)mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NOEXEC | MS_NODEV,
		"mode=1777,size=64M");

	/* Load Renku Venus WB SHM PCI driver and any bundled GPU modules (e.g. xe.ko) */
	load_initramfs_modules();

	/* Lock kernel module loading permanently before dropping privileges */
	if (access("/proc/sys/kernel/modules_disabled", F_OK) == 0 &&
	    !write_sysctl("/proc/sys/kernel/modules_disabled", "1\n")) {
		fprintf(stderr, "renku-venus-init: failed to lock modules_disabled\n");
		return 1;
	}
	(void)write_sysctl("/proc/sys/kernel/kptr_restrict", "2\n");
	(void)write_sysctl("/proc/sys/kernel/dmesg_restrict", "1\n");
	(void)write_sysctl("/proc/sys/kernel/yama/ptrace_scope", "2\n");

	/* Wait briefly for async GPU (i915/xe/amdgpu/nouveau/virtio-gpu) / HDA
	 * (snd_hda_intel azx_probe_work) device node creation before chowning
	 * and dropping privileges. Zero delay on VMs without passthrough GPU/HDA. */
	bool has_gpu = false, has_hda = false;
	probe_pci_presence(&has_gpu, &has_hda);
	if (has_gpu) {
		for (int i = 0; i < 100 && access("/dev/dri/card0", F_OK) != 0; i++)
			usleep(20000);
	}
	if (has_hda) {
		for (int i = 0; i < 100 && !has_pcm_playback_node(); i++)
			usleep(20000);
	}

	/* Delegate strictly the required device nodes to unprivileged venus_guestd */
	if (chown("/dev/renku_venus_shm", GUESTD_UID, GUESTD_GID) == 0)
		(void)chmod("/dev/renku_venus_shm", 0600);
	chown_dir_entries("/dev/dri", GUESTD_UID, GUESTD_GID);
	chown_dir_entries("/dev/snd", GUESTD_UID, GUESTD_GID);
	delegate_venus_pci_sysfs(GUESTD_UID, GUESTD_GID);
	delegate_backlight_sysfs(GUESTD_UID, GUESTD_GID);

	/* Keep a root-only BAR0 status fd and socketpair so unprivileged
	 * venus_guestd can request S3 freeze ONLY when HOST_SUSPEND is set. */
	int shm_status_fd = open("/dev/renku_venus_shm", O_RDONLY | O_CLOEXEC);
	int sv[2] = { -1, -1 };
	bool has_power_ipc = (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
	if (has_power_ipc) {
		pid_t child = fork();
		if (child > 0) {
			close(sv[1]);
			unsigned char req = 0;
			for (;;) {
				ssize_t rn = read(sv[0], &req, 1);
				if (rn < 0 && errno == EINTR)
					continue;
				if (rn <= 0)
					break;
				unsigned char reply = 0;
				if (req != 'F') {
					reply = EINVAL;
				} else if (shm_status_fd >= 0) {
					uint32_t st = 0;
					if (ioctl(shm_status_fd, RENKU_VENUS_IOC_GET_STATUS, &st) != 0
					    || !venus_s3_status_requests_suspend(st)) {
						reply = EPERM;
					}
				}
				if (reply == 0) {
					int frc = venus_s3_write_power_state_freeze("/sys/power/state");
					if (frc != 0) {
						int code = -frc;
						reply = (code > 0 && code <= 127) ? (unsigned char)code : EIO;
					}
				}
				ssize_t wn;
				do {
					wn = write(sv[0], &reply, 1);
				} while (wn < 0 && errno == EINTR);
				if (wn != 1)
					break;
			}
			close(sv[0]);
			if (shm_status_fd >= 0)
				close(shm_status_fd);
			int status = 0;
			(void)waitpid(child, &status, 0);
			for (;;)
				pause();
		} else if (child == 0) {
			close(sv[0]);
			if (shm_status_fd >= 0) {
				close(shm_status_fd);
				shm_status_fd = -1;
			}
			int flags = fcntl(sv[1], F_GETFD);
			if (flags >= 0)
				(void)fcntl(sv[1], F_SETFD, flags & ~FD_CLOEXEC);
			char fd_buf[16];
			snprintf(fd_buf, sizeof(fd_buf), "%d", sv[1]);
			(void)setenv("VENUS_POWER_FD", fd_buf, 1);
		} else {
			close(sv[0]);
			close(sv[1]);
			if (shm_status_fd >= 0)
				close(shm_status_fd);
		}
	} else if (shm_status_fd >= 0) {
		close(shm_status_fd);
	}

	/* Drop all root privileges and capabilities before execing venus_guestd */
	if (setgroups(0, NULL) != 0 ||
	    setresgid(GUESTD_GID, GUESTD_GID, GUESTD_GID) != 0 ||
	    setresuid(GUESTD_UID, GUESTD_UID, GUESTD_UID) != 0) {
		fprintf(stderr, "renku-venus-init: failed to drop privileges (errno=%d)\n", errno);
		return 1;
	}
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
		fprintf(stderr, "renku-venus-init: PR_SET_NO_NEW_PRIVS failed (errno=%d)\n", errno);
		return 1;
	}

	(void)setenv("HOME", "/tmp", 1);
	(void)setenv("XDG_RUNTIME_DIR", "/tmp", 1);
	(void)setenv("LD_LIBRARY_PATH", "/usr/lib/x86_64-linux-gnu:/lib/x86_64-linux-gnu:/lib", 1);

	fprintf(stderr, "renku-venus-init: starting unprivileged venus_guestd (uid=%u --gpu %s)\n",
		(unsigned)geteuid(), GUEST_INIT_GPU_MODE);

	char *default_args[] = {
		"/bin/venus_guestd",
		"--gpu",
		(char *)GUEST_INIT_GPU_MODE,
		NULL
	};
	if (argc > 1 && argc < 32) {
		char *pass_args[33];
		pass_args[0] = "/bin/venus_guestd";
		for (int i = 1; i < argc; i++)
			pass_args[i] = argv[i];
		pass_args[argc] = NULL;
		execv("/bin/venus_guestd", pass_args);
	} else {
		execv("/bin/venus_guestd", default_args);
	}
	fprintf(stderr, "renku-venus-init: execv(/bin/venus_guestd) failed (errno=%d)\n", errno);
	for (;;)
		pause();
	return 1;
}
