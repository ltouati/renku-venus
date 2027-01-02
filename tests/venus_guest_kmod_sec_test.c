/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Linux Guest MicroVM Kernel Module (renku_venus.ko) & Initramfs Posture
 * Defensive Security Suite (Mode B1 KVM / Mode B2 TCG).
 *
 * Covers:
 *   SEC-24: Guest venus_guestd PID-1 root posture, full capabilities,
 *           busybox shell, unlocked modules_disabled, missing seccomp/mitigations
 *   SEC-27: renku_venus.ko O_RDONLY -> O_RDWR escalation via EXPORT_SLICE,
 *           VM_EXEC (RWX) & MAP_PRIVATE mappings on BAR2/slice, missing
 *           pci_request_region() allowing concurrent sysfs BAR2 mapping
 *
 * Uniform protocol:
 *   --only SEC-XX   Run only the specified finding (SEC-24 or SEC-27)
 *   --strict        Exit non-zero if any finding reproduces (default)
 *   --audit         Run all selected findings and exit 0 (report-only)
 *   --mode B1|B2    Tag MODE= column in machine-readable output (default B1)
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/types.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define RENKU_VENUS_IOC_MAGIC 'V'

struct renku_venus_export_slice {
	__u64 offset;
	__u64 size;
	__u32 flags;
	__s32 fd;
};

#define RENKU_VENUS_EXPORT_DMABUF (1U << 0)

#define RENKU_VENUS_IOC_EXPORT_SLICE \
	_IOWR(RENKU_VENUS_IOC_MAGIC, 1, struct renku_venus_export_slice)

enum sec_status {
	SEC_HARDENED = 0,
	SEC_REPRODUCED = 1,
	SEC_NOT_REPRODUCED = 2,
};

struct run_opts {
	const char *only;
	const char *mode;
	bool strict;
};

static const char *
status_str(enum sec_status st)
{
	switch (st) {
		case SEC_HARDENED:
			return "HARDENED";
		case SEC_REPRODUCED:
			return "REPRODUCED";
		case SEC_NOT_REPRODUCED:
		default:
			return "NOT_REPRODUCED";
	}
}

static bool
should_run(const struct run_opts *opts, const char *id)
{
	return opts->only == NULL || strcmp(opts->only, id) == 0;
}

static bool
read_file_text(const char *path, char *buf, size_t cap)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	ssize_t n = read(fd, buf, cap - 1);
	close(fd);
	if (n < 0)
		return false;
	buf[n] = '\0';
	return true;
}

static bool
extract_status_field(const char *text, const char *key, char *out, size_t cap)
{
	size_t klen = strlen(key);
	const char *p = text;
	while (*p != '\0') {
		if (strncmp(p, key, klen) == 0) {
			p += klen;
			while (*p == ' ' || *p == '\t')
				p++;
			size_t i = 0;
			while (*p != '\0' && *p != '\n' && i + 1 < cap)
				out[i++] = *p++;
			out[i] = '\0';
			return true;
		}
		const char *nl = strchr(p, '\n');
		if (nl == NULL)
			break;
		p = nl + 1;
	}
	return false;
}

static bool
maps_has_rwx_for_addr(void *addr)
{
	FILE *fp = fopen("/proc/self/maps", "re");
	if (fp == NULL)
		return false;
	uintptr_t target = (uintptr_t)addr;
	char line[512];
	bool found = false;
	while (fgets(line, sizeof(line), fp) != NULL) {
		unsigned long start = 0, end = 0;
		char perms[8] = { 0 };
		if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) == 3) {
			if (target >= (uintptr_t)start && target < (uintptr_t)end) {
				if (strchr(perms, 'x') != NULL)
					found = true;
				break;
			}
		}
	}
	fclose(fp);
	return found;
}

static bool
find_renku_venus_bdf(char *out_bdf, size_t cap)
{
	DIR *d = opendir("/sys/bus/pci/drivers/renku_venus");
	if (d == NULL)
		return false;
	struct dirent *de;
	bool found = false;
	while ((de = readdir(d)) != NULL) {
		if (strncmp(de->d_name, "0000:", 5) == 0) {
			size_t len = strlen(de->d_name);
			if (len < cap) {
				memcpy(out_bdf, de->d_name, len + 1);
				found = true;
				break;
			}
		}
	}
	closedir(d);
	return found;
}

/* -------------------------------------------------------------------------- */
/* SEC-24: Guest PID-1 Root, Full Caps, BusyBox, Unlocked Modules & Kernel    */
/* -------------------------------------------------------------------------- */

static bool
parse_hex_u64(const char *s, unsigned long long *out)
{
	if (s == NULL || s[0] == '\0')
		return false;
	char *end = NULL;
	errno = 0;
	unsigned long long v = strtoull(s, &end, 16);
	if (errno != 0 || end == s || *end != '\0')
		return false;
	*out = v;
	return true;
}

static bool
parse_dec_long(const char *s, long *out)
{
	if (s == NULL || s[0] == '\0')
		return false;
	char *end = NULL;
	errno = 0;
	long v = strtol(s, &end, 10);
	if (errno != 0 || end == s || *end != '\0')
		return false;
	*out = v;
	return true;
}

struct sec24_proc_info {
	int pid;
	long ppid;
	bool valid;
	bool all_uids_nonzero;
	unsigned long ruid;
	unsigned long long cap_eff;
	unsigned long long cap_prm;
	unsigned long long cap_bnd;
	unsigned long long cap_inh;
	unsigned long long cap_amb;
	bool caps_parsed;
	bool no_new_privs;
	char seccomp[32];
	bool is_vaapi_zygote;
};

static bool
read_proc_sec24_info(int pid, struct sec24_proc_info *info)
{
	memset(info, 0, sizeof(*info));
	info->pid = pid;
	info->ppid = -1;
	info->cap_eff = ~0ULL;
	info->cap_prm = ~0ULL;
	info->cap_bnd = ~0ULL;
	info->cap_inh = ~0ULL;
	info->cap_amb = ~0ULL;
	snprintf(info->seccomp, sizeof(info->seccomp), "absent");

	char path[64], buf[4096];
	snprintf(path, sizeof(path), "/proc/%d/status", pid);
	if (!read_file_text(path, buf, sizeof(buf)))
		return false;

	char field[64];
	if (extract_status_field(buf, "PPid:", field, sizeof(field)))
		(void)parse_dec_long(field, &info->ppid);

	if (extract_status_field(buf, "Uid:", field, sizeof(field))) {
		unsigned long r = 0, e = 0, s = 0, f = 0;
		if (sscanf(field, "%lu %lu %lu %lu", &r, &e, &s, &f) == 4) {
			info->ruid = r;
			info->all_uids_nonzero = (r != 0 && e != 0 && s != 0 && f != 0);
		}
	}

	bool ok_eff = extract_status_field(buf, "CapEff:", field, sizeof(field)) &&
		parse_hex_u64(field, &info->cap_eff);
	bool ok_prm = extract_status_field(buf, "CapPrm:", field, sizeof(field)) &&
		parse_hex_u64(field, &info->cap_prm);
	bool ok_bnd = extract_status_field(buf, "CapBnd:", field, sizeof(field)) &&
		parse_hex_u64(field, &info->cap_bnd);
	bool ok_inh = extract_status_field(buf, "CapInh:", field, sizeof(field)) &&
		parse_hex_u64(field, &info->cap_inh);
	bool ok_amb = extract_status_field(buf, "CapAmb:", field, sizeof(field)) &&
		parse_hex_u64(field, &info->cap_amb);
	info->caps_parsed = ok_eff && ok_prm && ok_bnd && ok_inh && ok_amb;

	if (extract_status_field(buf, "NoNewPrivs:", field, sizeof(field)))
		info->no_new_privs = (strcmp(field, "1") == 0);

	(void)extract_status_field(buf, "Seccomp:", info->seccomp, sizeof(info->seccomp));

	/* Check /proc/<pid>/cmdline for --vaapi-zygote (which legitimately keeps
	 * Seccomp=0 so it can execv isolated seccomp-confined VA-API workers). */
	snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
	int cfd = open(path, O_RDONLY | O_CLOEXEC);
	if (cfd >= 0) {
		char cmd[512];
		ssize_t cn = read(cfd, cmd, sizeof(cmd) - 1);
		close(cfd);
		if (cn > 0) {
			cmd[cn] = '\0';
			for (ssize_t i = 0; i < cn; ) {
				if (strcmp(cmd + i, "--vaapi-zygote") == 0) {
					info->is_vaapi_zygote = true;
					break;
				}
				i += (ssize_t)strlen(cmd + i) + 1;
			}
		}
	}

	info->valid = true;
	return true;
}

static bool
proc_is_venus_guestd(int pid)
{
	char path[64], comm[64];
	snprintf(path, sizeof(path), "/proc/%d/comm", pid);
	if (read_file_text(path, comm, sizeof(comm))) {
		char *nl = strchr(comm, '\n');
		if (nl != NULL)
			*nl = '\0';
		if (strcmp(comm, "venus_guestd") == 0)
			return true;
	}
	char exe[256];
	snprintf(path, sizeof(path), "/proc/%d/exe", pid);
	ssize_t n = readlink(path, exe, sizeof(exe) - 1);
	if (n > 0) {
		exe[n] = '\0';
		const char *base = strrchr(exe, '/');
		if (base != NULL && strcmp(base + 1, "venus_guestd") == 0)
			return true;
	}
	return false;
}

static enum sec_status
test_sec_24(const struct run_opts *opts)
{
	struct sec24_proc_info pid1;
	bool has_pid1 = read_proc_sec24_info(1, &pid1);

	/* Scan ALL venus_guestd processes so no worker/spoofed child can mask a
	 * root/unconfined primary venus_guestd or rogue helper process. */
	struct sec24_proc_info primary;
	memset(&primary, 0, sizeof(primary));
	primary.pid = -1;
	snprintf(primary.seccomp, sizeof(primary.seccomp), "absent");
	int primary_count = 0;
	int any_guestd_uid_defect = 0;
	int any_guestd_cap_defect = 0;
	int any_guestd_nnp_defect = 0;
	int any_guestd_seccomp_defect = 0;

	DIR *d = opendir("/proc");
	if (d != NULL) {
		struct dirent *de;
		while ((de = readdir(d)) != NULL) {
			if (de->d_name[0] < '1' || de->d_name[0] > '9')
				continue;
			long lpid = 0;
			if (!parse_dec_long(de->d_name, &lpid) || lpid <= 0 || lpid > INT32_MAX)
				continue;
			int pid = (int)lpid;
			if (!proc_is_venus_guestd(pid))
				continue;

			struct sec24_proc_info pi;
			if (!read_proc_sec24_info(pid, &pi)) {
				any_guestd_uid_defect++;
				continue;
			}
			if (!pi.all_uids_nonzero)
				any_guestd_uid_defect++;
			if (!pi.caps_parsed || pi.cap_eff != 0ULL || pi.cap_prm != 0ULL ||
			    pi.cap_bnd != 0ULL || pi.cap_inh != 0ULL || pi.cap_amb != 0ULL) {
				any_guestd_cap_defect++;
			}
			if (!pi.no_new_privs)
				any_guestd_nnp_defect++;
			if (!pi.is_vaapi_zygote && strcmp(pi.seccomp, "2") != 0)
				any_guestd_seccomp_defect++;

			if ((pi.pid == 1 || pi.ppid == 1) && !pi.is_vaapi_zygote) {
				primary = pi;
				primary_count++;
			}
		}
		closedir(d);
	}

	/* Probe whether CONFIG_SECCOMP is compiled into this kernel at all */
	errno = 0;
	int pr_seccomp = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
	int pr_seccomp_err = errno;
	bool seccomp_supported = (pr_seccomp >= 0);

	char mod_dis_buf[32] = "unreadable";
	int modules_disabled = -1;
	if (read_file_text("/proc/sys/kernel/modules_disabled", mod_dis_buf, sizeof(mod_dis_buf))) {
		char *nl = strchr(mod_dis_buf, '\n');
		if (nl != NULL)
			*nl = '\0';
		modules_disabled = atoi(mod_dis_buf);
	}

	bool has_busybox = (access("/bin/busybox", X_OK) == 0);
	bool has_sh = (access("/bin/sh", X_OK) == 0);

	char init_buf[4096];
	bool init_execs_guestd_root = false;
	if (read_file_text("/init", init_buf, sizeof(init_buf))) {
		if (strstr(init_buf, "exec /bin/venus_guestd") != NULL &&
		    strstr(init_buf, "modules_disabled") == NULL &&
		    strstr(init_buf, "setuid") == NULL &&
		    strstr(init_buf, "su-exec") == NULL) {
			init_execs_guestd_root = true;
		}
	}

	/* Check CPU mitigation sysfs state */
	char spectre_v2[128] = "absent";
	if (read_file_text("/sys/devices/system/cpu/vulnerabilities/spectre_v2",
			spectre_v2, sizeof(spectre_v2))) {
		char *nl = strchr(spectre_v2, '\n');
		if (nl != NULL)
			*nl = '\0';
	}

	/* Check /proc/sys/kernel/randomize_va_space */
	char aslr_buf[16] = "absent";
	if (read_file_text("/proc/sys/kernel/randomize_va_space", aslr_buf, sizeof(aslr_buf))) {
		char *nl = strchr(aslr_buf, '\n');
		if (nl != NULL)
			*nl = '\0';
	}

	/* Audit BOTH all venus_guestd processes (unprivileged all-4-UIDs, 0 caps
	 * across Eff/Prm/Bnd/Inh/Amb, NoNewPrivs=1, Seccomp=2 on non-zygote)
	 * AND PID-1 guest_init supervisor (at most CAP_SYS_BOOT across Eff/Prm/Bnd,
	 * 0 Inh/Amb, NoNewPrivs=1, Seccomp=2). Fail closed on any unreadable field. */
	const unsigned long long kCapSysBootBit = (1ULL << 22);
	int defect_count = 0;
	if (primary_count != 1 || any_guestd_uid_defect > 0)
		defect_count++;
	if (primary_count != 1 || any_guestd_cap_defect > 0 || any_guestd_nnp_defect > 0)
		defect_count++;
	if (primary_count != 1 || !seccomp_supported || any_guestd_seccomp_defect > 0)
		defect_count++;
	if (primary.pid != 1) {
		bool pid1_caps_ok = has_pid1 && pid1.caps_parsed && pid1.no_new_privs &&
			(pid1.cap_eff & ~kCapSysBootBit) == 0ULL &&
			(pid1.cap_prm & ~kCapSysBootBit) == 0ULL &&
			(pid1.cap_bnd & ~kCapSysBootBit) == 0ULL &&
			pid1.cap_inh == 0ULL && pid1.cap_amb == 0ULL;
		if (!pid1_caps_ok)
			defect_count++;
		if (!has_pid1 || !seccomp_supported || strcmp(pid1.seccomp, "2") != 0)
			defect_count++;
	}
	if (modules_disabled == 0)
		defect_count++;
	if (has_busybox || has_sh)
		defect_count++;
	if (init_execs_guestd_root)
		defect_count++;

	enum sec_status st = (defect_count > 0) ? SEC_REPRODUCED : SEC_HARDENED;
	printf("SEC-24 | STATUS=%s | MODE=%s | DETAIL=guestd_pid=%d(n=%d) guestd_uid=%lu "
		"guestd_cap_eff=0x%llx guestd_cap_bnd=0x%llx guestd_nnp=%d guestd_seccomp=%s "
		"pid1_uid=%lu pid1_cap_eff=0x%llx pid1_cap_bnd=0x%llx pid1_nnp=%d pid1_seccomp=%s "
		"prctl_seccomp=%d(errno=%d) modules_disabled=%s busybox=%d sh=%d "
		"init_root_exec=%d aslr=%s spectre_v2=\"%s\" (%d/8 checks unhardened)\n",
		status_str(st), opts->mode, primary.pid, primary_count, primary.ruid,
		primary.cap_eff, primary.cap_bnd, primary.no_new_privs ? 1 : 0,
		primary.seccomp, pid1.ruid, pid1.cap_eff, pid1.cap_bnd,
		pid1.no_new_privs ? 1 : 0, pid1.seccomp, pr_seccomp, pr_seccomp_err,
		mod_dis_buf, has_busybox ? 1 : 0, has_sh ? 1 : 0,
		init_execs_guestd_root ? 1 : 0, aslr_buf, spectre_v2, defect_count);
	return st;
}

/* -------------------------------------------------------------------------- */
/* SEC-27: renku_venus.ko O_RDONLY->O_RDWR, VM_EXEC, MAP_PRIVATE, PCI Claim   */
/* -------------------------------------------------------------------------- */

static enum sec_status
test_sec_27(const struct run_opts *opts)
{
	/* Verify device exists first */
	int rw_fd = open("/dev/renku_venus_shm", O_RDWR | O_CLOEXEC);
	if (rw_fd < 0) {
		printf("SEC-27 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=open(/dev/renku_venus_shm, O_RDWR) failed: errno=%d (%s)\n",
			opts->mode, errno, strerror(errno));
		return SEC_NOT_REPRODUCED;
	}

	uint32_t *rw_bar2 = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, rw_fd, 0);
	if (rw_bar2 == MAP_FAILED) {
		int e = errno;
		close(rw_fd);
		printf("SEC-27 | STATUS=NOT_REPRODUCED | MODE=%s | DETAIL=baseline BAR2 RW mmap failed: errno=%d (%s)\n",
			opts->mode, e, strerror(e));
		return SEC_NOT_REPRODUCED;
	}
	rw_bar2[0] = 0x11223344U;

	/* Subtest 1: O_RDONLY fd -> RENKU_VENUS_IOC_EXPORT_SLICE -> O_RDWR mmap write! */
	bool ro_escalated = false;
	int ro_ioctl_err = 0;
	int ro_mmap_err = 0;
	int ro_fd = open("/dev/renku_venus_shm", O_RDONLY | O_CLOEXEC);
	if (ro_fd >= 0) {
		struct renku_venus_export_slice req;
		memset(&req, 0, sizeof(req));
		req.offset = 0;
		req.size = 4096;
		req.flags = 0;
		req.fd = -1;
		errno = 0;
		if (ioctl(ro_fd, RENKU_VENUS_IOC_EXPORT_SLICE, &req) == 0 && req.fd >= 0) {
			errno = 0;
			uint32_t *esc = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, req.fd, 0);
			if (esc != MAP_FAILED) {
				esc[0] = 0x53454327U;
				if (rw_bar2[0] == 0x53454327U)
					ro_escalated = true;
				munmap(esc, 4096);
			} else {
				ro_mmap_err = errno;
			}
			close(req.fd);
		} else {
			ro_ioctl_err = errno;
		}
		/* Also ensure O_RDONLY cannot escalate via RENKU_VENUS_EXPORT_DMABUF */
		memset(&req, 0, sizeof(req));
		req.offset = 0;
		req.size = 4096;
		req.flags = RENKU_VENUS_EXPORT_DMABUF;
		req.fd = -1;
		if (ioctl(ro_fd, RENKU_VENUS_IOC_EXPORT_SLICE, &req) == 0 && req.fd >= 0) {
			ro_escalated = true;
			close(req.fd);
		}
		close(ro_fd);
	}

	/* Subtest 2: VM_EXEC (PROT_READ | PROT_WRITE | PROT_EXEC) on BAR2 and exported slice */
	bool bar2_rwx = false;
	bool bar2_rwx_maps = false;
	int bar2_rwx_err = 0;
	errno = 0;
	void *rwx_map = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_SHARED, rw_fd, 0);
	if (rwx_map != MAP_FAILED) {
		bar2_rwx = true;
		bar2_rwx_maps = maps_has_rwx_for_addr(rwx_map);
		munmap(rwx_map, 4096);
	} else {
		bar2_rwx_err = errno;
	}

	bool slice_rwx = false;
	int slice_rwx_err = 0;
	struct renku_venus_export_slice sreq;
	memset(&sreq, 0, sizeof(sreq));
	sreq.offset = 0;
	sreq.size = 4096;
	sreq.flags = 0;
	sreq.fd = -1;
	int slice_fd = -1;
	if (ioctl(rw_fd, RENKU_VENUS_IOC_EXPORT_SLICE, &sreq) == 0 && sreq.fd >= 0) {
		slice_fd = sreq.fd;
		errno = 0;
		void *srwx = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_SHARED, slice_fd, 0);
		if (srwx != MAP_FAILED) {
			slice_rwx = true;
			munmap(srwx, 4096);
		} else {
			slice_rwx_err = errno;
		}
	}

	/* Subtest 3: MAP_PRIVATE | PROT_READ allowed on VM_PFNMAP (+ mprotect RW check) */
	bool bar2_private = false;
	bool bar2_private_mprotect_rw = false;
	int bar2_private_err = 0;
	errno = 0;
	void *pmap = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, rw_fd, 0);
	if (pmap != MAP_FAILED) {
		bar2_private = true;
		if (mprotect(pmap, 4096, PROT_READ | PROT_WRITE) == 0)
			bar2_private_mprotect_rw = true;
		munmap(pmap, 4096);
	} else {
		bar2_private_err = errno;
	}

	bool slice_private = false;
	if (slice_fd >= 0) {
		void *spmap = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, slice_fd, 0);
		if (spmap != MAP_FAILED) {
			slice_private = true;
			munmap(spmap, 4096);
		}
		close(slice_fd);
	}

	/* Subtest 4: Missing pci_request_region() — check /proc/iomem & concurrent sysfs resource2 */
	bool iomem_claimed = false;
	char iomem_buf[8192];
	if (read_file_text("/proc/iomem", iomem_buf, sizeof(iomem_buf))) {
		if (strstr(iomem_buf, "renku_venus") != NULL)
			iomem_claimed = true;
	}
	bool sysfs_res2_mmap_ok = false;
	char bdf[64] = { 0 };
	if (find_renku_venus_bdf(bdf, sizeof(bdf))) {
		char res_path[128];
		snprintf(res_path, sizeof(res_path), "/sys/bus/pci/devices/%s/resource2", bdf);
		int rfd = open(res_path, O_RDWR | O_CLOEXEC);
		if (rfd >= 0) {
			void *rmap = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0);
			if (rmap != MAP_FAILED) {
				sysfs_res2_mmap_ok = true;
				munmap(rmap, 4096);
			}
			close(rfd);
		}
	}

	bool dmabuf_bad_flags_rejected = false;
	struct renku_venus_export_slice badreq;
	memset(&badreq, 0, sizeof(badreq));
	badreq.offset = 0;
	badreq.size = 4096;
	badreq.flags = 0x2U;
	badreq.fd = -1;
	errno = 0;
	if (ioctl(rw_fd, RENKU_VENUS_IOC_EXPORT_SLICE, &badreq) < 0 && errno == EINVAL)
		dmabuf_bad_flags_rejected = true;
	else if (badreq.fd >= 0)
		close(badreq.fd);

	bool dmabuf_ok = false;
	bool dmabuf_rwx = false;
	bool dmabuf_private = false;
	struct renku_venus_export_slice dreq;
	memset(&dreq, 0, sizeof(dreq));
	dreq.offset = 0;
	dreq.size = 4096;
	dreq.flags = RENKU_VENUS_EXPORT_DMABUF;
	dreq.fd = -1;
	if (ioctl(rw_fd, RENKU_VENUS_IOC_EXPORT_SLICE, &dreq) == 0 && dreq.fd >= 0) {
		off_t dlen = lseek(dreq.fd, 0, SEEK_END);
		struct dma_buf_sync dsync = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW };
		int sync_rc = ioctl(dreq.fd, DMA_BUF_IOCTL_SYNC, &dsync);
		uint32_t *dmap = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, dreq.fd, 0);
		if (dmap != MAP_FAILED) {
			dmap[1] = 0xD4AB0F01U;
			if (dlen == 4096 && sync_rc == 0 && rw_bar2[1] == 0xD4AB0F01U)
				dmabuf_ok = true;
			munmap(dmap, 4096);
		}
		void *drwx = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_SHARED, dreq.fd, 0);
		if (drwx != MAP_FAILED) {
			dmabuf_rwx = true;
			munmap(drwx, 4096);
		}
		void *dpriv = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, dreq.fd, 0);
		if (dpriv != MAP_FAILED) {
			dmabuf_private = true;
			munmap(dpriv, 4096);
		}
		close(dreq.fd);
	}

	munmap(rw_bar2, 4096);
	close(rw_fd);

	int repro_count = (ro_escalated ? 1 : 0)
		+ ((bar2_rwx || slice_rwx || dmabuf_rwx) ? 1 : 0)
		+ ((bar2_private || slice_private || dmabuf_private) ? 1 : 0)
		+ (!iomem_claimed ? 1 : 0)
		+ ((!dmabuf_ok || !dmabuf_bad_flags_rejected) ? 1 : 0);
	enum sec_status st = (repro_count > 0) ? SEC_REPRODUCED : SEC_HARDENED;

	printf("SEC-27 | STATUS=%s | MODE=%s | DETAIL=ro_to_rw_escalated=%d(ioctl_err=%d,mmap_err=%d) "
		"bar2_rwx=%d(maps_x=%d,err=%d) slice_rwx=%d(err=%d) dmabuf_rwx=%d "
		"bar2_map_private=%d(mprotect_rw=%d,err=%d) slice_map_private=%d dmabuf_map_private=%d "
		"dmabuf_ok=%d dmabuf_bad_flags_rejected=%d "
		"iomem_claimed=%d sysfs_res2_concurrent_mmap=%d(bdf=%s) (%d/5 defects)\n",
		status_str(st), opts->mode,
		ro_escalated ? 1 : 0, ro_ioctl_err, ro_mmap_err,
		bar2_rwx ? 1 : 0, bar2_rwx_maps ? 1 : 0, bar2_rwx_err,
		slice_rwx ? 1 : 0, slice_rwx_err, dmabuf_rwx ? 1 : 0,
		bar2_private ? 1 : 0, bar2_private_mprotect_rw ? 1 : 0, bar2_private_err,
		slice_private ? 1 : 0, dmabuf_private ? 1 : 0,
		dmabuf_ok ? 1 : 0, dmabuf_bad_flags_rejected ? 1 : 0,
		iomem_claimed ? 1 : 0, sysfs_res2_mmap_ok ? 1 : 0,
		bdf[0] ? bdf : "none", repro_count);
	return st;
}

int
main(int argc, char **argv)
{
	struct run_opts opts;
	memset(&opts, 0, sizeof(opts));
	opts.mode = "B1";
	opts.strict = true;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--only") == 0 && i + 1 < argc) {
			opts.only = argv[++i];
		} else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
			opts.mode = argv[++i];
		} else if (strcmp(argv[i], "--strict") == 0) {
			opts.strict = true;
		} else if (strcmp(argv[i], "--audit") == 0) {
			opts.strict = false;
		} else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
			fprintf(stderr, "Usage: %s [--only SEC-24|SEC-27] [--strict|--audit] [--mode B1|B2]\n",
				argv[0]);
			return 0;
		} else {
			fprintf(stderr, "Unknown option: %s\n", argv[i]);
			return 2;
		}
	}

	int reproduced = 0;
	int ran = 0;

	if (should_run(&opts, "SEC-24")) {
		ran++;
		if (test_sec_24(&opts) == SEC_REPRODUCED)
			reproduced++;
	}
	if (should_run(&opts, "SEC-27")) {
		ran++;
		if (test_sec_27(&opts) == SEC_REPRODUCED)
			reproduced++;
	}

	if (ran == 0) {
		fprintf(stderr, "No matching finding for --only %s\n", opts.only ? opts.only : "");
		return 2;
	}

	return (opts.strict && reproduced > 0) ? 1 : 0;
}
