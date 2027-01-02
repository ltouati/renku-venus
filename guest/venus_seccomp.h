/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Linux x86_64 seccomp-bpf confinement filters for venus_guestd and its
 * isolated out-of-process VA-API/FFmpeg video decode worker.
 */

#ifndef _RENKU_VENUS_SECCOMP_H_
#define _RENKU_VENUS_SECCOMP_H_

#if defined(__linux__) && defined(__x86_64__)

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/reboot.h>
#include <linux/seccomp.h>

#define VSEC_ALLOW_SYSCALL(nr) \
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(nr), 0, 1), \
	BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

#define VSEC_DENY_SYSCALL(nr) \
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(nr), 0, 1), \
	BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))

/*
 * Tight allowlist seccomp-bpf filter for the untrusted FFmpeg/VA-API decode
 * worker process. Blocks execve, ptrace, mount, module loading, networking,
 * privilege changes, and arbitrary filesystem mutations while permitting
 * DRM/VA-API ioctls, memory allocation, memfd/DMA-BUF mmap, and SEQPACKET IPC.
 */
static inline bool
vaapi_worker_install_seccomp_filter(void)
{
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		return false;

	struct sock_filter filter[] = {
		/* Validate x86_64 architecture */
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			(uint32_t)offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

		/* Load syscall number */
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			(uint32_t)offsetof(struct seccomp_data, nr)),
		/* Reject x32 ABI syscalls (nr >= __X32_SYSCALL_BIT) */
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

		/* Core IPC & I/O */
		VSEC_ALLOW_SYSCALL(__NR_read),
		VSEC_ALLOW_SYSCALL(__NR_write),
		VSEC_ALLOW_SYSCALL(__NR_writev),
		VSEC_ALLOW_SYSCALL(__NR_pread64),
		VSEC_ALLOW_SYSCALL(__NR_pwrite64),
		VSEC_ALLOW_SYSCALL(__NR_close),
		VSEC_ALLOW_SYSCALL(__NR_fstat),
		VSEC_ALLOW_SYSCALL(__NR_lseek),
		VSEC_ALLOW_SYSCALL(__NR_poll),
		VSEC_ALLOW_SYSCALL(__NR_ppoll),
		VSEC_ALLOW_SYSCALL(__NR_recvmsg),
		VSEC_ALLOW_SYSCALL(__NR_sendmsg),
		VSEC_ALLOW_SYSCALL(__NR_recvfrom),
		VSEC_ALLOW_SYSCALL(__NR_sendto),
		VSEC_ALLOW_SYSCALL(__NR_fcntl),
		VSEC_ALLOW_SYSCALL(__NR_ioctl),
		VSEC_ALLOW_SYSCALL(__NR_ftruncate),
		VSEC_ALLOW_SYSCALL(__NR_dup),
#ifdef __NR_dup3
		VSEC_ALLOW_SYSCALL(__NR_dup3),
#endif
#ifdef __NR_newfstatat
		VSEC_ALLOW_SYSCALL(__NR_newfstatat),
#endif
#ifdef __NR_statx
		VSEC_ALLOW_SYSCALL(__NR_statx),
#endif

		/* Memory management */
		VSEC_ALLOW_SYSCALL(__NR_mmap),
		VSEC_ALLOW_SYSCALL(__NR_munmap),
		VSEC_ALLOW_SYSCALL(__NR_mprotect),
		VSEC_ALLOW_SYSCALL(__NR_mremap),
		VSEC_ALLOW_SYSCALL(__NR_madvise),
		VSEC_ALLOW_SYSCALL(__NR_brk),

		/* Threading, sync & time (FFmpeg internal decode threads / libva) */
		VSEC_ALLOW_SYSCALL(__NR_futex),
#ifdef __NR_futex_waitv
		VSEC_ALLOW_SYSCALL(__NR_futex_waitv),
#endif
		VSEC_ALLOW_SYSCALL(__NR_clone),
#ifdef __NR_clone3
		VSEC_ALLOW_SYSCALL(__NR_clone3),
#endif
		VSEC_ALLOW_SYSCALL(__NR_set_robust_list),
#ifdef __NR_rseq
		VSEC_ALLOW_SYSCALL(__NR_rseq),
#endif
		VSEC_ALLOW_SYSCALL(__NR_sched_yield),
		VSEC_ALLOW_SYSCALL(__NR_sched_getaffinity),
		VSEC_ALLOW_SYSCALL(__NR_clock_gettime),
		VSEC_ALLOW_SYSCALL(__NR_clock_nanosleep),
		VSEC_ALLOW_SYSCALL(__NR_nanosleep),
		VSEC_ALLOW_SYSCALL(__NR_gettimeofday),
		VSEC_ALLOW_SYSCALL(__NR_getpid),
		VSEC_ALLOW_SYSCALL(__NR_gettid),
		VSEC_ALLOW_SYSCALL(__NR_getrandom),
		VSEC_ALLOW_SYSCALL(__NR_prctl),
		VSEC_ALLOW_SYSCALL(__NR_rt_sigaction),
		VSEC_ALLOW_SYSCALL(__NR_rt_sigprocmask),
		VSEC_ALLOW_SYSCALL(__NR_rt_sigreturn),
		VSEC_ALLOW_SYSCALL(__NR_sigaltstack),
		VSEC_ALLOW_SYSCALL(__NR_tgkill),
		VSEC_ALLOW_SYSCALL(__NR_exit),
		VSEC_ALLOW_SYSCALL(__NR_exit_group),

		/* Default deny */
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
	};

	struct sock_fprog prog;
	prog.len = (unsigned short)(sizeof(filter) / sizeof(filter[0]));
	prog.filter = filter;
#if defined(__NR_seccomp) && defined(SECCOMP_SET_MODE_FILTER) && defined(SECCOMP_FILTER_FLAG_TSYNC)
	if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
		SECCOMP_FILTER_FLAG_TSYNC, &prog) == 0) {
		return true;
	}
#endif
	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0;
}

/*
 * Post-initialization seccomp-bpf filter for venus_guestd itself.
 * Installed after DRM/Vulkan/VA-API-worker/virgl/transport setup completes,
 * immediately before entering run_event_loop(). Blocks privilege escalation,
 * kernel module loading, mounts, ptrace, namespaces, BPF, io_uring, and
 * execve while remaining compatible with Mesa Vulkan ICDs and sanitizers.
 */
static inline bool
guestd_install_seccomp_filter(void)
{
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		return false;

	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			(uint32_t)offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			(uint32_t)offsetof(struct seccomp_data, nr)),
		/* Reject x32 ABI syscalls (nr >= __X32_SYSCALL_BIT) */
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

		VSEC_DENY_SYSCALL(__NR_execve),
#ifdef __NR_execveat
		VSEC_DENY_SYSCALL(__NR_execveat),
#endif
		VSEC_DENY_SYSCALL(__NR_ptrace),
		VSEC_DENY_SYSCALL(__NR_mount),
		VSEC_DENY_SYSCALL(__NR_umount2),
		VSEC_DENY_SYSCALL(__NR_pivot_root),
		VSEC_DENY_SYSCALL(__NR_chroot),
		VSEC_DENY_SYSCALL(__NR_init_module),
#ifdef __NR_finit_module
		VSEC_DENY_SYSCALL(__NR_finit_module),
#endif
		VSEC_DENY_SYSCALL(__NR_delete_module),
		VSEC_DENY_SYSCALL(__NR_kexec_load),
#ifdef __NR_kexec_file_load
		VSEC_DENY_SYSCALL(__NR_kexec_file_load),
#endif
		VSEC_DENY_SYSCALL(__NR_reboot),
		VSEC_DENY_SYSCALL(__NR_swapon),
		VSEC_DENY_SYSCALL(__NR_swapoff),
		VSEC_DENY_SYSCALL(__NR_setuid),
		VSEC_DENY_SYSCALL(__NR_setgid),
		VSEC_DENY_SYSCALL(__NR_setreuid),
		VSEC_DENY_SYSCALL(__NR_setregid),
		VSEC_DENY_SYSCALL(__NR_setresuid),
		VSEC_DENY_SYSCALL(__NR_setresgid),
		VSEC_DENY_SYSCALL(__NR_setgroups),
		VSEC_DENY_SYSCALL(__NR_capset),
#ifdef __NR_bpf
		VSEC_DENY_SYSCALL(__NR_bpf),
#endif
#ifdef __NR_userfaultfd
		VSEC_DENY_SYSCALL(__NR_userfaultfd),
#endif
#ifdef __NR_io_uring_setup
		VSEC_DENY_SYSCALL(__NR_io_uring_setup),
#endif
#ifdef __NR_io_uring_enter
		VSEC_DENY_SYSCALL(__NR_io_uring_enter),
#endif
#ifdef __NR_io_uring_register
		VSEC_DENY_SYSCALL(__NR_io_uring_register),
#endif
#ifdef __NR_pidfd_getfd
		VSEC_DENY_SYSCALL(__NR_pidfd_getfd),
#endif
#ifdef __NR_fsopen
		VSEC_DENY_SYSCALL(__NR_fsopen),
#endif
#ifdef __NR_fsconfig
		VSEC_DENY_SYSCALL(__NR_fsconfig),
#endif
#ifdef __NR_fsmount
		VSEC_DENY_SYSCALL(__NR_fsmount),
#endif
#ifdef __NR_move_mount
		VSEC_DENY_SYSCALL(__NR_move_mount),
#endif
#ifdef __NR_open_tree
		VSEC_DENY_SYSCALL(__NR_open_tree),
#endif
#ifdef __NR_mount_setattr
		VSEC_DENY_SYSCALL(__NR_mount_setattr),
#endif
		VSEC_DENY_SYSCALL(__NR_perf_event_open),
		VSEC_DENY_SYSCALL(__NR_unshare),
		VSEC_DENY_SYSCALL(__NR_setns),
		VSEC_DENY_SYSCALL(__NR_keyctl),
		VSEC_DENY_SYSCALL(__NR_add_key),
		VSEC_DENY_SYSCALL(__NR_request_key),
		VSEC_DENY_SYSCALL(__NR_ioperm),
		VSEC_DENY_SYSCALL(__NR_iopl),
		VSEC_DENY_SYSCALL(__NR_modify_ldt),
		VSEC_DENY_SYSCALL(__NR_process_vm_readv),
		VSEC_DENY_SYSCALL(__NR_process_vm_writev),
		VSEC_DENY_SYSCALL(__NR_sethostname),
		VSEC_DENY_SYSCALL(__NR_setdomainname),
		VSEC_DENY_SYSCALL(__NR_acct),
		VSEC_DENY_SYSCALL(__NR_quotactl),
		VSEC_DENY_SYSCALL(__NR_open_by_handle_at),
		VSEC_DENY_SYSCALL(__NR_name_to_handle_at),
		VSEC_DENY_SYSCALL(__NR_syslog),
		VSEC_DENY_SYSCALL(__NR_personality),
		VSEC_DENY_SYSCALL(__NR_chmod),
		VSEC_DENY_SYSCALL(__NR_fchmod),
		VSEC_DENY_SYSCALL(__NR_fchmodat),
#ifdef __NR_fchmodat2
		VSEC_DENY_SYSCALL(__NR_fchmodat2),
#endif

		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};

	struct sock_fprog prog;
	prog.len = (unsigned short)(sizeof(filter) / sizeof(filter[0]));
	prog.filter = filter;
#if defined(__NR_seccomp) && defined(SECCOMP_SET_MODE_FILTER) && defined(SECCOMP_FILTER_FLAG_TSYNC)
	if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
		SECCOMP_FILTER_FLAG_TSYNC, &prog) == 0) {
		return true;
	}
#endif
	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0;
}

/*
 * Tight allowlist seccomp-bpf filter for the PID-1 guest_init supervisor
 * after it finishes module loading, sysfs delegation, pre-opening
 * /sys/power/state + /dev/renku_venus_shm, and forking unprivileged
 * venus_guestd. Permits only the supervisor poll/wait/IPC/freeze/reboot
 * loop and restricts ioctl() strictly to allowed_ioctl_cmd.
 */
static inline bool
guest_init_install_seccomp_filter(uint32_t allowed_ioctl_cmd)
{
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		return false;

	struct sock_filter filter[] = {
		/* Validate x86_64 architecture */
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			(uint32_t)offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

		/* Load syscall number and reject x32 ABI (nr >= __X32_SYSCALL_BIT) */
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			(uint32_t)offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

		/* Restrict ioctl(fd, cmd, ...) strictly to allowed_ioctl_cmd (64-bit) */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_ioctl, 0, 6),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			(uint32_t)(offsetof(struct seccomp_data, args[1]) + 4)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 0, 2),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			(uint32_t)offsetof(struct seccomp_data, args[1])),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, allowed_ioctl_cmd, 1, 0),
		BPF_STMT(BPF_RET | BPF_K,
			SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

		/* Restrict reboot() strictly to LINUX_REBOOT_CMD_RESTART (args[2]) */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_reboot, 0, 6),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			(uint32_t)(offsetof(struct seccomp_data, args[2]) + 4)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 0, 2),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			(uint32_t)offsetof(struct seccomp_data, args[2])),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
			(uint32_t)LINUX_REBOOT_CMD_RESTART, 1, 0),
		BPF_STMT(BPF_RET | BPF_K,
			SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

		/* Supervisor I/O, IPC, signal return, child reaping & crash reboot */
		VSEC_ALLOW_SYSCALL(__NR_read),
		VSEC_ALLOW_SYSCALL(__NR_write),
		VSEC_ALLOW_SYSCALL(__NR_pwrite64),
		VSEC_ALLOW_SYSCALL(__NR_writev),
		VSEC_ALLOW_SYSCALL(__NR_lseek),
		VSEC_ALLOW_SYSCALL(__NR_close),
		VSEC_ALLOW_SYSCALL(__NR_poll),
		VSEC_ALLOW_SYSCALL(__NR_ppoll),
		VSEC_ALLOW_SYSCALL(__NR_sendto),
		VSEC_ALLOW_SYSCALL(__NR_wait4),
		VSEC_ALLOW_SYSCALL(__NR_waitid),
		VSEC_ALLOW_SYSCALL(__NR_getpid),
		VSEC_ALLOW_SYSCALL(__NR_fstat),
#ifdef __NR_newfstatat
		VSEC_ALLOW_SYSCALL(__NR_newfstatat),
#endif
		VSEC_ALLOW_SYSCALL(__NR_rt_sigreturn),
#ifdef __NR_restart_syscall
		VSEC_ALLOW_SYSCALL(__NR_restart_syscall),
#endif
		VSEC_ALLOW_SYSCALL(__NR_sync),
		VSEC_ALLOW_SYSCALL(__NR_exit),
		VSEC_ALLOW_SYSCALL(__NR_exit_group),

		/* Default deny */
		BPF_STMT(BPF_RET | BPF_K,
			SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
	};

	struct sock_fprog prog;
	prog.len = (unsigned short)(sizeof(filter) / sizeof(filter[0]));
	prog.filter = filter;
#if defined(__NR_seccomp) && defined(SECCOMP_SET_MODE_FILTER) && defined(SECCOMP_FILTER_FLAG_TSYNC)
	if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
		SECCOMP_FILTER_FLAG_TSYNC, &prog) == 0) {
		return true;
	}
#endif
	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0;
}

#else

static inline bool vaapi_worker_install_seccomp_filter(void) { return false; }
static inline bool guestd_install_seccomp_filter(void) { return false; }
static inline bool guest_init_install_seccomp_filter(uint32_t cmd)
{
	(void)cmd;
	return false;
}

#endif /* __linux__ && __x86_64__ */

#endif /* _RENKU_VENUS_SECCOMP_H_ */
