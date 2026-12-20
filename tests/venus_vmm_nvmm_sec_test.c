/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Permanent Mode A1 (RenkuOS NVMM + vmm_nvmm.c) security validation suite:
 *   - SEC-44: Real libnvmm nvmm_assist_io() + unmodified vmm_nvmm.c
 *             vm_io_callback() leaking uninitialized host VMM stack bytes to
 *             guest on multi-byte PIO reads (inl 0x3FD / 0x61 / 0x71)
 *   - SEC-45: Unmodified vmm_nvmm.c vm_mem_callback() + vm_power_thread()
 *             unthrottled NVMM_IOC_PCI_KDL_FB storm + uart_tx_handler() raw
 *             ANSI/OSC pass-through
 *
 * Protocol:
 *   --only SEC-XX   Run only the specified finding (may be repeated)
 *   --strict        Exit non-zero if any finding reproduces (default)
 *   --audit         Run all selected findings and exit 0
 *   --mode A1|A3    Override reported MODE tag
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <nvmm.h>

static volatile int g_kdl_ioctl_calls = 0;

static int
mock_nvmm_pci_set_kdl_fb(struct nvmm_machine *mach, uint32_t handle,
	bool enable, uint32_t bar_index, uint64_t bar_offset,
	uint32_t width, uint32_t height, uint32_t stride, uint32_t depth)
{
	(void)mach; (void)handle; (void)bar_index; (void)bar_offset;
	(void)width; (void)height; (void)stride; (void)depth;
	if (enable)
		__atomic_fetch_add(&g_kdl_ioctl_calls, 1, __ATOMIC_RELAXED);
	return 0;
}

#define nvmm_pci_set_kdl_fb mock_nvmm_pci_set_kdl_fb
#include "vmm_nvmm.c"
#undef nvmm_pci_set_kdl_fb

static const char *g_mode_tag = "A1";
static bool g_strict = true;
static const char *g_only[16];
static size_t g_only_cnt = 0;
static int g_reproduced = 0;

static bool
should_run(const char *id)
{
	if (g_only_cnt == 0)
		return true;
	for (size_t i = 0; i < g_only_cnt; i++) {
		if (strcmp(g_only[i], id) == 0)
			return true;
	}
	return false;
}

static __attribute__((noinline)) void
poison_host_stack_0xaa(void)
{
	volatile uint8_t buf[512];
	for (size_t i = 0; i < sizeof(buf); i++)
		buf[i] = 0xAAU;
	(void)buf[0];
}

static void
test_sec_44(void)
{
	struct microvm_state vm;
	memset(&vm, 0, sizeof(vm));
	uart16550_init(&vm.uart, NULL, NULL, NULL);
	g_vm = &vm;

	uint8_t d1[4] = { 0xAA, 0xAA, 0xAA, 0xAA };
	struct nvmm_io io1;
	memset(&io1, 0, sizeof(io1));
	io1.in = true;
	io1.port = 0x3FD;
	io1.size = 4;
	io1.data = d1;
	vm_io_callback(&io1);
	bool direct_uart_leak = (d1[1] == 0xAA && d1[2] == 0xAA && d1[3] == 0xAA);

	uint8_t d2[4] = { 0xAA, 0xAA, 0xAA, 0xAA };
	struct nvmm_io io2 = io1;
	io2.port = 0x61;
	io2.data = d2;
	vm_io_callback(&io2);
	bool direct_61_leak = (d2[1] == 0xAA && d2[2] == 0xAA && d2[3] == 0xAA);

	bool live_guest_leak = false;
	uint32_t guest_eax_3fd = 0;
	uint32_t guest_eax_61 = 0;
	if (nvmm_init() == 0) {
		struct nvmm_machine mach;
		struct nvmm_vcpu vcpu;
		if (nvmm_machine_create(&mach) == 0) {
			uint8_t *code = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
				MAP_ANON | MAP_PRIVATE, -1, 0);
			if (code != MAP_FAILED) {
				static const uint8_t prog[] = {
					0xBA, 0xFD, 0x03, /* mov dx, 0x3fd */
					0x66, 0xED,       /* in eax, dx */
					0x66, 0x89, 0xC3, /* mov ebx, eax */
					0xBA, 0x61, 0x00, /* mov dx, 0x61 */
					0x66, 0xED,       /* in eax, dx */
					0xF4              /* hlt */
				};
				memcpy(code, prog, sizeof(prog));
				if (nvmm_hva_map(&mach, (uintptr_t)code, 4096) == 0 &&
				    nvmm_gpa_map(&mach, (uintptr_t)code, 0x1000, 4096,
				        PROT_READ | PROT_WRITE | PROT_EXEC) == 0 &&
				    nvmm_vcpu_create(&mach, 0, &vcpu) == 0) {
					struct nvmm_assist_callbacks cbs;
					memset(&cbs, 0, sizeof(cbs));
					cbs.io = vm_io_callback;
					cbs.mem = vm_mem_callback;
					nvmm_vcpu_configure(&mach, &vcpu,
						NVMM_VCPU_CONF_CALLBACKS, &cbs);

					struct nvmm_x64_state *st =
						(struct nvmm_x64_state *)vcpu.state;
					nvmm_vcpu_getstate(&mach, &vcpu, NVMM_X64_STATE_ALL);
					st->segs[NVMM_X64_SEG_CS].selector = 0;
					st->segs[NVMM_X64_SEG_CS].base = 0;
					st->segs[NVMM_X64_SEG_CS].limit = 0xFFFF;
					st->segs[NVMM_X64_SEG_CS].attrib.type = 0xB;
					st->segs[NVMM_X64_SEG_CS].attrib.s = 1;
					st->segs[NVMM_X64_SEG_CS].attrib.p = 1;
					st->gprs[NVMM_X64_GPR_RIP] = 0x1000;
					st->gprs[NVMM_X64_GPR_RAX] = 0;
					st->gprs[NVMM_X64_GPR_RBX] = 0;
					nvmm_vcpu_setstate(&mach, &vcpu, NVMM_X64_STATE_ALL);

					for (int step = 0; step < 16; step++) {
						if (nvmm_vcpu_run(&mach, &vcpu) != 0)
							break;
						if (vcpu.exit->reason == NVMM_VCPU_EXIT_IO) {
							poison_host_stack_0xaa();
							if (nvmm_assist_io(&mach, &vcpu) != 0)
								break;
						} else if (vcpu.exit->reason == NVMM_VCPU_EXIT_HALTED) {
							nvmm_vcpu_getstate(&mach, &vcpu, NVMM_X64_STATE_GPRS);
							guest_eax_3fd = (uint32_t)st->gprs[NVMM_X64_GPR_RBX];
							guest_eax_61 = (uint32_t)st->gprs[NVMM_X64_GPR_RAX];
							if ((guest_eax_3fd & 0xFFFFFF00U) != 0 ||
							    (guest_eax_61 & 0xFFFFFF00U) != 0)
								live_guest_leak = true;
							break;
						} else if (vcpu.exit->reason != NVMM_VCPU_EXIT_NONE) {
							break;
						}
					}
					nvmm_vcpu_destroy(&mach, &vcpu);
				}
				munmap(code, 4096);
			}
			nvmm_machine_destroy(&mach);
		}
	}
	g_vm = NULL;

	if (direct_uart_leak || direct_61_leak || live_guest_leak) {
		g_reproduced++;
		printf("SEC-44 | STATUS=REPRODUCED | MODE=%s | DETAIL=direct_vm_io_callback_3fd_leak=%s(0x%02x%02x%02x) port61_leak=%s live_nvmm_guest_inl_3fd=0x%08x inl_61=0x%08x (upper_24b_stack_leak=%s)\n",
			g_mode_tag, direct_uart_leak ? "YES" : "NO", d1[3], d1[2], d1[1],
			direct_61_leak ? "YES" : "NO",
			guest_eax_3fd, guest_eax_61,
			live_guest_leak ? "YES" : "NO");
	} else {
		printf("SEC-44 | STATUS=HARDENED | MODE=%s | DETAIL=io->data zeroed before multi-byte PIO reads\n",
			g_mode_tag);
	}
	fflush(stdout);
}

static void
test_sec_45(void)
{
	struct microvm_state vm;
	memset(&vm, 0, sizeof(vm));
	pthread_mutex_init(&vm.halt_lock, NULL);
	pthread_cond_init(&vm.halt_cond, NULL);
	pthread_mutex_init(&vm.power_lock, NULL);
	pthread_cond_init(&vm.power_cond, NULL);
	vm.shm_size = 1ULL << 20;
	vm.shm_hva = (uint8_t *)calloc(1, (size_t)vm.shm_size);
	venus_shm_init(vm.shm_hva, vm.shm_size, VENUS_CLIENT_RING_SIZE);
	pci_bus_init(&vm.pci);
	venus_pci_dev_init(&vm.venus_dev, &vm.pci, VENUS_DEFAULT_BAR0_GPA,
		VENUS_DEFAULT_BAR2_GPA, vm.shm_size, vm.shm_hva, -1, -1,
		NULL, NULL, NULL);

	vm.pt_active_count = 1;
	vm.pt_slots[0].active = true;
	vm.pt_slots[0].pt_handle = 1;
	vm.pt_slots[0].info.class_code = 0x030000U;
	vm.watchdog_sec = 0;
	vm.power_thread_started = true;
	g_vm = &vm;

	struct venus_shm_header *hdr = (struct venus_shm_header *)vm.shm_hva;
	hdr->kdl_scanout.valid = 1;
	hdr->kdl_scanout.bar_index = 0;
	hdr->kdl_scanout.width = 1920;
	hdr->kdl_scanout.height = 1080;
	hdr->kdl_scanout.stride = 7680;
	hdr->kdl_scanout.depth = 32;
	hdr->kdl_scanout.bar_offset = 0;
	hdr->kdl_scanout.seq = 0;

	g_kdl_ioctl_calls = 0;
	pthread_t ptid;
	pthread_create(&ptid, NULL, vm_power_thread, &vm);
	usleep(20000);

	for (int i = 1; i <= 40; i++) {
		venus_atomic_store_rel(&hdr->kdl_scanout.seq, (uint32_t)(i * 2));
		uint32_t v = 1;
		struct nvmm_mem m;
		memset(&m, 0, sizeof(m));
		m.gpa = VENUS_DEFAULT_BAR0_GPA + VENUS_REG_DOORBELL_G2H;
		m.write = true;
		m.size = 4;
		m.data = (uint8_t *)&v;
		vm_mem_callback(&m);
		usleep(3000);
	}
	usleep(30000);

	pthread_mutex_lock(&vm.power_lock);
	vm.power_stop = true;
	pthread_cond_signal(&vm.power_cond);
	pthread_mutex_unlock(&vm.power_lock);
	pthread_join(ptid, NULL);

	int kdl_calls = g_kdl_ioctl_calls;

	int pfd[2];
	bool ansi_passed = false;
	if (pipe(pfd) == 0) {
		int saved_out = dup(STDOUT_FILENO);
		fflush(stdout);
		dup2(pfd[1], STDOUT_FILENO);
		const char *osc = "\x1b]0;pwned\x07\n";
		for (size_t i = 0; osc[i] != '\0'; i++)
			uart_tx_handler(NULL, (uint8_t)osc[i]);
		fflush(stdout);
		dup2(saved_out, STDOUT_FILENO);
		close(saved_out);
		close(pfd[1]);
		char buf[64];
		ssize_t n = read(pfd[0], buf, sizeof(buf) - 1);
		close(pfd[0]);
		if (n > 0) {
			buf[n] = '\0';
			if (memchr(buf, 0x1b, (size_t)n) != NULL &&
			    memchr(buf, 0x07, (size_t)n) != NULL)
				ansi_passed = true;
		}
	}

	venus_pci_dev_destroy(&vm.venus_dev);
	pci_bus_destroy(&vm.pci);
	free(vm.shm_hva);
	pthread_mutex_destroy(&vm.halt_lock);
	pthread_cond_destroy(&vm.halt_cond);
	pthread_mutex_destroy(&vm.power_lock);
	pthread_cond_destroy(&vm.power_cond);
	g_vm = NULL;

	if (kdl_calls > 3 || ansi_passed) {
		g_reproduced++;
		printf("SEC-45 | STATUS=REPRODUCED | MODE=%s | DETAIL=40_identical_kdl_doorbells_in_120ms_invoked_nvmm_pci_set_kdl_fb=%d_times(no_dedup_no_cooldown) uart_tx_handler_raw_ANSI_ESC_BEL=%s\n",
			g_mode_tag, kdl_calls, ansi_passed ? "YES" : "NO");
	} else {
		printf("SEC-45 | STATUS=HARDENED | MODE=%s | DETAIL=kdl_calls=%d ansi=%s\n",
			g_mode_tag, kdl_calls, ansi_passed ? "YES" : "NO");
	}
	fflush(stdout);
}

int
main(int argc, char **argv)
{
	if (access("/dev/misc/nvmm", F_OK) != 0)
		g_mode_tag = "A3";

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--audit") == 0) {
			g_strict = false;
		} else if (strcmp(argv[i], "--strict") == 0) {
			g_strict = true;
		} else if (strcmp(argv[i], "--only") == 0 && i + 1 < argc) {
			if (g_only_cnt < 16)
				g_only[g_only_cnt++] = argv[++i];
		} else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
			g_mode_tag = argv[++i];
		}
	}

	if (should_run("SEC-44")) test_sec_44();
	if (should_run("SEC-45")) test_sec_45();

	return (g_strict && g_reproduced > 0) ? 1 : 0;
}
