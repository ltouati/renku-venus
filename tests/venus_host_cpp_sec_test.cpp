/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 RenkuOS Contributors
 * All rights reserved.
 *
 * Permanent Haiku C++ security validation suite for RenkuOS Reverse Venus
 * host subsystems (app_server, Media Kit, FFmpeg VA-API bridge, power_daemon):
 *   - SEC-11: VenusVideoBridge unvalidated decoded frame geometry/strides/offsets
 *   - SEC-33: VenusHWInterface::SetCursor() heap buffer over-read on B_GRAY1 cursor
 *   - SEC-35: VenusBuffer::InitCheck() 32-bit width*4 overflow
 *   - SEC-36: VenusHWInterface 3-thread lock-order inversion deadlock
 *   - SEC-46: power_daemon lid_monitor weak strstr(info.args) & 64-to-32 PID trunc
 *   - SEC-50: VenusHWInterface::SyncHardware3DOverlays owner_ch==0 & 8-slot DoS
 *   - SEC-54: VenusAudioNode unclamped latency_us & stream_id==0 RPC storm
 *   - SEC-63: Privileged daemon env socket trust, 0666 color.conf, NaN gain_db
 *
 * Protocol:
 *   --only SEC-XX   Run only the specified finding (may be repeated)
 *   --strict        Exit non-zero if any finding reproduces (default)
 *   --audit         Run all selected findings and exit 0
 *   --mode A1|A3    Override reported MODE tag
 */

#include "VenusHWInterface.h"
#include "VenusBuffer.h"
#include "ServerCursor.h"
#include "VenusVideoBridge.h"
#include "VenusAudioAddOn.h"
#include "VenusAudioNode.h"

/* Include unmodified lid_monitor.cpp so we test real static signal_gpu_microvm_power() */
#include "lid_monitor.cpp"

#include <Message.h>
#include <OS.h>
#include <TimedEventQueue.h>

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <graphics/venus/venus_protocol.h>
#include <graphics/venus/venus_ring.h>

/* Minimal stubs for unrelated app_server symbols referenced by HWInterface.o / ServerBitmap.o */
class DrawingEngine {
public:
	DrawingEngine(HWInterface*);
};
DrawingEngine::DrawingEngine(HWInterface*) {}

ClientMemory::ClientMemory() {}
ClientMemory::~ClientMemory() {}
area_id ClientMemory::Area() { return -1; }
uint8* ClientMemory::Address() { return NULL; }
size_t ClientMemory::AreaOffset() { return 0; }

void
parallel_rows(int rows, unsigned long rowBytes,
	void (*fn)(void*, int, int), void* ctx)
{
	(void)rowBytes;
	fn(ctx, 0, rows);
}

const color_map*
SystemColorMap()
{
	return NULL;
}

class CursorManager {
public:
	void RemoveCursor(ServerCursor*);
};
void CursorManager::RemoveCursor(ServerCursor*) {}

/* Local av_frame_unref so test runs cleanly even on minimal images without optional ffmpeg6 */
extern "C" void
av_frame_unref(AVFrame* frame)
{
	if (frame != NULL)
		memset(frame, 0, sizeof(*frame));
}

/* -------------------------------------------------------------------------- */
/* Harness State & Reporting                                                  */
/* -------------------------------------------------------------------------- */

static const char* g_mode_tag = "A3";
static bool g_strict = true;
static const char* g_only[32];
static size_t g_only_cnt = 0;
static int g_reproduced = 0;

static bool
should_run(const char* id)
{
	if (g_only_cnt == 0)
		return true;
	for (size_t i = 0; i < g_only_cnt; i++) {
		if (strcmp(g_only[i], id) == 0)
			return true;
	}
	return false;
}

static void
report(const char* id, const char* status, const char* detail)
{
	if (strcmp(status, "REPRODUCED") == 0)
		g_reproduced++;
	printf("%s | STATUS=%s | MODE=%s | DETAIL=%s\n",
		id, status, g_mode_tag, detail);
	fflush(stdout);
}

/* -------------------------------------------------------------------------- */
/* SEC-11: VenusVideoBridge Unvalidated Frame Geometry/Offsets/Strides        */
/* -------------------------------------------------------------------------- */

struct mock_video_guest {
	int lfd;
	int cfd;
	void* shm;
	area_id shm_area;
	uint64_t shm_size;
	volatile int stop;
	volatile int decode_case;
	pthread_t tid;
};

static void*
video_guest_thread(void* arg)
{
	mock_video_guest* g = (mock_video_guest*)arg;
	struct venus_shm_header* hdr = (struct venus_shm_header*)g->shm;
	struct venus_shm_layout layout;
	memset(&layout, 0, sizeof(layout));
	venus_shm_validate_layout(hdr, g->shm_size, &layout);
	struct venus_ring_view h2g, g2h;
	venus_ring_bind_h2g_layout(hdr, &layout, false, &h2g);
	venus_ring_bind_g2h_layout(hdr, &layout, true, &g2h);

	while (!g->stop) {
		struct pollfd pfd = { g->lfd, POLLIN, 0 };
		if (poll(&pfd, 1, 50) <= 0)
			continue;
		int cfd = accept(g->lfd, NULL, NULL);
		if (cfd < 0)
			continue;
		struct venus_ctrl_msg req;
		if (recv(cfd, &req, sizeof(req), MSG_WAITALL) != (ssize_t)sizeof(req)) {
			close(cfd);
			continue;
		}
		struct venus_ctrl_msg rsp;
		memset(&rsp, 0, sizeof(rsp));
		rsp.magic = VENUS_CTRL_MAGIC;
		rsp.type = VENUS_CTRL_ATTACH_RSP;
		rsp.status = VENUS_OK;
		rsp.area_id = (int32_t)g->shm_area;
		rsp.shm_size = g->shm_size;
		rsp.shm_gpa = 0xD0000000ULL;
		rsp.channel_id = 1;
		(void)send(cfd, &rsp, sizeof(rsp), MSG_NOSIGNAL);
		g->cfd = cfd;
		break;
	}

	uint8_t rx[4096];
	while (!g->stop && g->cfd >= 0) {
		uint8_t drain[64];
		ssize_t dn = recv(g->cfd, drain, sizeof(drain), MSG_DONTWAIT);
		if (dn == 0)
			break;
		struct venus_msg_header req;
		if (venus_ring_pop(&h2g, &req, rx, sizeof(rx)) != VENUS_OK) {
			snooze(500);
			continue;
		}
		struct venus_msg_header rh;
		memset(&rh, 0, sizeof(rh));
		rh.request_id = req.request_id;
		rh.ctx_id = req.ctx_id;
		bool nn = false;

		if (req.opcode == VENUS_CMD_HELLO) {
			struct venus_rsp_hello hr;
			memset(&hr, 0, sizeof(hr));
			hr.protocol_version = VENUS_PROTOCOL_VERSION;
			hr.server_features = VENUS_FEAT_VIDEO_DECODE;
			hr.max_contexts = 16;
			rh.opcode = VENUS_RSP_HELLO;
			venus_ring_push(&g2h, &rh, &hr, sizeof(hr), &nn);
		} else if (req.opcode == VENUS_CMD_VIDEO_QUERY_CAPS) {
			struct venus_rsp_video_query_caps caps;
			memset(&caps, 0, sizeof(caps));
			caps.hw_backend = 1;
			caps.codec_mask = VENUS_VIDEO_CODEC_BIT(VENUS_VIDEO_CODEC_H264);
			caps.max_width = 4096;
			caps.max_height = 4096;
			snprintf(caps.driver_name, sizeof(caps.driver_name), "mock-vaapi");
			rh.opcode = VENUS_RSP_VIDEO_QUERY_CAPS;
			venus_ring_push(&g2h, &rh, &caps, sizeof(caps), &nn);
		} else if (req.opcode == VENUS_CMD_VIDEO_SESSION_CREATE) {
			struct venus_rsp_video_session_create sr;
			memset(&sr, 0, sizeof(sr));
			sr.session_id = 1;
			sr.hw_active = 1;
			rh.opcode = VENUS_RSP_VIDEO_SESSION_CREATE;
			venus_ring_push(&g2h, &rh, &sr, sizeof(sr), &nn);
		} else if (req.opcode == VENUS_CMD_VIDEO_DECODE) {
			struct venus_rsp_video_decode dr;
			memset(&dr, 0, sizeof(dr));
			dr.decode_status = VENUS_VIDEO_STATUS_FRAME_READY;
			dr.frame_bytes = 0;
			int c = g->decode_case;
			if (c == 0) {
				dr.out_pixfmt = VENUS_VIDEO_PIXFMT_NV12;
				dr.width = 640;
				dr.height = 360;
				dr.stride = 640;
				dr.uv_offset = 0xFFFFFFFFU;
				dr.uv_stride = 0x80000000U;
			} else if (c == 1) {
				dr.out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
				dr.width = 1920;
				dr.height = 1080;
				dr.stride = 0x1000000U;
			} else {
				dr.out_pixfmt = VENUS_VIDEO_PIXFMT_BGRA32;
				dr.width = 0x40000001U;
				dr.height = 1;
				dr.stride = 4;
			}
			rh.opcode = VENUS_RSP_VIDEO_DECODE;
			venus_ring_push(&g2h, &rh, &dr, sizeof(dr), &nn);
		} else {
			rh.opcode = VENUS_RSP_GENERIC;
			venus_ring_push(&g2h, &rh, NULL, 0, &nn);
		}
		uint8_t b = 1;
		(void)send(g->cfd, &b, 1, MSG_NOSIGNAL | MSG_DONTWAIT);
	}
	if (g->cfd >= 0) {
		close(g->cfd);
		g->cfd = -1;
	}
	return NULL;
}

static void
ensure_default_socket_dir(void)
{
	const char* sock = VENUS_CTRL_DEFAULT_SOCKET;
	const char* slash = strrchr(sock, '/');
	if (slash == NULL || slash == sock)
		return;
	char dir[128];
	size_t len = (size_t)(slash - sock);
	if (len >= sizeof(dir))
		return;
	memcpy(dir, sock, len);
	dir[len] = '\0';
	for (char* p = dir + 1; *p != '\0'; p++) {
		if (*p == '/') {
			*p = '\0';
			mkdir(dir, 0755);
			*p = '/';
		}
	}
	mkdir(dir, 0755);
}

static void
test_sec_11(void)
{
	mock_video_guest g;
	memset(&g, 0, sizeof(g));
	g.lfd = -1;
	g.cfd = -1;
	g.shm_size = 16ULL << 20;
	g.shm_area = create_area("sec11_shm", &g.shm, B_ANY_ADDRESS,
		(size_t)g.shm_size, B_NO_LOCK,
		B_READ_AREA | B_WRITE_AREA | B_CLONEABLE_AREA);
	if (g.shm_area < 0) {
		report("SEC-11", "NOT_REPRODUCED", "create_area failed");
		return;
	}
	venus_shm_init(g.shm, g.shm_size, VENUS_CLIENT_RING_SIZE);

	ensure_default_socket_dir();
	unlink(VENUS_CTRL_DEFAULT_SOCKET);
	g.lfd = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", VENUS_CTRL_DEFAULT_SOCKET);
	if (bind(g.lfd, (struct sockaddr*)&addr, sizeof(addr)) != 0 ||
	    listen(g.lfd, 4) != 0) {
		delete_area(g.shm_area);
		report("SEC-11", "NOT_REPRODUCED", "bind default socket failed");
		return;
	}
	pthread_create(&g.tid, NULL, video_guest_thread, &g);

	VenusVideoBridge* bridge = VenusVideoBridge::Create(AV_CODEC_ID_H264,
		640, 360, NULL, 0);
	if (bridge == NULL) {
		g.stop = 1;
		shutdown(g.lfd, SHUT_RDWR);
		pthread_join(g.tid, NULL);
		close(g.lfd);
		unlink(VENUS_CTRL_DEFAULT_SOCKET);
		delete_area(g.shm_area);
		report("SEC-11", "NOT_REPRODUCED", "VenusVideoBridge::Create returned NULL");
		return;
	}

	uint8_t pkt[16] = { 0, 0, 0, 1, 0x65 };
	AVFrame frame;
	memset(&frame, 0, sizeof(frame));
	bool ready = false;

	g.decode_case = 0;
	status_t st_a = bridge->DecodePacket(pkt, sizeof(pkt), 1, false, false, false,
		&frame, &ready, NULL, NULL);
	bool case_a = (st_a == B_OK && ready &&
		(uintptr_t)(frame.data[1] - frame.data[0]) == 0xFFFFFFFFULL &&
		frame.linesize[1] < 0);

	g.decode_case = 1;
	ready = false;
	status_t st_b = bridge->DecodePacket(pkt, sizeof(pkt), 2, true, false, false,
		&frame, &ready, NULL, NULL);
	bool case_b = (st_b == B_OK && ready && frame.linesize[0] == 0x1000000);

	g.decode_case = 2;
	ready = false;
	status_t st_c = bridge->FlushDrain(true, false, false, &frame, &ready, NULL, NULL);
	bool case_c = (st_c == B_OK && ready && frame.width == (int)0x40000001U);

	delete bridge;
	g.stop = 1;
	shutdown(g.lfd, SHUT_RDWR);
	if (g.cfd >= 0)
		shutdown(g.cfd, SHUT_RDWR);
	pthread_join(g.tid, NULL);
	close(g.lfd);
	unlink(VENUS_CTRL_DEFAULT_SOCKET);
	delete_area(g.shm_area);

	if (case_a || case_b || case_c) {
		char detail[256];
		snprintf(detail, sizeof(detail),
			"VenusVideoBridge accepted nv12_uv_off_4GiB_neg_stride=%s bgra_16MiB_stride=%s flush_width_0x40000001_wrap=%s",
			case_a ? "YES" : "NO", case_b ? "YES" : "NO", case_c ? "YES" : "NO");
		report("SEC-11", "REPRODUCED", detail);
	} else {
		report("SEC-11", "HARDENED", "VenusVideoBridge rejected all malformed decoded frames");
	}
}

/* -------------------------------------------------------------------------- */
/* SEC-46: power_daemon lid_monitor.cpp Weak PID Check & 64-to-32 Truncation  */
/* -------------------------------------------------------------------------- */

static bool
write_pid_file(const char* text)
{
	mkdir("/var/run", 0755);
	unlink("/var/run/gpu_microvm.pid");
	int fd = open("/var/run/gpu_microvm.pid",
		O_WRONLY | O_CREAT | O_EXCL, 0644);
	if (fd < 0)
		return false;
	ssize_t n = write(fd, text, strlen(text));
	close(fd);
	return n == (ssize_t)strlen(text);
}

static pid_t
spawn_unrelated_decoy(void)
{
	pid_t pid = fork();
	if (pid == 0) {
		/* Compound command prevents /bin/sh from exec-replacing itself so team_info.args keeps "gpu_microvm" */
		execl("/bin/sh", "/bin/sh", "-c", "sleep 30; echo gpu_microvm", (char*)NULL);
		_exit(127);
	}
	snooze(150000);
	return pid;
}

static void
test_sec_46(void)
{
	bool wrong_proc_killed = false;
	int sig_a = 0;
	char args_sample[64] = "";
	pid_t decoy_a = spawn_unrelated_decoy();
	if (decoy_a > 0) {
		team_info ti;
		if (get_team_info((team_id)decoy_a, &ti) == B_OK)
			strlcpy(args_sample, ti.args, sizeof(args_sample));
		char buf[64];
		snprintf(buf, sizeof(buf), "%d\n", (int)decoy_a);
		if (write_pid_file(buf)) {
			bool ret = signal_gpu_microvm_power(true);
			int wst = 0;
			for (int i = 0; i < 20; i++) {
				if (waitpid(decoy_a, &wst, WNOHANG) == decoy_a) {
					if (WIFSIGNALED(wst))
						sig_a = WTERMSIG(wst);
					break;
				}
				snooze(25000);
			}
			if (ret && sig_a == SIGUSR1)
				wrong_proc_killed = true;
			else {
				kill(decoy_a, SIGKILL);
				waitpid(decoy_a, NULL, 0);
			}
		} else {
			kill(decoy_a, SIGKILL);
			waitpid(decoy_a, NULL, 0);
		}
	}

	bool trunc_killed = false;
	int sig_b = 0;
	pid_t decoy_b = spawn_unrelated_decoy();
	if (decoy_b > 0) {
		long long big_pid = (1LL << 32) | (long long)(uint32_t)decoy_b;
		char buf[64];
		snprintf(buf, sizeof(buf), "%lld\n", big_pid);
		if (write_pid_file(buf)) {
			bool ret = signal_gpu_microvm_power(true);
			int wst = 0;
			for (int i = 0; i < 20; i++) {
				if (waitpid(decoy_b, &wst, WNOHANG) == decoy_b) {
					if (WIFSIGNALED(wst))
						sig_b = WTERMSIG(wst);
					break;
				}
				snooze(25000);
			}
			if (ret && sig_b == SIGUSR1)
				trunc_killed = true;
			else {
				kill(decoy_b, SIGKILL);
				waitpid(decoy_b, NULL, 0);
			}
		} else {
			kill(decoy_b, SIGKILL);
			waitpid(decoy_b, NULL, 0);
		}
	}

	unlink("/var/run/gpu_microvm.pid");

	char detail[256];
	snprintf(detail, sizeof(detail),
		"unrelated_/bin/sh(args='%s')_killed_by_strstr=%s(sig=%d) 64_to_32_strtol_trunc_killed=%s(sig=%d)",
		args_sample, wrong_proc_killed ? "YES" : "NO", sig_a,
		trunc_killed ? "YES" : "NO", sig_b);
	report("SEC-46", (wrong_proc_killed || trunc_killed) ? "REPRODUCED" : "HARDENED",
		detail);
}

/* -------------------------------------------------------------------------- */
/* SEC-54 & SEC-63 (audio): VenusAudioNode & VenusAudioAddOn                  */
/* -------------------------------------------------------------------------- */

class TestVenusAudioNode : public VenusAudioNode {
public:
	TestVenusAudioNode(VenusAudioAddOn* addOn, const char* name,
		int32 internalID, uint32 deviceID, uint32 maxChannels,
		uint32 ratesMask, BMessage* config)
		: BMediaNode(name),
		  VenusAudioNode(addOn, name, internalID, deviceID, maxChannels,
			ratesMask, config) {}

	void CallHandleEvent(const media_timed_event* ev)
	{
		HandleEvent(ev, 0, false);
	}
	bigtime_t GetEvLatency() const { return EventLatency(); }
};

struct mock_audio_guest {
	char sock[108];
	int lfd;
	void* shm;
	area_id shm_area;
	uint64_t shm_size;
	volatile int stop;
	volatile uint32_t rsp_stream_id;
	volatile uint32_t rsp_latency_us;
	volatile int open_rpc_count;
	pthread_t tid;
};

static void*
audio_guest_thread(void* arg)
{
	mock_audio_guest* g = (mock_audio_guest*)arg;
	struct venus_shm_header* hdr = (struct venus_shm_header*)g->shm;
	struct venus_shm_layout layout;
	memset(&layout, 0, sizeof(layout));
	struct venus_ring_view h2g, g2h;
	memset(&h2g, 0, sizeof(h2g));
	memset(&g2h, 0, sizeof(g2h));

	int cfd = -1;
	uint8_t rx[4096];
	while (!g->stop) {
		if (cfd < 0) {
			struct pollfd pfd = { g->lfd, POLLIN, 0 };
			if (poll(&pfd, 1, 30) <= 0)
				continue;
			cfd = accept(g->lfd, NULL, NULL);
			if (cfd < 0)
				continue;
			struct venus_ctrl_msg req;
			if (recv(cfd, &req, sizeof(req), MSG_WAITALL) != (ssize_t)sizeof(req)) {
				close(cfd);
				cfd = -1;
				continue;
			}
			venus_shm_init(g->shm, g->shm_size, VENUS_CLIENT_RING_SIZE);
			venus_shm_validate_layout(hdr, g->shm_size, &layout);
			venus_ring_bind_h2g_layout(hdr, &layout, false, &h2g);
			venus_ring_bind_g2h_layout(hdr, &layout, true, &g2h);

			struct venus_ctrl_msg rsp;
			memset(&rsp, 0, sizeof(rsp));
			rsp.magic = VENUS_CTRL_MAGIC;
			rsp.type = VENUS_CTRL_ATTACH_RSP;
			rsp.status = VENUS_OK;
			rsp.area_id = (int32_t)g->shm_area;
			rsp.shm_size = g->shm_size;
			rsp.shm_gpa = 0xD0000000ULL;
			rsp.channel_id = 1;
			(void)send(cfd, &rsp, sizeof(rsp), MSG_NOSIGNAL);
			continue;
		}

		uint8_t drain[64];
		ssize_t dn = recv(cfd, drain, sizeof(drain), MSG_DONTWAIT);
		if (dn == 0) {
			close(cfd);
			cfd = -1;
			continue;
		}
		struct venus_msg_header req;
		if (venus_ring_pop(&h2g, &req, rx, sizeof(rx)) != VENUS_OK) {
			snooze(500);
			continue;
		}
		struct venus_msg_header rh;
		memset(&rh, 0, sizeof(rh));
		rh.request_id = req.request_id;
		rh.ctx_id = req.ctx_id;
		bool nn = false;

		if (req.opcode == VENUS_CMD_HELLO) {
			struct venus_rsp_hello hr;
			memset(&hr, 0, sizeof(hr));
			hr.protocol_version = VENUS_PROTOCOL_VERSION;
			hr.server_features = VENUS_FEAT_HDMI_AUDIO;
			hr.max_contexts = 16;
			rh.opcode = VENUS_RSP_HELLO;
			venus_ring_push(&g2h, &rh, &hr, sizeof(hr), &nn);
		} else if (req.opcode == VENUS_CMD_AUDIO_QUERY) {
			struct venus_rsp_audio_query aq;
			memset(&aq, 0, sizeof(aq));
			aq.device_count = 1;
			aq.hw_audio_active = 1;
			aq.devices[0].device_id = 1;
			aq.devices[0].connected = 1;
			aq.devices[0].max_channels = 2;
			aq.devices[0].rates_mask = VENUS_AUDIO_RATE_48000;
			snprintf(aq.devices[0].name, sizeof(aq.devices[0].name), "MockHDMI");
			rh.opcode = VENUS_RSP_AUDIO_QUERY;
			venus_ring_push(&g2h, &rh, &aq, sizeof(aq), &nn);
		} else if (req.opcode == VENUS_CMD_AUDIO_OPEN) {
			g->open_rpc_count++;
			struct venus_rsp_audio_open ao;
			memset(&ao, 0, sizeof(ao));
			ao.stream_id = g->rsp_stream_id;
			ao.latency_us = g->rsp_latency_us;
			rh.opcode = VENUS_RSP_AUDIO_OPEN;
			venus_ring_push(&g2h, &rh, &ao, sizeof(ao), &nn);
		} else {
			rh.opcode = VENUS_RSP_GENERIC;
			venus_ring_push(&g2h, &rh, NULL, 0, &nn);
		}
		uint8_t b = 1;
		(void)send(cfd, &b, 1, MSG_NOSIGNAL | MSG_DONTWAIT);
	}
	if (cfd >= 0)
		close(cfd);
	return NULL;
}

static void
run_audio_tests(bool do_sec54, bool* out_env_honored, bool* out_nan_accepted)
{
	char envSock[108];
	snprintf(envSock, sizeof(envSock), "/tmp/vsec54_env_%ld.sock", (long)getpid());
	setenv("VENUS_SOCKET", envSock, 1);
	setenv("RENKU_VENUS_SOCKET", envSock, 1);

	mock_audio_guest g;
	memset(&g, 0, sizeof(g));
	g.lfd = -1;
	g.shm_size = 2ULL << 20;
	snprintf(g.sock, sizeof(g.sock), "%s", VENUS_CTRL_DEFAULT_SOCKET);
	ensure_default_socket_dir();
	unlink(g.sock);
	g.shm_area = create_area("sec54_shm", &g.shm, B_ANY_ADDRESS,
		(size_t)g.shm_size, B_NO_LOCK,
		B_READ_AREA | B_WRITE_AREA | B_CLONEABLE_AREA);
	venus_shm_init(g.shm, g.shm_size, VENUS_CLIENT_RING_SIZE);

	g.lfd = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", g.sock);
	(void)bind(g.lfd, (struct sockaddr*)&addr, sizeof(addr));
	(void)listen(g.lfd, 4);
	pthread_create(&g.tid, NULL, audio_guest_thread, &g);

	VenusAudioAddOn addOn(-1);
	*out_env_honored = (strcmp(addOn.SocketPath(), envSock) == 0);
	unsetenv("VENUS_SOCKET");
	unsetenv("RENKU_VENUS_SOCKET");

	BMessage cfg;
	cfg.AddFloat("gain_db", NAN);
	TestVenusAudioNode* node = new TestVenusAudioNode(&addOn, "sec54-node",
		0, 1, 2, VENUS_AUDIO_RATE_48000, &cfg);
	BMessage outCfg;
	node->GetConfigurationFor(&outCfg);
	float outGain = 0.0f;
	outCfg.FindFloat("gain_db", &outGain);
	*out_nan_accepted = isnan(outGain);

	if (do_sec54) {
		media_input input;
		int32 cookie = 0;
		node->GetNextInput(&cookie, &input);
		media_source src(1, 1);
		media_format fmt = input.format;
		media_input connectedInput;
		node->Connected(src, input.destination, fmt, &connectedInput);

		g.rsp_stream_id = 0;
		g.rsp_latency_us = 20000U;
		g.open_rpc_count = 0;
		media_timed_event startEv(0, BTimedEventQueue::B_START, NULL, 0);
		node->CallHandleEvent(&startEv);
		node->CallHandleEvent(&startEv);
		bool stream0_storm = (g.open_rpc_count >= 2);

		media_timed_event stopEv(0, BTimedEventQueue::B_STOP, NULL, 0);
		node->CallHandleEvent(&stopEv);

		g.rsp_stream_id = 1;
		g.rsp_latency_us = 0xFFFFFFFFU;
		node->CallHandleEvent(&startEv);
		bigtime_t ev_latency = node->GetEvLatency();
		bool latency_unclamped = (ev_latency > 500000LL || ev_latency < 1000LL);

		node->Disconnected(src, input.destination);

		char detail[256];
		snprintf(detail, sizeof(detail),
			"stream_id_0_repeated_AUDIO_OPEN=%s(open_rpcs=%d) unclamped_latency_us=%lld(expected<=500000)",
			stream0_storm ? "YES" : "NO", g.open_rpc_count,
			(long long)ev_latency);
		report("SEC-54", (stream0_storm || latency_unclamped) ? "REPRODUCED" : "HARDENED",
			detail);
	}

	delete node;
	g.stop = 1;
	shutdown(g.lfd, SHUT_RDWR);
	pthread_join(g.tid, NULL);
	close(g.lfd);
	unlink(g.sock);
	delete_area(g.shm_area);
}

/* -------------------------------------------------------------------------- */
/* SEC-33, SEC-35, SEC-36, SEC-50, SEC-63 (app_server): VenusHWInterface      */
/* -------------------------------------------------------------------------- */

class TestVenusHW : public VenusHWInterface {
public:
	TestVenusHW() : VenusHWInterface(0) {}
	void LockOverlays() { fFloatingOverlaysLock.Lock(); }
	void UnlockOverlays() { fFloatingOverlaysLock.Unlock(); }
};

class GuardedGray1Cursor : public ServerCursor {
public:
	GuardedGray1Cursor(uint8* customBuf)
		: ServerCursor(BRect(0, 0, 63, 63), B_GRAY1, 0, BPoint(0, 0)),
		  fOrigBuf(fBuffer)
	{
		fBuffer = customBuf;
	}
	virtual ~GuardedGray1Cursor()
	{
		fBuffer = fOrigBuf;
	}
private:
	uint8* fOrigBuf;
};

struct mock_kms_guest {
	char sock[108];
	int lfd;
	void* shm;
	area_id shm_area;
	uint64_t shm_size;
	volatile int stop;
	volatile int connect_count;
	volatile uint64_t last_cursor_shm_off;
	volatile uint32_t last_present_overlay_cnt;
	volatile uint32_t last_present_owner_ch[VENUS_KMS_MAX_OVERLAYS];
	volatile int color_cmd_count;
	volatile uint32_t last_color_temp;
	pthread_t tid;
};

static void*
kms_guest_thread(void* arg)
{
	mock_kms_guest* g = (mock_kms_guest*)arg;
	struct venus_shm_header* hdr = (struct venus_shm_header*)g->shm;
	struct venus_shm_layout layout;
	memset(&layout, 0, sizeof(layout));
	struct venus_ring_view h2g, g2h;
	memset(&h2g, 0, sizeof(h2g));
	memset(&g2h, 0, sizeof(g2h));
	int cfd = -1;
	uint8_t rx[8192];

	while (!g->stop) {
		if (cfd < 0) {
			struct pollfd pfd = { g->lfd, POLLIN, 0 };
			if (poll(&pfd, 1, 25) <= 0)
				continue;
			cfd = accept(g->lfd, NULL, NULL);
			if (cfd < 0)
				continue;
			struct venus_ctrl_msg req;
			if (recv(cfd, &req, sizeof(req), MSG_WAITALL) != (ssize_t)sizeof(req)) {
				close(cfd);
				cfd = -1;
				continue;
			}
			g->connect_count++;
			venus_shm_init(g->shm, g->shm_size, VENUS_CLIENT_RING_SIZE);
			venus_shm_validate_layout(hdr, g->shm_size, &layout);
			venus_ring_bind_h2g_layout(hdr, &layout, false, &h2g);
			venus_ring_bind_g2h_layout(hdr, &layout, true, &g2h);

			struct venus_ctrl_msg rsp;
			memset(&rsp, 0, sizeof(rsp));
			rsp.magic = VENUS_CTRL_MAGIC;
			rsp.type = VENUS_CTRL_ATTACH_RSP;
			rsp.status = VENUS_OK;
			rsp.area_id = (int32_t)g->shm_area;
			rsp.shm_size = g->shm_size;
			rsp.shm_gpa = 0xD0000000ULL;
			rsp.channel_id = 0;
			rsp.channel_class = VENUS_CHAN_FLAG_KMS | VENUS_CHAN_FLAG_PRIVILEGED;
			(void)send(cfd, &rsp, sizeof(rsp), MSG_NOSIGNAL);
			continue;
		}

		uint8_t drain[64];
		ssize_t dn = recv(cfd, drain, sizeof(drain), MSG_DONTWAIT);
		if (dn == 0) {
			close(cfd);
			cfd = -1;
			continue;
		}

		struct venus_msg_header req;
		if (venus_ring_pop(&h2g, &req, rx, sizeof(rx)) != VENUS_OK) {
			snooze(500);
			continue;
		}
		struct venus_msg_header rh;
		memset(&rh, 0, sizeof(rh));
		rh.request_id = req.request_id;
		rh.ctx_id = req.ctx_id;
		bool nn = false;

		if (req.opcode == VENUS_CMD_HELLO) {
			struct venus_rsp_hello hr;
			memset(&hr, 0, sizeof(hr));
			hr.protocol_version = VENUS_PROTOCOL_VERSION;
			hr.server_features = VENUS_FEAT_KMS_DISPLAY
				| VENUS_FEAT_VRAM_COMPOSITE | VENUS_FEAT_KMS_COLOR_MGMT;
			hr.max_contexts = 16;
			snprintf(hr.device_name, sizeof(hr.device_name), "MockKMS");
			rh.opcode = VENUS_RSP_HELLO;
			venus_ring_push(&g2h, &rh, &hr, sizeof(hr), &nn);
		} else if (req.opcode == VENUS_CMD_KMS_GET_CONFIG) {
			struct venus_rsp_kms_get_config cfg;
			memset(&cfg, 0, sizeof(cfg));
			cfg.output_count = 1;
			snprintf(cfg.driver_name, sizeof(cfg.driver_name), "mock-kms");
			cfg.outputs[0].output_id = 0;
			cfg.outputs[0].connector_id = 1;
			snprintf(cfg.outputs[0].name, sizeof(cfg.outputs[0].name), "HDMI-A-1");
			cfg.outputs[0].current_mode.width = 640U;
			cfg.outputs[0].current_mode.height = 480U;
			cfg.outputs[0].current_mode.refresh_mhz = 60000U;
			cfg.outputs[0].mode_count = 1;
			cfg.outputs[0].modes[0] = cfg.outputs[0].current_mode;
			rh.opcode = VENUS_RSP_KMS_GET_CONFIG;
			venus_ring_push(&g2h, &rh, &cfg, sizeof(cfg), &nn);
		} else if (req.opcode == VENUS_CMD_KMS_SET_CURSOR) {
			if (req.payload_size >= sizeof(struct venus_cmd_kms_set_cursor)) {
				struct venus_cmd_kms_set_cursor cc;
				memcpy(&cc, rx, sizeof(cc));
				g->last_cursor_shm_off = cc.cursor_shm_offset;
			}
			rh.opcode = VENUS_RSP_GENERIC;
			venus_ring_push(&g2h, &rh, NULL, 0, &nn);
		} else if (req.opcode == VENUS_CMD_KMS_PRESENT_FRAME) {
			if (req.payload_size >= sizeof(struct venus_cmd_kms_present_frame)) {
				struct venus_cmd_kms_present_frame pf;
				memcpy(&pf, rx, sizeof(pf));
				g->last_present_overlay_cnt = pf.overlay_count;
				for (uint32_t i = 0; i < VENUS_KMS_MAX_OVERLAYS; i++)
					g->last_present_owner_ch[i] = pf.overlays[i].owner_ch;
			}
			struct venus_rsp_kms_present_frame pr;
			memset(&pr, 0, sizeof(pr));
			pr.frame_seq = 1;
			rh.opcode = VENUS_RSP_KMS_PRESENT_FRAME;
			venus_ring_push(&g2h, &rh, &pr, sizeof(pr), &nn);
		} else if (req.opcode == VENUS_CMD_KMS_SET_COLOR) {
			if (req.payload_size >= sizeof(struct venus_cmd_kms_set_color)) {
				struct venus_cmd_kms_set_color cc;
				memcpy(&cc, rx, sizeof(cc));
				g->color_cmd_count++;
				g->last_color_temp = cc.color_temp_k;
			}
			rh.opcode = VENUS_RSP_GENERIC;
			venus_ring_push(&g2h, &rh, NULL, 0, &nn);
		} else {
			rh.opcode = VENUS_RSP_GENERIC;
			venus_ring_push(&g2h, &rh, NULL, 0, &nn);
		}
		uint8_t b = 1;
		(void)send(cfd, &b, 1, MSG_NOSIGNAL | MSG_DONTWAIT);
	}
	if (cfd >= 0)
		close(cfd);
	return NULL;
}

static void
kms_guest_start(mock_kms_guest* g, const char* tag, bool useDefaultSock)
{
	memset(g, 0, sizeof(*g));
	g->lfd = -1;
	g->shm_size = 16ULL << 20;
	if (useDefaultSock) {
		ensure_default_socket_dir();
		snprintf(g->sock, sizeof(g->sock), "%s", VENUS_CTRL_DEFAULT_SOCKET);
	} else {
		snprintf(g->sock, sizeof(g->sock), "/tmp/vsec_app_%s_%ld.sock",
			tag, (long)getpid());
	}
	unlink(g->sock);
	g->shm_area = create_area("sec_app_shm", &g->shm, B_ANY_ADDRESS,
		(size_t)g->shm_size, B_NO_LOCK,
		B_READ_AREA | B_WRITE_AREA | B_CLONEABLE_AREA);
	venus_shm_init(g->shm, g->shm_size, VENUS_CLIENT_RING_SIZE);
	g->lfd = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", g->sock);
	(void)bind(g->lfd, (struct sockaddr*)&addr, sizeof(addr));
	(void)listen(g->lfd, 4);
	pthread_create(&g->tid, NULL, kms_guest_thread, g);
}

static void
kms_guest_stop(mock_kms_guest* g)
{
	g->stop = 1;
	shutdown(g->lfd, SHUT_RDWR);
	pthread_join(g->tid, NULL);
	close(g->lfd);
	unlink(g->sock);
	delete_area(g->shm_area);
}

struct sec36_ctx {
	TestVenusHW* hw;
	ServerCursor* cursor;
};

static void*
sec36_thread_b(void* arg)
{
	sec36_ctx* c = (sec36_ctx*)arg;
	/* VenusHWInterface::SetCursor acquires fClientLock(R) FIRST, then calls IsCursorVisible()/CursorPosition() -> fFloatingOverlaysLock! */
	c->hw->SetCursor(c->cursor);
	return NULL;
}

static void*
sec36_thread_c(void* arg)
{
	sec36_ctx* c = (sec36_ctx*)arg;
	/*
	 * SetMode() immediately acquires AutoWriteLocker _(this) then
	 * AutoWriteLocker clientWrite(fClientLock) without waiting on
	 * _StopHotplugWatcher(), queueing a pending writer on fClientLock
	 * behind Thread B's ReadLock and starving Thread A's ReadLock.
	 */
	display_mode mode;
	memset(&mode, 0, sizeof(mode));
	mode.virtual_width = 640;
	mode.virtual_height = 480;
	mode.timing.h_display = 640;
	mode.timing.v_display = 480;
	(void)c->hw->SetMode(mode);
	return NULL;
}

static void
run_appserver_tests(bool do_33, bool do_35, bool do_36, bool do_50,
	bool do_63, bool audio_env_honored, bool audio_nan_accepted)
{
	if (do_35) {
		uint8 dummy4k[4096];
		VenusBuffer vb;
		vb.SetTo(dummy4k, 0x40000001U, 1U, 4U, B_RGBA32);
		status_t st = vb.InitCheck();
		char detail[160];
		snprintf(detail, sizeof(detail),
			"VenusBuffer::SetTo(w=0x40000001,h=1,bpr=4) passed InitCheck()=%d (B_OK=0) via 32-bit width*4 wrap",
			(int)st);
		report("SEC-35", (st == B_OK) ? "REPRODUCED" : "HARDENED", detail);
	}

	/* Run fork-based SEC-36 BEFORE creating parent's BAR2 area (avoids Haiku COW area fork) */
	if (do_36) {
		bool deadlocked = false;
		int child_exit = -1;
		pid_t pid = fork();
		if (pid == 0) {
			alarm(2);
			mock_kms_guest g36;
			kms_guest_start(&g36, "sec36", true);
			unsetenv("RENKU_VENUS_SOCKET");
			TestVenusHW hw36;
			if (hw36.Initialize() != B_OK) {
				kms_guest_stop(&g36);
				_exit(21);
			}
			ServerCursorReference c36(
				new ServerCursor(BRect(0, 0, 15, 15), B_RGBA32, 0, BPoint(0, 0)), true);

			sec36_ctx ctx = { &hw36, c36.Get() };
			hw36.LockOverlays();
			pthread_t tb, tc;
			pthread_create(&tb, NULL, sec36_thread_b, &ctx);
			snooze(50000);
			pthread_create(&tc, NULL, sec36_thread_c, &ctx);
			snooze(50000);
			(void)hw36.SupportsHardware3DOverlays();

			hw36.UnlockOverlays();
			pthread_join(tb, NULL);
			pthread_join(tc, NULL);
			hw36.SetCursor(NULL);
			hw36.Shutdown();
			kms_guest_stop(&g36);
			_exit(0);
		}
		int wst = 0;
		waitpid(pid, &wst, 0);
		if (WIFSIGNALED(wst) && WTERMSIG(wst) == SIGALRM)
			deadlocked = true;
		else if (WIFEXITED(wst))
			child_exit = WEXITSTATUS(wst);
		char detail[160];
		snprintf(detail, sizeof(detail),
			"3_thread_fFloatingOverlaysLock_vs_fClientLock_inversion_deadlocked_2s=%s(exit=%d)",
			deadlocked ? "YES" : "NO", child_exit);
		report("SEC-36", deadlocked ? "REPRODUCED"
			: (child_exit == 0 ? "HARDENED" : "NOT_REPRODUCED"), detail);
	}

	/* Run fork-based SEC-33 guard-page test BEFORE creating parent's BAR2 area */
	bool sec33_guard_segv = false;
	int sec33_sig = 0;
	if (do_33) {
		pid_t pid = fork();
		if (pid == 0) {
			mock_kms_guest g33;
			kms_guest_start(&g33, "sec33g", true);
			unsetenv("RENKU_VENUS_SOCKET");
			TestVenusHW hw33;
			if (hw33.Initialize() != B_OK) {
				kms_guest_stop(&g33);
				_exit(22);
			}
			uint8* pages = (uint8*)mmap(NULL, 8192, PROT_READ | PROT_WRITE,
				MAP_PRIVATE | MAP_ANON, -1, 0);
			if (pages == MAP_FAILED)
				_exit(20);
			mprotect(pages + 4096, 4096, PROT_NONE);
			ServerCursorReference gcur(
				new GuardedGray1Cursor(pages + 4096 - 512), true);
			hw33.SetCursor(gcur.Get());
			hw33.SetCursor(NULL);
			hw33.Shutdown();
			kms_guest_stop(&g33);
			_exit(0);
		}
		int wst = 0;
		waitpid(pid, &wst, 0);
		if (WIFSIGNALED(wst)) {
			sec33_sig = WTERMSIG(wst);
			if (sec33_sig == SIGSEGV || sec33_sig == SIGBUS)
				sec33_guard_segv = true;
		}
	}

	if (!do_33 && !do_50 && !do_63)
		return;

	/* Explicitly test whether uid=0 VenusHWInterface honors RENKU_VENUS_SOCKET */
	bool app_env_honored = false;
	if (do_63) {
		unlink(VENUS_CTRL_DEFAULT_SOCKET);
		mock_kms_guest gEnv;
		kms_guest_start(&gEnv, "env63", false);
		setenv("RENKU_VENUS_SOCKET", gEnv.sock, 1);
		TestVenusHW hwEnv;
		status_t envSt = hwEnv.Initialize();
		if (envSt == B_OK) {
			app_env_honored = true;
			hwEnv.Shutdown();
		} else if (gEnv.connect_count >= 1) {
			app_env_honored = true;
		}
		unsetenv("RENKU_VENUS_SOCKET");
		kms_guest_stop(&gEnv);
	}

	mkdir("/boot/system/settings/venus", 0755);
	const char* colorPath = "/boot/system/settings/venus/color.conf";
	unlink(colorPath);
	int cfd = open(colorPath, O_WRONLY | O_CREAT | O_TRUNC, 0666);
	if (cfd >= 0) {
		const char* txt = "TEMP=3400\nGAMMA=1.00\n";
		(void)write(cfd, txt, strlen(txt));
		close(cfd);
		chmod(colorPath, 0666);
	}

	mock_kms_guest g;
	kms_guest_start(&g, "main", true);
	unsetenv("RENKU_VENUS_SOCKET");

	TestVenusHW hw;
	status_t initSt = hw.Initialize();
	if (initSt != B_OK) {
		kms_guest_stop(&g);
		unlink(colorPath);
		if (do_33) report("SEC-33", "NOT_REPRODUCED", "VenusHWInterface::Initialize failed");
		if (do_50) report("SEC-50", "NOT_REPRODUCED", "VenusHWInterface::Initialize failed");
		if (do_63) report("SEC-63", "NOT_REPRODUCED", "VenusHWInterface::Initialize failed");
		return;
	}
	snooze(150000);

	if (do_33) {
		uint8 cursor_and_canary[1024];
		memset(cursor_and_canary, 0x11, 512);
		for (int i = 512; i < 1024; i += 4) {
			cursor_and_canary[i + 0] = 0xEF;
			cursor_and_canary[i + 1] = 0xBE;
			cursor_and_canary[i + 2] = 0xAD;
			cursor_and_canary[i + 3] = 0xDE;
		}
		ServerCursorReference curLeak(new GuardedGray1Cursor(cursor_and_canary), true);
		hw.SetCursor(curLeak.Get());
		bool leaked_canary = false;
		if (g.last_cursor_shm_off != 0 && g.last_cursor_shm_off + 16384 <= g.shm_size) {
			const uint8* blob = (const uint8*)g.shm + g.last_cursor_shm_off;
			const uint8* oob = blob + 63 * 256 + 8;
			if (oob[0] == 0xEF && oob[1] == 0xBE && oob[2] == 0xAD && oob[3] == 0xDE)
				leaked_canary = true;
		}
		hw.SetCursor(NULL);

		char detail[256];
		snprintf(detail, sizeof(detail),
			"64x64_B_GRAY1_SetCursor_leaked_0xDEADBEEF_into_BAR2_SHM=%s guard_page_SIGSEGV=%s(sig=%d)",
			leaked_canary ? "YES" : "NO", sec33_guard_segv ? "YES" : "NO", sec33_sig);
		report("SEC-33", (leaked_canary || sec33_guard_segv) ? "REPRODUCED" : "HARDENED",
			detail);
	}

	if (do_50) {
		HWInterface::HardwareOverlay3D ovs[VENUS_KMS_MAX_OVERLAYS];
		memset(ovs, 0, sizeof(ovs));
		for (uint32 i = 0; i < VENUS_KMS_MAX_OVERLAYS; i++) {
			ovs[i].imageId = 100U + i;
			ovs[i].flags = VENUS_KMS_OVERLAY_SRC_SCANOUT_TOKEN;
			ovs[i].dstX = (int32)(i * 10);
			ovs[i].dstY = 0;
			ovs[i].dstW = 8;
			ovs[i].dstH = 8;
			ovs[i].srcW = 8;
			ovs[i].srcH = 8;
			ovs[i].zOrder = i;
		}
		hw.SyncHardware3DOverlays(ovs, VENUS_KMS_MAX_OVERLAYS);
		hw.Invalidate(BRect(0, 0, 63, 63));
		uint32 unownedCnt = g.last_present_overlay_cnt;
		bool owner0 = (unownedCnt > 0 && g.last_present_owner_ch[0] == 0);

		/* Also verify authenticated team->channel binding and per-team cap (<=4) */
		struct venus_shm_header* hdr = (struct venus_shm_header*)g.shm;
		hdr->channel_dir.magic = VENUS_CHAN_DIR_MAGIC;
		hdr->channel_dir.version = 1U;
		hdr->channel_dir.max_channels = VENUS_MAX_CHANNELS;
		hdr->channel_dir.slots[3].channel_id = 3;
		hdr->channel_dir.slots[3].peer_pid = 4242U;
		venus_atomic_store_rel(&hdr->channel_dir.slots[3].host_state,
			VENUS_CHAN_STATE_ACTIVE);
		venus_atomic_store_rel(&hdr->channel_dir.active_mask, 1U | (1U << 3));

		for (uint32 i = 0; i < VENUS_KMS_MAX_OVERLAYS; i++)
			ovs[i].ownerTeam = 4242;
		hw.SyncHardware3DOverlays(ovs, VENUS_KMS_MAX_OVERLAYS);
		hw.Invalidate(BRect(0, 0, 63, 63));
		bool badOwned = (g.last_present_overlay_cnt > 4
			|| g.last_present_overlay_cnt == 0
			|| g.last_present_owner_ch[0] != 3);

		char detail[256];
		snprintf(detail, sizeof(detail),
			"unowned_cnt=%u owned_cnt=%u/8_owner_ch[0]=%u(expected<=4,ch=3)",
			unownedCnt, g.last_present_overlay_cnt,
			g.last_present_owner_ch[0]);
		report("SEC-50", (owner0 || badOwned) ? "REPRODUCED" : "HARDENED", detail);
	}

	if (do_63) {
		bool mode0666_applied = (g.color_cmd_count > 0 && g.last_color_temp == 3400U);
		char detail[256];
		snprintf(detail, sizeof(detail),
			"uid0_RENKU_VENUS_SOCKET=%s mode_0666_color_conf_applied=%s(temp=%uK) uid0_VENUS_SOCKET=%s audio_NaN_gain_db=%s",
			app_env_honored ? "YES" : "NO",
			mode0666_applied ? "YES" : "NO", g.last_color_temp,
			audio_env_honored ? "YES" : "NO",
			audio_nan_accepted ? "YES" : "NO");
		report("SEC-63",
			(mode0666_applied || app_env_honored || audio_env_honored || audio_nan_accepted)
				? "REPRODUCED" : "HARDENED",
			detail);
	}

	hw.Shutdown();
	kms_guest_stop(&g);
	unlink(colorPath);
}

int
main(int argc, char** argv)
{
	signal(SIGPIPE, SIG_IGN);
	disable_debugger(1);
	if (access("/dev/misc/nvmm", F_OK) == 0)
		g_mode_tag = "A1";

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--audit") == 0) {
			g_strict = false;
		} else if (strcmp(argv[i], "--strict") == 0) {
			g_strict = true;
		} else if (strcmp(argv[i], "--only") == 0 && i + 1 < argc) {
			if (g_only_cnt < 32)
				g_only[g_only_cnt++] = argv[++i];
		} else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
			g_mode_tag = argv[++i];
		}
	}

	if (should_run("SEC-11")) test_sec_11();
	if (should_run("SEC-46")) test_sec_46();

	bool audio_env = false;
	bool audio_nan = false;
	if (should_run("SEC-54") || should_run("SEC-63"))
		run_audio_tests(should_run("SEC-54"), &audio_env, &audio_nan);

	run_appserver_tests(should_run("SEC-33"), should_run("SEC-35"),
		should_run("SEC-36"), should_run("SEC-50"), should_run("SEC-63"),
		audio_env, audio_nan);

	return (g_strict && g_reproduced > 0) ? 1 : 0;
}
