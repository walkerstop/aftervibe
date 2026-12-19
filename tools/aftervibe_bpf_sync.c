/*
 * Rooted-reference-only timing synchronizer for the Aftervibe stale-END
 * write-window qualification. It never writes target kernel memory. Three
 * kprobes coordinate through one BPF array value:
 *
 *   binder_thread_read+0xf8   -> flag=1, record inner-lock pointer
 *   binder_thread_read+0x330  -> flag=0
 *   uinput_ioctl_handler+0x22c, av_end_r* only -> wait for flag=1
 *
 * Closing the process detaches every BPF program and removes the exact probes.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <linux/unistd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#define TRACEFS "/sys/kernel/tracing"
#define MAX_CPUS 64
#define MAX_PERF_FDS (MAX_CPUS * 3)
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

struct sync_value {
	uint32_t flag;
	uint32_t pad;
	uint64_t lock_ptr;
	uint64_t start_hits;
	uint64_t waits;
	uint64_t timeouts;
	uint32_t end_done;
	uint32_t pad2;
	uint64_t complete_hits;
	uint64_t release_acks;
	uint64_t request_starts;
	uint32_t pending_waiters;
	uint32_t pad3;
	uint32_t target_tid;
	uint32_t pad4;
	uint64_t completion_at;
	uint64_t completion_qwords[4];
	uint64_t request_at;
};

static volatile sig_atomic_t stopping;
static int perf_fds[MAX_PERF_FDS];
static int perf_count;

static int sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr)
{
	return (int)syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

static int perf_event_open(struct perf_event_attr *attr, int cpu)
{
	return (int)syscall(__NR_perf_event_open, attr, -1, cpu, -1,
			PERF_FLAG_FD_CLOEXEC);
}

#define I(CODE, DST, SRC, OFF, IMM) \
	((struct bpf_insn){ .code = (CODE), .dst_reg = (DST), .src_reg = (SRC), \
		.off = (OFF), .imm = (IMM) })
#define MOV64_IMM(DST, IMM) I(BPF_ALU64 | BPF_MOV | BPF_K, DST, 0, 0, IMM)
#define MOV64_REG(DST, SRC) I(BPF_ALU64 | BPF_MOV | BPF_X, DST, SRC, 0, 0)
#define MOV32_REG(DST, SRC) I(BPF_ALU | BPF_MOV | BPF_X, DST, SRC, 0, 0)
#define ADD64_IMM(DST, IMM) I(BPF_ALU64 | BPF_ADD | BPF_K, DST, 0, 0, IMM)
#define RSH64_IMM(DST, IMM) I(BPF_ALU64 | BPF_RSH | BPF_K, DST, 0, 0, IMM)
#define LDX_MEM(SZ, DST, SRC, OFF) I(BPF_LDX | BPF_MEM | SZ, DST, SRC, OFF, 0)
#define ST_MEM(SZ, DST, OFF, IMM) I(BPF_ST | BPF_MEM | SZ, DST, 0, OFF, IMM)
#define STX_MEM(SZ, DST, SRC, OFF) I(BPF_STX | BPF_MEM | SZ, DST, SRC, OFF, 0)
#define XADD64(DST, SRC, OFF) I(BPF_STX | BPF_XADD | BPF_DW, DST, SRC, OFF, 0)
#define JMP_IMM(OP, DST, IMM, OFF) I(BPF_JMP | OP | BPF_K, DST, 0, OFF, IMM)
#define JMP_REG(OP, DST, SRC, OFF) I(BPF_JMP | OP | BPF_X, DST, SRC, OFF, 0)
#define JMP_A(OFF) I(BPF_JMP | BPF_JA, 0, 0, OFF, 0)
#define CALL(HELPER) I(BPF_JMP | BPF_CALL, 0, 0, 0, HELPER)
#define EXIT() I(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
#define LD_MAP_FD(DST, FD) \
	I(BPF_LD | BPF_DW | BPF_IMM, DST, BPF_PSEUDO_MAP_FD, 0, FD), \
	I(0, 0, 0, 0, 0)
#define LD_IMM64(DST, VALUE) \
	I(BPF_LD | BPF_DW | BPF_IMM, DST, 0, 0, (int32_t)(VALUE)), \
	I(0, 0, 0, 0, (int32_t)((uint64_t)(VALUE) >> 32))

static int create_map(void)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.map_type = BPF_MAP_TYPE_ARRAY;
	attr.key_size = sizeof(uint32_t);
	attr.value_size = sizeof(struct sync_value);
	attr.max_entries = 1;
	return sys_bpf(BPF_MAP_CREATE, &attr);
}

static int load_program(const struct bpf_insn *insns, size_t count,
		const char *name)
{
	static char log_buffer[1024 * 1024];
	static const char license[] = "GPL";
	union bpf_attr attr;
	int fd;

	memset(&attr, 0, sizeof(attr));
	memset(log_buffer, 0, sizeof(log_buffer));
	attr.prog_type = BPF_PROG_TYPE_KPROBE;
	attr.insn_cnt = (uint32_t)count;
	attr.insns = (uint64_t)(uintptr_t)insns;
	attr.license = (uint64_t)(uintptr_t)license;
	attr.log_buf = (uint64_t)(uintptr_t)log_buffer;
	attr.log_size = sizeof(log_buffer);
	attr.log_level = 1;
	strncpy((char *)attr.prog_name, name, BPF_OBJ_NAME_LEN - 1);
	fd = sys_bpf(BPF_PROG_LOAD, &attr);
	if (fd < 0)
		fprintf(stderr, "BPF_PROG_LOAD %s failed: %s\n%s\n", name,
			strerror(errno), log_buffer);
	return fd;
}

static int make_start_program(int map_fd, int target_tgid)
{
	struct bpf_insn program[] = {
		MOV64_REG(BPF_REG_6, BPF_REG_1),
		CALL(BPF_FUNC_get_current_pid_tgid),
		MOV32_REG(BPF_REG_7, BPF_REG_0),
		RSH64_IMM(BPF_REG_0, 32),
		JMP_IMM(BPF_JNE, BPF_REG_0, target_tgid, 25),
		ST_MEM(BPF_W, BPF_REG_10, -4, 0),
		LD_MAP_FD(BPF_REG_1, map_fd),
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ADD64_IMM(BPF_REG_2, -4),
		CALL(BPF_FUNC_map_lookup_elem),
		JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 18),
		MOV64_REG(BPF_REG_8, BPF_REG_0),
		LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_8, 80),
		JMP_IMM(BPF_JEQ, BPF_REG_1, 0, 8),
		JMP_REG(BPF_JNE, BPF_REG_7, BPF_REG_1, 14),
		LDX_MEM(BPF_DW, BPF_REG_3, BPF_REG_8, 128),
		ADD64_IMM(BPF_REG_3, 0x10),
		STX_MEM(BPF_DW, BPF_REG_8, BPF_REG_3, 88),
		MOV64_REG(BPF_REG_1, BPF_REG_8),
		ADD64_IMM(BPF_REG_1, 96),
		MOV64_IMM(BPF_REG_2, 32),
		CALL(BPF_FUNC_probe_read_kernel),
		MOV64_IMM(BPF_REG_1, 1),
		STX_MEM(BPF_W, BPF_REG_8, BPF_REG_1, 0),
		ST_MEM(BPF_DW, BPF_REG_8, 56, 0),
		LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_6, 8 * 8),
		STX_MEM(BPF_DW, BPF_REG_8, BPF_REG_1, 8),
		MOV64_IMM(BPF_REG_1, 1),
		XADD64(BPF_REG_8, BPF_REG_1, 16),
		MOV64_IMM(BPF_REG_0, 0),
		EXIT(),
	};
	return load_program(program, ARRAY_SIZE(program), "av_br_start");
}

static int make_stop_program(int map_fd, int target_tgid)
{
	struct bpf_insn program[] = {
		CALL(BPF_FUNC_get_current_pid_tgid),
		MOV32_REG(BPF_REG_6, BPF_REG_0),
		RSH64_IMM(BPF_REG_0, 32),
		JMP_IMM(BPF_JNE, BPF_REG_0, target_tgid, 24),
		ST_MEM(BPF_W, BPF_REG_10, -4, 0),
		LD_MAP_FD(BPF_REG_1, map_fd),
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ADD64_IMM(BPF_REG_2, -4),
		CALL(BPF_FUNC_map_lookup_elem),
		JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 17),
		MOV64_REG(BPF_REG_7, BPF_REG_0),
		LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_7, 80),
		JMP_IMM(BPF_JEQ, BPF_REG_1, 0, 1),
		JMP_REG(BPF_JNE, BPF_REG_6, BPF_REG_1, 13),
		LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_7, 72),
		JMP_IMM(BPF_JEQ, BPF_REG_1, 0, 10),
		ST_MEM(BPF_H, BPF_REG_10, -48, 0x73),
		MOV64_IMM(BPF_REG_8, 1000),
		LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_7, 56),
		JMP_IMM(BPF_JNE, BPF_REG_1, 0, 6),
		MOV64_REG(BPF_REG_1, BPF_REG_10),
		ADD64_IMM(BPF_REG_1, -48),
		MOV64_IMM(BPF_REG_2, 2),
		CALL(BPF_FUNC_trace_printk),
		ADD64_IMM(BPF_REG_8, -1),
		JMP_IMM(BPF_JNE, BPF_REG_8, 0, -8),
		ST_MEM(BPF_W, BPF_REG_7, 0, 0),
		MOV64_IMM(BPF_REG_0, 0),
		EXIT(),
	};
	return load_program(program, ARRAY_SIZE(program), "av_br_stop");
}

static int make_wait_program(int map_fd)
{
	/* little-endian "av_end_r" */
	const uint64_t racer_name = 0x725f646e655f7661ULL;
	struct bpf_insn program[] = {
		MOV64_REG(BPF_REG_1, BPF_REG_10),
		ADD64_IMM(BPF_REG_1, -32),
		MOV64_IMM(BPF_REG_2, 16),
		CALL(BPF_FUNC_get_current_comm),
		LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_10, -32),
		LD_IMM64(BPF_REG_2, racer_name),
		JMP_REG(BPF_JNE, BPF_REG_1, BPF_REG_2, 42),
		ST_MEM(BPF_W, BPF_REG_10, -4, 0),
		LD_MAP_FD(BPF_REG_1, map_fd),
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ADD64_IMM(BPF_REG_2, -4),
		CALL(BPF_FUNC_map_lookup_elem),
		JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 35),
		MOV64_REG(BPF_REG_7, BPF_REG_0),
		ST_MEM(BPF_H, BPF_REG_10, -48, 0x64),
		MOV64_IMM(BPF_REG_8, 1000),
		LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_7, 40),
		JMP_IMM(BPF_JNE, BPF_REG_1, 0, 10),
		MOV64_REG(BPF_REG_1, BPF_REG_10),
		ADD64_IMM(BPF_REG_1, -48),
		MOV64_IMM(BPF_REG_2, 2),
		CALL(BPF_FUNC_trace_printk),
		ADD64_IMM(BPF_REG_8, -1),
		JMP_IMM(BPF_JNE, BPF_REG_8, 0, -8),
		MOV64_IMM(BPF_REG_1, 1),
		XADD64(BPF_REG_7, BPF_REG_1, 32),
		MOV64_IMM(BPF_REG_0, 0),
		EXIT(),
		MOV64_IMM(BPF_REG_1, 1),
		XADD64(BPF_REG_7, BPF_REG_1, 24),
		ST_MEM(BPF_W, BPF_REG_7, 72, 1),
		ST_MEM(BPF_H, BPF_REG_10, -48, 0x77),
		MOV64_IMM(BPF_REG_8, 1000),
		LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_7, 0),
		JMP_IMM(BPF_JNE, BPF_REG_1, 0, 10),
		MOV64_REG(BPF_REG_1, BPF_REG_10),
		ADD64_IMM(BPF_REG_1, -48),
		MOV64_IMM(BPF_REG_2, 2),
		CALL(BPF_FUNC_trace_printk),
		ADD64_IMM(BPF_REG_8, -1),
		JMP_IMM(BPF_JNE, BPF_REG_8, 0, -8),
		MOV64_IMM(BPF_REG_1, 1),
		XADD64(BPF_REG_7, BPF_REG_1, 32),
		ST_MEM(BPF_W, BPF_REG_7, 72, 0),
		JMP_A(3),
		MOV64_IMM(BPF_REG_1, 1),
		XADD64(BPF_REG_7, BPF_REG_1, 56),
		ST_MEM(BPF_W, BPF_REG_7, 72, 0),
		MOV64_IMM(BPF_REG_0, 0),
		EXIT(),
	};
	return load_program(program, ARRAY_SIZE(program), "av_end_wait");
}

static int make_done_program(int map_fd)
{
	/* little-endian "av_end_m"; workers remain "av_end_r". */
	const uint64_t main_name = 0x6d5f646e655f7661ULL;
	struct bpf_insn program[] = {
		MOV64_REG(BPF_REG_1, BPF_REG_10),
		ADD64_IMM(BPF_REG_1, -32),
		MOV64_IMM(BPF_REG_2, 16),
		CALL(BPF_FUNC_get_current_comm),
		LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_10, -32),
		LD_IMM64(BPF_REG_2, main_name),
		JMP_REG(BPF_JNE, BPF_REG_1, BPF_REG_2, 11),
		ST_MEM(BPF_W, BPF_REG_10, -4, 0),
		LD_MAP_FD(BPF_REG_1, map_fd),
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ADD64_IMM(BPF_REG_2, -4),
		CALL(BPF_FUNC_map_lookup_elem),
		JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 4),
		MOV64_IMM(BPF_REG_1, 1),
		STX_MEM(BPF_W, BPF_REG_0, BPF_REG_1, 40),
		MOV64_IMM(BPF_REG_1, 1),
		XADD64(BPF_REG_0, BPF_REG_1, 48),
		MOV64_IMM(BPF_REG_0, 0),
		EXIT(),
	};
	return load_program(program, ARRAY_SIZE(program), "av_end_done");
}

static int make_reset_program(int map_fd, int target_tgid)
{
	struct bpf_insn program[] = {
		MOV64_REG(BPF_REG_7, BPF_REG_1),
		CALL(BPF_FUNC_get_current_pid_tgid),
		MOV32_REG(BPF_REG_6, BPF_REG_0),
		RSH64_IMM(BPF_REG_0, 32),
		JMP_IMM(BPF_JNE, BPF_REG_0, target_tgid, 16),
		ST_MEM(BPF_W, BPF_REG_10, -4, 0),
		LD_MAP_FD(BPF_REG_1, map_fd),
		MOV64_REG(BPF_REG_2, BPF_REG_10),
		ADD64_IMM(BPF_REG_2, -4),
		CALL(BPF_FUNC_map_lookup_elem),
		JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 9),
		ST_MEM(BPF_W, BPF_REG_0, 40, 0),
		ST_MEM(BPF_DW, BPF_REG_0, 56, 0),
		ST_MEM(BPF_W, BPF_REG_0, 72, 0),
		STX_MEM(BPF_W, BPF_REG_0, BPF_REG_6, 80),
		LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_7, 31 * 8),
		ADD64_IMM(BPF_REG_1, 8),
		STX_MEM(BPF_DW, BPF_REG_0, BPF_REG_1, 128),
		MOV64_IMM(BPF_REG_1, 1),
		XADD64(BPF_REG_0, BPF_REG_1, 64),
		MOV64_IMM(BPF_REG_0, 0),
		EXIT(),
	};
	return load_program(program, ARRAY_SIZE(program), "av_req_reset");
}

static int write_file(const char *path, const char *text, int append)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC | (append ? O_APPEND : 0));
	ssize_t length = (ssize_t)strlen(text);
	int result = 0;

	if (fd < 0)
		return -errno;
	if (write(fd, text, (size_t)length) != length)
		result = -errno;
	close(fd);
	return result;
}

static int read_event_id(const char *group, const char *event)
{
	char path[256], buffer[64];
	int fd, length;

	snprintf(path, sizeof(path), TRACEFS "/events/%s/%s/id", group, event);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	length = (int)read(fd, buffer, sizeof(buffer) - 1);
	close(fd);
	if (length <= 0)
		return -EIO;
	buffer[length] = 0;
	return atoi(buffer);
}

static int attach_program(int event_id, int program_fd, int cpu)
{
	struct perf_event_attr attr;
	int fd;

	memset(&attr, 0, sizeof(attr));
	attr.type = PERF_TYPE_TRACEPOINT;
	attr.size = sizeof(attr);
	attr.config = (uint64_t)event_id;
	attr.sample_period = 1;
	attr.wakeup_events = 1;
	attr.disabled = 1;
	fd = perf_event_open(&attr, cpu);
	if (fd < 0)
		return -errno;
	if (ioctl(fd, PERF_EVENT_IOC_SET_BPF, program_fd) < 0 ||
			ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
		int error = -errno;
		close(fd);
		return error;
	}
	if (perf_count >= MAX_PERF_FDS) {
		close(fd);
		return -ENOSPC;
	}
	perf_fds[perf_count++] = fd;
	return 0;
}

static int map_read(int map_fd, struct sync_value *value)
{
	uint32_t key = 0;
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.map_fd = (uint32_t)map_fd;
	attr.key = (uint64_t)(uintptr_t)&key;
	attr.value = (uint64_t)(uintptr_t)value;
	return sys_bpf(BPF_MAP_LOOKUP_ELEM, &attr);
}

static void signal_handler(int signal_number)
{
	(void)signal_number;
	stopping = 1;
}

static void remove_probes(void)
{
	write_file(TRACEFS "/kprobe_events", "-:aftervibe_sync/br_start\n", 1);
	write_file(TRACEFS "/kprobe_events", "-:aftervibe_sync/br_stop\n", 1);
	write_file(TRACEFS "/kprobe_events", "-:aftervibe_sync/end_wait\n", 1);
	write_file(TRACEFS "/kprobe_events", "-:aftervibe_sync/end_done\n", 1);
	write_file(TRACEFS "/kprobe_events", "-:aftervibe_sync/request_start\n", 1);
}

int main(int argc, char **argv)
{
	static const char definitions[] =
		"p:aftervibe_sync/br_start binder_thread_read+0xf8\n"
		"p:aftervibe_sync/br_stop binder_thread_read+0x330\n"
		"p:aftervibe_sync/end_wait uinput_ioctl_handler+0x22c\n"
		"p:aftervibe_sync/end_done uinput_ioctl_handler+0x238\n"
		"p:aftervibe_sync/request_start uinput_dev_upload_effect+0x60\n";
	static const char *event_names[] = {
		"br_start", "br_stop", "end_wait", "end_done", "request_start"
	};
	struct rlimit limit = { RLIM_INFINITY, RLIM_INFINITY };
	struct sync_value value;
	int map_fd = -1, program_fds[5] = { -1, -1, -1, -1, -1 };
	int event_ids[5];
	int result = 1;
	int target_tgid;

	if (argc != 2 || (target_tgid = atoi(argv[1])) <= 1) {
		fprintf(stderr, "usage: aftervibe_bpf_sync <system_server_tgid>\n");
		return 2;
	}

	setrlimit(RLIMIT_MEMLOCK, &limit);
	remove_probes();
	if (write_file(TRACEFS "/kprobe_events", definitions, 1)) {
		fprintf(stderr, "REGISTER_PROBES_FAILED errno=%d\n", errno);
		goto cleanup;
	}
	for (int index = 0; index < 5; index++) {
		event_ids[index] = read_event_id("aftervibe_sync", event_names[index]);
		if (event_ids[index] < 0) {
			fprintf(stderr, "READ_EVENT_ID_FAILED event=%s result=%d\n",
				event_names[index], event_ids[index]);
			goto cleanup;
		}
	}
	map_fd = create_map();
	if (map_fd < 0) {
		fprintf(stderr, "BPF_MAP_CREATE_FAILED errno=%d\n", errno);
		goto cleanup;
	}
	program_fds[0] = make_start_program(map_fd, target_tgid);
	program_fds[1] = make_stop_program(map_fd, target_tgid);
	program_fds[2] = make_wait_program(map_fd);
	program_fds[3] = make_done_program(map_fd);
	program_fds[4] = make_reset_program(map_fd, target_tgid);
	if (program_fds[0] < 0 || program_fds[1] < 0 ||
			program_fds[2] < 0 || program_fds[3] < 0 || program_fds[4] < 0)
		goto cleanup;
	for (int event = 0; event < 5; event++) {
		int error = attach_program(event_ids[event], program_fds[event], 0);

		if (error) {
			fprintf(stderr, "ATTACH_FAILED event=%s result=%d\n",
				event_names[event], error);
			goto cleanup;
		}
	}
	signal(SIGINT, signal_handler);
	signal(SIGTERM, signal_handler);
	printf("READY_AFTERVIBE_BPF_SYNC tgid=%d events=5 wait_iterations=1000\n",
		target_tgid);
	fflush(stdout);
	while (!stopping) {
		if (map_read(map_fd, &value) == 0) {
		printf("SYNC_STATE flag=%u lock=0x%016llx starts=%llu waits=%llu "
				"timeouts=%llu end_done=%u complete_hits=%llu acks=%llu "
				"requests=%llu pending=%u target_tid=%u completion=0x%016llx "
				"cq=0x%016llx,0x%016llx,0x%016llx,0x%016llx "
				"request=0x%016llx\n", value.flag,
				(unsigned long long)value.lock_ptr,
				(unsigned long long)value.start_hits,
				(unsigned long long)value.waits,
				(unsigned long long)value.timeouts, value.end_done,
				(unsigned long long)value.complete_hits,
				(unsigned long long)value.release_acks,
				(unsigned long long)value.request_starts,
				value.pending_waiters, value.target_tid,
				(unsigned long long)value.completion_at,
				(unsigned long long)value.completion_qwords[0],
				(unsigned long long)value.completion_qwords[1],
				(unsigned long long)value.completion_qwords[2],
				(unsigned long long)value.completion_qwords[3],
				(unsigned long long)value.request_at);
			fflush(stdout);
		}
		sleep(1);
	}
	result = 0;

cleanup:
	for (int index = 0; index < perf_count; index++)
		close(perf_fds[index]);
	for (int index = 0; index < 5; index++)
		if (program_fds[index] >= 0)
			close(program_fds[index]);
	if (map_fd >= 0)
		close(map_fd);
	remove_probes();
	return result;
}
