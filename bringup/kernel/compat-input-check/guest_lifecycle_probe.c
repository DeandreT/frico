/* SPDX-License-Identifier: MIT */
/* Freestanding static AArch64 QEMU virt PID 1 probe for compat_input fork/clone/execve, EVIOCGBIT, and sysfs invariance. */

#include <stddef.h>
#include <stdint.h>

#define NR_ioctl 29
#define NR_mount 40
#define NR_openat 56
#define NR_close 57
#define NR_getdents64 61
#define NR_read 63
#define NR_write 64
#define NR_exit 93
#define NR_exit_group 94
#define NR_futex 98
#define NR_nanosleep 101
#define NR_reboot 142
#define NR_prctl 167
#define NR_clone 220
#define NR_execve 221
#define NR_wait4 260

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define O_RDWR 2
#define O_NONBLOCK 04000
#define O_DIRECTORY 040000
#define ENOENT 2

#define SIGCHLD 17
#define CLONE_VM 0x00000100UL
#define CLONE_FS 0x00000200UL
#define CLONE_FILES 0x00000400UL
#define CLONE_SIGHAND 0x00000800UL
#define CLONE_THREAD 0x00010000UL

#define FUTEX_WAIT 0
#define FUTEX_WAKE 1

#define LINUX_REBOOT_MAGIC1 0xfee1deadU
#define LINUX_REBOOT_MAGIC2 672274793U
#define LINUX_REBOOT_CMD_POWER_OFF 0x4321fedcU

#define PR_GET_COMPAT_INPUT 0x63494e50UL
#define PR_SET_COMPAT_INPUT 0x43494e50UL

#define IOC(dir, ty, nr, sz) (((uint32_t)(dir) << 30) | ((uint32_t)(sz) << 16) | ((uint32_t)(ty) << 8) | (uint32_t)(nr))
#define UI_DEV_CREATE IOC(0, 'U', 1, 0)
#define UI_DEV_DESTROY IOC(0, 'U', 2, 0)
#define UI_DEV_SETUP IOC(1, 'U', 3, sizeof(struct uinput_setup))
#define UI_SET_EVBIT IOC(1, 'U', 100, sizeof(int32_t))
#define UI_SET_KEYBIT IOC(1, 'U', 101, sizeof(int32_t))
#define UI_GET_SYSNAME(len) IOC(2, 'U', 44, (len))
#define EVIOCGBIT(ev, len) IOC(2, 'E', 0x20 + (ev), (len))

#define EV_KEY 0x01
#define BTN_SOUTH 0x130
#define BUS_VIRTUAL 0x06

struct input_id {
	uint16_t bustype;
	uint16_t vendor;
	uint16_t product;
	uint16_t version;
};

struct uinput_setup {
	struct input_id id;
	char name[80];
	uint32_t ff_effects_max;
};

struct linux_dirent64 {
	uint64_t d_ino;
	int64_t d_off;
	uint16_t d_reclen;
	uint8_t d_type;
	char d_name[];
};

struct timespec {
	int64_t tv_sec;
	int64_t tv_nsec;
};

static inline long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
{
	register long x8 __asm__("x8") = nr;
	register long x0 __asm__("x0") = a0;
	register long x1 __asm__("x1") = a1;
	register long x2 __asm__("x2") = a2;
	register long x3 __asm__("x3") = a3;
	register long x4 __asm__("x4") = a4;
	register long x5 __asm__("x5") = a5;
	__asm__ volatile("svc #0"
			 : "+r"(x0)
			 : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
			 : "memory");
	return x0;
}

static size_t cstrlen(const char *s)
{
	size_t n = 0;
	while (s[n])
		n++;
	return n;
}

static int cstreq(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return *a == *b;
}

static int cstarts(const char *s, const char *pfx)
{
	while (*pfx) {
		if (*s++ != *pfx++)
			return 0;
	}
	return 1;
}

static void ccopy(char *dst, const char *src, size_t cap)
{
	size_t i = 0;
	while (i + 1 < cap && src[i]) {
		dst[i] = src[i];
		i++;
	}
	dst[i] = '\0';
}

static void ccat(char *dst, const char *src, size_t cap)
{
	size_t n = cstrlen(dst);
	if (n < cap)
		ccopy(dst + n, src, cap - n);
}

static void *cmemset(void *dst, int c, size_t n)
{
	unsigned char *p = (unsigned char *)dst;
	while (n--)
		*p++ = (unsigned char)c;
	return dst;
}

static void write_str(const char *s)
{
	size_t len = cstrlen(s);
	size_t off = 0;
	while (off < len) {
		long r = sc6(NR_write, 1, (long)(s + off), (long)(len - off), 0, 0, 0);
		if (r <= 0)
			break;
		off += (size_t)r;
	}
}

static void fmt_i64(char *buf, size_t cap, int64_t val)
{
	char rev[32];
	size_t n = 0;
	uint64_t mag;
	size_t out = 0;
	if (cap < 2)
		return;
	if (val < 0) {
		buf[out++] = '-';
		mag = (uint64_t)(-(val + 1)) + 1ULL;
	} else {
		mag = (uint64_t)val;
	}
	if (mag == 0) {
		rev[n++] = '0';
	} else {
		while (mag > 0 && n < sizeof(rev)) {
			rev[n++] = (char)('0' + (mag % 10));
			mag /= 10;
		}
	}
	while (n > 0 && out + 1 < cap)
		buf[out++] = rev[--n];
	buf[out] = '\0';
}

static void write_kv(const char *key, int64_t val)
{
	char num[32];
	write_str(" ");
	write_str(key);
	write_str("=");
	fmt_i64(num, sizeof(num), val);
	write_str(num);
}

static long read_small_file(const char *path, char *buf, size_t cap)
{
	long fd = sc6(NR_openat, AT_FDCWD, (long)path, O_RDONLY, 0, 0, 0);
	if (fd < 0)
		return fd;
	long n = sc6(NR_read, fd, (long)buf, (long)(cap - 1), 0, 0, 0);
	sc6(NR_close, fd, 0, 0, 0, 0, 0);
	if (n < 0)
		return n;
	buf[n] = '\0';
	return n;
}

static void report_key(const char *nonce, const char *phase, const char *path)
{
	char buf[64];
	long n = read_small_file(path, buf, sizeof(buf));
	write_str("FRICO_COMPAT_LIFECYCLE ");
	write_str(nonce);
	if (n <= 1 || n >= (long)sizeof(buf) - 1 || buf[n - 1] != '\n' ||
	    cstrlen(buf) != (size_t)n) {
		write_str(" error=incomplete_key_bitmap\n");
		return;
	}
	write_str(phase);
	write_str(buf);
}

static void trim_ws(char *s)
{
	size_t n = cstrlen(s);
	while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' '))
		s[--n] = '\0';
}

static int is_qemu_virt(void)
{
	char buf[256];
	long n = read_small_file("/sys/firmware/devicetree/base/compatible", buf, sizeof(buf));
	if (n <= 0)
		return 0;
	for (long i = 0; i < n;) {
		if (cstreq(buf + i, "linux,dummy-virt"))
			return 1;
		while (i < n && buf[i] != '\0')
			i++;
		i++;
	}
	return 0;
}

static int find_event_name(const char *sysname, char *out, size_t cap)
{
	char dirpath[160];
	ccopy(dirpath, "/sys/class/input/", sizeof(dirpath));
	ccat(dirpath, sysname, sizeof(dirpath));
	for (int attempt = 0; attempt < 50; attempt++) {
		long fd = sc6(NR_openat, AT_FDCWD, (long)dirpath, O_RDONLY | O_DIRECTORY, 0, 0, 0);
		if (fd >= 0) {
			char dents[1024];
			long n = sc6(NR_getdents64, fd, (long)dents, sizeof(dents), 0, 0, 0);
			sc6(NR_close, fd, 0, 0, 0, 0, 0);
			for (long off = 0; off < n;) {
				struct linux_dirent64 *d = (struct linux_dirent64 *)(dents + off);
				if (d->d_reclen == 0)
					break;
				if (cstarts(d->d_name, "event")) {
					ccopy(out, d->d_name, cap);
					return 0;
				}
				off += d->d_reclen;
			}
		}
		struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000L };
		sc6(NR_nanosleep, (long)&ts, 0, 0, 0, 0, 0);
	}
	return -1;
}

struct thread_result {
	volatile int64_t inherited_get;
	volatile int64_t after_disable_get;
	volatile uint32_t done;
};

static uint8_t g_thread_stack[16384] __attribute__((aligned(16)));
static struct thread_result g_thread_res;

static void thread_entry(struct thread_result *res)
{
	res->inherited_get = sc6(NR_prctl, PR_GET_COMPAT_INPUT, 0, 0, 0, 0, 0);
	sc6(NR_prctl, PR_SET_COMPAT_INPUT, 0, 0, 0, 0, 0);
	res->after_disable_get = sc6(NR_prctl, PR_GET_COMPAT_INPUT, 0, 0, 0, 0, 0);
	__atomic_store_n(&res->done, 1U, __ATOMIC_RELEASE);
	sc6(NR_futex, (long)&res->done, FUTEX_WAKE, 1, 0, 0, 0);
}

static long spawn_thread(void (*fn)(struct thread_result *), struct thread_result *arg, void *stack_top)
{
	uint64_t *sp = (uint64_t *)((uintptr_t)stack_top & ~(uintptr_t)15U);
	sp -= 2;
	sp[0] = (uint64_t)(uintptr_t)fn;
	sp[1] = (uint64_t)(uintptr_t)arg;

	unsigned long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
	register long x0 __asm__("x0") = (long)flags;
	register long x1 __asm__("x1") = (long)sp;
	register long x2 __asm__("x2") = 0;
	register long x3 __asm__("x3") = 0;
	register long x4 __asm__("x4") = 0;
	register long x8 __asm__("x8") = NR_clone;
	__asm__ volatile(
		"svc #0\n"
		"cbnz x0, 1f\n"
		"ldp x9, x0, [sp]\n"
		"blr x9\n"
		"mov x0, #0\n"
		"mov x8, #93\n"
		"svc #0\n"
		"1:\n"
		: "+r"(x0)
		: "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
		: "x9", "x30", "memory");
	return x0;
}

static void poweroff_and_exit(void)
{
	sc6(NR_reboot, (long)LINUX_REBOOT_MAGIC1, (long)LINUX_REBOOT_MAGIC2,
	    (long)LINUX_REBOOT_CMD_POWER_OFF, 0, 0, 0);
	sc6(NR_exit_group, 0, 0, 0, 0, 0, 0);
	for (;;)
		;
}

void c_entry(unsigned long *sp)
{
	int argc = (int)sp[0];
	char **argv = (char **)(sp + 1);
	char nonce[64];
	if (read_small_file("/probe-nonce", nonce, sizeof(nonce)) <= 0)
		ccopy(nonce, "none", sizeof(nonce));
	trim_ws(nonce);

	if (argc >= 2 && cstreq(argv[1], "--post-exec")) {
		long post_get = sc6(NR_prctl, PR_GET_COMPAT_INPUT, 0, 0, 0, 0, 0);
		write_str("FRICO_COMPAT_LIFECYCLE ");
		write_str(nonce);
		write_str(" post_exec");
		write_kv("get", post_get);
		write_str("\n");
		sc6(NR_exit_group, post_get == 0 ? 0 : 1, 0, 0, 0, 0, 0);
	}

	sc6(NR_mount, (long)"devtmpfs", (long)"/dev", (long)"devtmpfs", 0, 0, 0);
	sc6(NR_mount, (long)"proc", (long)"/proc", (long)"proc", 0, 0, 0);
	sc6(NR_mount, (long)"sysfs", (long)"/sys", (long)"sysfs", 0, 0, 0);

	if (!is_qemu_virt()) {
		write_str("FRICO_COMPAT_LIFECYCLE ");
		write_str(nonce);
		write_str(" error=not_qemu_virt\n");
		poweroff_and_exit();
	}

	long initial_get = sc6(NR_prctl, PR_GET_COMPAT_INPUT, 0, 0, 0, 0, 0);

	long ufd = sc6(NR_openat, AT_FDCWD, (long)"/dev/uinput", O_RDWR | O_NONBLOCK, 0, 0, 0);
	if (ufd < 0) {
		write_str("FRICO_COMPAT_LIFECYCLE ");
		write_str(nonce);
		write_str(" error=open_uinput\n");
		poweroff_and_exit();
	}
	sc6(NR_ioctl, ufd, UI_SET_EVBIT, EV_KEY, 0, 0, 0);
	sc6(NR_ioctl, ufd, UI_SET_KEYBIT, BTN_SOUTH, 0, 0, 0);
	struct uinput_setup setup;
	cmemset(&setup, 0, sizeof(setup));
	setup.id.bustype = BUS_VIRTUAL;
	setup.id.vendor = 0x1234;
	setup.id.product = 0x5679;
	setup.id.version = 1;
	ccopy(setup.name, "frico-compat-lifecycle", sizeof(setup.name));
	if (sc6(NR_ioctl, ufd, UI_DEV_SETUP, (long)&setup, 0, 0, 0) < 0 ||
	    sc6(NR_ioctl, ufd, UI_DEV_CREATE, 0, 0, 0, 0) < 0) {
		write_str("FRICO_COMPAT_LIFECYCLE ");
		write_str(nonce);
		write_str(" error=uinput_create\n");
		poweroff_and_exit();
	}
	char sysname[64];
	cmemset(sysname, 0, sizeof(sysname));
	if (sc6(NR_ioctl, ufd, UI_GET_SYSNAME(sizeof(sysname)), (long)sysname, 0, 0, 0) < 0) {
		write_str("FRICO_COMPAT_LIFECYCLE ");
		write_str(nonce);
		write_str(" error=uinput_sysname\n");
		poweroff_and_exit();
	}
	char evname[64];
	if (find_event_name(sysname, evname, sizeof(evname)) != 0) {
		write_str("FRICO_COMPAT_LIFECYCLE ");
		write_str(nonce);
		write_str(" error=no_evdev\n");
		poweroff_and_exit();
	}
	char devpath[128];
	ccopy(devpath, "/dev/input/", sizeof(devpath));
	ccat(devpath, evname, sizeof(devpath));
	long evfd = sc6(NR_openat, AT_FDCWD, (long)devpath, O_RDONLY | O_NONBLOCK, 0, 0, 0);
	if (evfd < 0) {
		write_str("FRICO_COMPAT_LIFECYCLE ");
		write_str(nonce);
		write_str(" error=open_evdev\n");
		poweroff_and_exit();
	}

	char cap_path[192];
	ccopy(cap_path, "/sys/class/input/", sizeof(cap_path));
	ccat(cap_path, sysname, sizeof(cap_path));
	ccat(cap_path, "/capabilities/key", sizeof(cap_path));

	uint8_t bitbuf[8];
	long gbit_native = sc6(NR_ioctl, evfd, EVIOCGBIT(0, sizeof(bitbuf)), (long)bitbuf, 0, 0, 0);
	report_key(nonce, " key_native ", cap_path);

	long set_on = sc6(NR_prctl, PR_SET_COMPAT_INPUT, 1, 0, 0, 0, 0);
	long enabled_get = sc6(NR_prctl, PR_GET_COMPAT_INPUT, 0, 0, 0, 0, 0);
	long gbit_compat = sc6(NR_ioctl, evfd, EVIOCGBIT(0, sizeof(bitbuf)), (long)bitbuf, 0, 0, 0);
	report_key(nonce, " key_compat ", cap_path);

	/* 1. fork() inheritance check. */
	long fork_pid = sc6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
	if (fork_pid == 0) {
		long child_get = sc6(NR_prctl, PR_GET_COMPAT_INPUT, 0, 0, 0, 0, 0);
		write_str("FRICO_COMPAT_LIFECYCLE ");
		write_str(nonce);
		write_str(" fork_child");
		write_kv("get", child_get);
		write_str("\n");
		sc6(NR_exit_group, child_get == 1 ? 0 : 1, 0, 0, 0, 0, 0);
	}
	int32_t fork_status = -1;
	if (fork_pid > 0)
		sc6(NR_wait4, fork_pid, (long)&fork_status, 0, 0, 0, 0);

	/* 2. clone(CLONE_THREAD|CLONE_VM|...) thread inheritance & per-task isolation. */
	g_thread_res.inherited_get = -99;
	g_thread_res.after_disable_get = -99;
	g_thread_res.done = 0;
	long tid = spawn_thread(thread_entry, &g_thread_res, g_thread_stack + sizeof(g_thread_stack));
	if (tid > 0) {
		while (__atomic_load_n(&g_thread_res.done, __ATOMIC_ACQUIRE) == 0U)
			sc6(NR_futex, (long)&g_thread_res.done, FUTEX_WAIT, 0, 0, 0, 0);
	}
	long parent_after_thread = sc6(NR_prctl, PR_GET_COMPAT_INPUT, 0, 0, 0, 0, 0);

	/* 3. Failed execve() must NOT clobber compat_input. */
	char *bad_argv[2] = { "/nonexistent-compat-input-probe", NULL };
	char *empty_env[1] = { NULL };
	long failed_exec_rc = sc6(NR_execve, (long)bad_argv[0], (long)bad_argv, (long)empty_env, 0, 0, 0);
	long after_failed_exec = sc6(NR_prctl, PR_GET_COMPAT_INPUT, 0, 0, 0, 0, 0);

	/* 4. Successful execve() from compat_input=1 child must reset compat_input to 0. */
	long exec_pid = sc6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
	if (exec_pid == 0) {
		char *exec_argv[3] = { "/init", "--post-exec", NULL };
		sc6(NR_execve, (long)"/init", (long)exec_argv, (long)empty_env, 0, 0, 0);
		sc6(NR_exit_group, 127, 0, 0, 0, 0, 0);
	}
	int32_t exec_status = -1;
	if (exec_pid > 0)
		sc6(NR_wait4, exec_pid, (long)&exec_status, 0, 0, 0, 0);

	long set_off = sc6(NR_prctl, PR_SET_COMPAT_INPUT, 0, 0, 0, 0, 0);
	long restored_get = sc6(NR_prctl, PR_GET_COMPAT_INPUT, 0, 0, 0, 0, 0);
	long gbit_restored = sc6(NR_ioctl, evfd, EVIOCGBIT(0, sizeof(bitbuf)), (long)bitbuf, 0, 0, 0);

	sc6(NR_close, evfd, 0, 0, 0, 0, 0);
	sc6(NR_ioctl, ufd, UI_DEV_DESTROY, 0, 0, 0, 0);
	sc6(NR_close, ufd, 0, 0, 0, 0, 0);

	write_str("FRICO_COMPAT_LIFECYCLE ");
	write_str(nonce);
	write_str(" summary");
	write_kv("initial_get", initial_get);
	write_kv("set_on", set_on);
	write_kv("enabled_get", enabled_get);
	write_kv("gbit_native", gbit_native);
	write_kv("gbit_compat", gbit_compat);
	write_kv("gbit_restored", gbit_restored);
	write_kv("fork_status", fork_status);
	write_kv("thread_tid_ok", tid > 0 ? 1 : 0);
	write_kv("thread_inherited", g_thread_res.inherited_get);
	write_kv("thread_after_disable", g_thread_res.after_disable_get);
	write_kv("parent_after_thread", parent_after_thread);
	write_kv("failed_exec_rc", failed_exec_rc);
	write_kv("after_failed_exec", after_failed_exec);
	write_kv("exec_status", exec_status);
	write_kv("set_off", set_off);
	write_kv("restored_get", restored_get);
	write_str("\n");

	write_str("FRICO_COMPAT_LIFECYCLE ");
	write_str(nonce);
	write_str(" shutdown\n");
	poweroff_and_exit();
}

__asm__(
	".globl _start\n"
	"_start:\n"
	"  mov x0, sp\n"
	"  b c_entry\n"
);
