#include "../demo_protocol.h"

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef BLOCK_RT_SIGACTION
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

#if !defined(__x86_64__)
#error "The signal-handler redirection lab currently supports x86_64 only"
#endif

typedef void (*signal_callback)(int);

static volatile sig_atomic_t running = 1;
static volatile sig_atomic_t pending_marker = 0;
static int marker_fd = -1;
static unsigned char action_scratch[SIGNAL_DEMO_ACTION_SIZE];

__attribute__((naked, noinline, used)) static void syscall_patch_area(void) {
    __asm__ volatile("nop\n\t"
                     "nop\n\t"
                     "nop\n\t"
                     "nop\n\t"
                     "nop\n\t"
                     "nop\n\t"
                     "nop\n\t"
                     "ret\n\t");
}

static void original_handler(int signal_number) {
    (void)signal_number;
    pending_marker = 'O';
}

static void redirected_handler(int signal_number) {
    (void)signal_number;
    pending_marker = 'R';
}

static void termination_handler(int signal_number) {
    (void)signal_number;
    running = 0;
}

static int parse_fd(const char *name) {
    const char *text = getenv(name);
    if (text == NULL || *text == '\0') {
        return -1;
    }

    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < 0 ||
        value > INT32_MAX) {
        return -1;
    }
    return (int)value;
}

static int write_all(int fd, const void *buffer, size_t length) {
    const unsigned char *cursor = buffer;
    while (length > 0) {
        ssize_t written = write(fd, cursor, length);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            return -1;
        }
        cursor += (size_t)written;
        length -= (size_t)written;
    }
    return 0;
}

static uintptr_t function_address(signal_callback callback) {
    uintptr_t address = 0;
    _Static_assert(sizeof(address) == sizeof(callback),
                   "This lab requires pointer-sized function addresses");
    memcpy(&address, &callback, sizeof(address));
    return address;
}

#ifdef BLOCK_RT_SIGACTION
static int install_rt_sigaction_filter(void) {
    struct sock_filter instructions[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_rt_sigaction, 0, 1),
        BPF_STMT(BPF_RET | BPF_K,
                 SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {
        .len = (unsigned short)(sizeof(instructions) / sizeof(instructions[0])),
        .filter = instructions,
    };
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
                   syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) == 0
               ? 0
               : -1;
}
#endif

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);

    int ready_fd = parse_fd(SIGNAL_DEMO_READY_FD);
    marker_fd = parse_fd(SIGNAL_DEMO_MARKER_FD);
    if (ready_fd < 0 || marker_fd < 0) {
        fprintf(stderr, "Missing controlled-lab file descriptors\n");
        return EXIT_FAILURE;
    }

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = original_handler;
    action.sa_flags = SA_RESTART;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR2, &action, NULL) != 0) {
        perror("install original signal handler");
        return EXIT_FAILURE;
    }

    memset(&action, 0, sizeof(action));
    action.sa_handler = termination_handler;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) != 0) {
        perror("install termination handler");
        return EXIT_FAILURE;
    }

#ifdef BLOCK_RT_SIGACTION
    if (install_rt_sigaction_filter() != 0) {
        perror("install seccomp filter");
        return EXIT_FAILURE;
    }
#endif

    struct signal_demo_ready ready = {
        .magic = SIGNAL_DEMO_MAGIC,
        .patch_address = (uintptr_t)syscall_patch_area,
        .scratch_address = (uintptr_t)action_scratch,
        .original_handler = function_address(original_handler),
        .redirected_handler = function_address(redirected_handler),
#ifdef BLOCK_RT_SIGACTION
        .expects_denial = 1,
#else
        .expects_denial = 0,
#endif
        .reserved = 0,
    };
    if (write_all(ready_fd, &ready, sizeof(ready)) != 0) {
        perror("publish signal-handler protocol");
        return EXIT_FAILURE;
    }
    close(ready_fd);

    printf("Victim PID %d is waiting with its original SIGUSR2 handler\n",
           getpid());
    while (running != 0) {
        pause();
        if (pending_marker != 0) {
            unsigned char marker = (unsigned char)pending_marker;
            pending_marker = 0;
            if (write_all(marker_fd, &marker, sizeof(marker)) != 0) {
                return EXIT_FAILURE;
            }
        }
    }
    return EXIT_SUCCESS;
}
