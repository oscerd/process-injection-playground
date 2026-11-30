#include "../demo_protocol.h"

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef BLOCK_EXEC_MPROTECT
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

#if !defined(__x86_64__)
#error "The remote mmap execution lab currently supports x86_64 only"
#endif

static volatile uint64_t demo_marker = MMAP_DEMO_INITIAL_MARKER;
static volatile sig_atomic_t running = 1;
static int marker_fd = -1;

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

static void handle_signal(int signal_number) {
    if (signal_number == SIGUSR1) {
        static const unsigned char marker = 'A';
        ssize_t result = write(marker_fd, &marker, sizeof(marker));
        (void)result;
    } else if (signal_number == SIGTERM) {
        running = 0;
    }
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

#ifdef BLOCK_EXEC_MPROTECT
static int install_exec_mprotect_filter(void) {
    struct sock_filter instructions[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mprotect, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1),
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

    int ready_fd = parse_fd(MMAP_DEMO_READY_FD);
    marker_fd = parse_fd(MMAP_DEMO_MARKER_FD);
    if (ready_fd < 0 || marker_fd < 0) {
        fprintf(stderr, "Missing controlled-lab file descriptors\n");
        return EXIT_FAILURE;
    }

#ifdef BLOCK_EXEC_MPROTECT
    if (install_exec_mprotect_filter() != 0) {
        perror("install seccomp filter");
        return EXIT_FAILURE;
    }
#endif

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_signal;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, NULL) != 0 ||
        sigaction(SIGTERM, &action, NULL) != 0) {
        perror("sigaction");
        return EXIT_FAILURE;
    }

    struct mmap_demo_ready ready = {
        .magic = MMAP_DEMO_MAGIC,
        .patch_address = (uintptr_t)syscall_patch_area,
        .marker_address = (uintptr_t)&demo_marker,
        .initial_marker = MMAP_DEMO_INITIAL_MARKER,
        .executed_marker = MMAP_DEMO_EXECUTED_MARKER,
#ifdef BLOCK_EXEC_MPROTECT
        .expects_exec_denial = 1,
#else
        .expects_exec_denial = 0,
#endif
        .reserved = 0,
    };
    if (write_all(ready_fd, &ready, sizeof(ready)) != 0) {
        perror("publish remote mmap protocol");
        return EXIT_FAILURE;
    }
    close(ready_fd);

    printf("Victim PID %d is waiting with marker 0x%lx\n", getpid(),
           (unsigned long)demo_marker);
    while (running != 0) {
        pause();
    }
    return demo_marker == MMAP_DEMO_INITIAL_MARKER ? EXIT_SUCCESS
                                                   : EXIT_FAILURE;
}
