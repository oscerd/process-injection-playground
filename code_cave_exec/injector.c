#include "demo_protocol.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__x86_64__)
#error "The code-cave execution lab currently supports x86_64 only"
#endif

static void terminate_child(pid_t child) {
    if (child <= 0) {
        return;
    }
    kill(child, SIGKILL);
    while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {
    }
}

static int read_exact(int fd, void *buffer, size_t length) {
    unsigned char *cursor = buffer;
    while (length > 0) {
        ssize_t amount = read(fd, cursor, length);
        if (amount < 0 && errno == EINTR) {
            continue;
        }
        if (amount <= 0) {
            return -1;
        }
        cursor += (size_t)amount;
        length -= (size_t)amount;
    }
    return 0;
}

static int pread_exact(int fd, void *buffer, size_t length, off_t offset) {
    unsigned char *cursor = buffer;
    while (length > 0) {
        ssize_t amount = pread(fd, cursor, length, offset);
        if (amount < 0 && errno == EINTR) {
            continue;
        }
        if (amount <= 0) {
            return -1;
        }
        cursor += (size_t)amount;
        length -= (size_t)amount;
        offset += amount;
    }
    return 0;
}

static int set_fd_environment(int fd) {
    char text[32];
    int length = snprintf(text, sizeof(text), "%d", fd);
    return length < 0 || (size_t)length >= sizeof(text) ||
                   setenv(CAVE_DEMO_STATUS_FD, text, 1) != 0
               ? -1
               : 0;
}

static pid_t spawn_victim(const char *program, int *status_fd,
                          struct cave_demo_ready *ready) {
    int status_pipe[2];
    if (pipe(status_pipe) != 0) {
        perror("pipe");
        return -1;
    }

    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        close(status_pipe[0]);
        close(status_pipe[1]);
        return -1;
    }
    if (child == 0) {
        close(status_pipe[0]);
        if (set_fd_environment(status_pipe[1]) != 0) {
            _exit(127);
        }
        execl(program, program, (char *)NULL);
        _exit(127);
    }

    close(status_pipe[1]);
    if (read_exact(status_pipe[0], ready, sizeof(*ready)) != 0 ||
        ready->magic != CAVE_DEMO_MAGIC ||
        ready->cave_size != CAVE_DEMO_SIZE || ready->reserved != 0) {
        fprintf(stderr, "[-] Victim did not publish a valid cave record\n");
        close(status_pipe[0]);
        terminate_child(child);
        return -1;
    }
    *status_fd = status_pipe[0];
    return child;
}

static int read_remote(pid_t child, uint64_t address, void *buffer,
                       size_t length) {
    unsigned char *output = buffer;
    for (size_t offset = 0; offset < length; offset += sizeof(long)) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, child,
                           (void *)(uintptr_t)(address + offset), NULL);
        if (errno != 0) {
            return -1;
        }
        size_t remaining = length - offset;
        size_t amount = remaining < sizeof(word) ? remaining : sizeof(word);
        memcpy(output + offset, &word, amount);
    }
    return 0;
}

static int write_remote(pid_t child, uint64_t address, const void *buffer,
                        size_t length) {
    const unsigned char *input = buffer;
    for (size_t offset = 0; offset < length; offset += sizeof(long)) {
        long word = 0;
        size_t remaining = length - offset;
        size_t amount = remaining < sizeof(word) ? remaining : sizeof(word);
        if (amount != sizeof(word)) {
            errno = 0;
            word = ptrace(PTRACE_PEEKDATA, child,
                          (void *)(uintptr_t)(address + offset), NULL);
            if (errno != 0) {
                return -1;
            }
        }
        memcpy(&word, input + offset, amount);
        if (ptrace(PTRACE_POKEDATA, child,
                   (void *)(uintptr_t)(address + offset), (void *)word) != 0) {
            return -1;
        }
    }
    return 0;
}

static int load_backing_bytes(pid_t child, uint64_t address, size_t length,
                              unsigned char *buffer) {
    char path[64];
    int path_length = snprintf(path, sizeof(path), "/proc/%d/maps", child);
    if (path_length < 0 || (size_t)path_length >= sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    FILE *maps = fopen(path, "re");
    if (maps == NULL) {
        return -1;
    }

    uint64_t mapping_start = 0;
    uint64_t mapping_end = 0;
    uint64_t mapping_offset = 0;
    char permissions[5] = {0};
    int found = 0;
    char line[PATH_MAX + 160];
    while (fgets(line, sizeof(line), maps) != NULL) {
        unsigned long long start = 0;
        unsigned long long end = 0;
        unsigned long long offset = 0;
        char candidate_permissions[5] = {0};
        if (sscanf(line, "%llx-%llx %4s %llx", &start, &end,
                   candidate_permissions, &offset) != 4) {
            continue;
        }
        if (address >= start && address <= UINT64_MAX - length &&
            address + length <= end) {
            mapping_start = start;
            mapping_end = end;
            mapping_offset = offset;
            memcpy(permissions, candidate_permissions, sizeof(permissions));
            found = 1;
            break;
        }
    }
    int maps_error = ferror(maps) != 0 ? EIO : 0;
    fclose(maps);
    if (!found || maps_error != 0) {
        errno = maps_error != 0 ? maps_error : ERANGE;
        return -1;
    }
    if (permissions[0] != 'r' || permissions[1] == 'w' ||
        permissions[2] != 'x' || mapping_end <= mapping_start) {
        errno = EACCES;
        return -1;
    }

    uint64_t relative = address - mapping_start;
    if (mapping_offset > UINT64_MAX - relative ||
        mapping_offset + relative > INT64_MAX) {
        errno = EOVERFLOW;
        return -1;
    }

    path_length = snprintf(path, sizeof(path), "/proc/%d/exe", child);
    if (path_length < 0 || (size_t)path_length >= sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int executable_fd = open(path, O_RDONLY | O_CLOEXEC);
    if (executable_fd < 0) {
        return -1;
    }
    int result = pread_exact(executable_fd, buffer, length,
                             (off_t)(mapping_offset + relative));
    int read_error = errno;
    close(executable_fd);
    errno = read_error;
    return result;
}

static size_t build_marker_stub(unsigned char *stub, uint64_t marker_address) {
    size_t cursor = 0;
    const uint64_t marker = CAVE_DEMO_MARKER;

    stub[cursor++] = 0x48;
    stub[cursor++] = 0xb8;
    memcpy(stub + cursor, &marker_address, sizeof(marker_address));
    cursor += sizeof(marker_address);

    stub[cursor++] = 0x48;
    stub[cursor++] = 0xba;
    memcpy(stub + cursor, &marker, sizeof(marker));
    cursor += sizeof(marker);

    stub[cursor++] = 0x48;
    stub[cursor++] = 0x89;
    stub[cursor++] = 0x10;
    stub[cursor++] = 0xcc;
    return cursor;
}

static int registers_match(const struct user_regs_struct *left,
                           const struct user_regs_struct *right) {
    return left->r15 == right->r15 && left->r14 == right->r14 &&
           left->r13 == right->r13 && left->r12 == right->r12 &&
           left->rbp == right->rbp && left->rbx == right->rbx &&
           left->r11 == right->r11 && left->r10 == right->r10 &&
           left->r9 == right->r9 && left->r8 == right->r8 &&
           left->rax == right->rax && left->rcx == right->rcx &&
           left->rdx == right->rdx && left->rsi == right->rsi &&
           left->rdi == right->rdi && left->orig_rax == right->orig_rax &&
           left->rip == right->rip && left->cs == right->cs &&
           left->eflags == right->eflags && left->rsp == right->rsp &&
           left->ss == right->ss && left->fs_base == right->fs_base &&
           left->gs_base == right->gs_base && left->ds == right->ds &&
           left->es == right->es && left->fs == right->fs &&
           left->gs == right->gs;
}

static int wait_for_clean_exit(pid_t child, int status_fd) {
    unsigned char resumed = 0;
    if (read_exact(status_fd, &resumed, sizeof(resumed)) != 0 ||
        resumed != 'R') {
        fprintf(stderr, "[-] Victim did not acknowledge resumed execution\n");
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    close(status_fd);

    int status = 0;
    if (waitpid(child, &status, 0) < 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        fprintf(stderr, "[-] Restored victim did not exit cleanly\n");
        terminate_child(child);
        return EXIT_FAILURE;
    }
    puts("[+] Restored victim resumed and exited normally");
    return EXIT_SUCCESS;
}

static int run_demo(const char *victim_program, int expects_denial) {
    struct cave_demo_ready ready;
    int status_fd = -1;
    pid_t child = spawn_victim(victim_program, &status_fd, &ready);
    if (child < 0) {
        return EXIT_FAILURE;
    }

    printf("[*] Attaching to controlled child PID %d\n", child);
    errno = 0;
    if (ptrace(PTRACE_ATTACH, child, NULL, NULL) != 0) {
        int attach_error = errno;
        close(status_fd);
        terminate_child(child);
        if (expects_denial != 0 &&
            (attach_error == EPERM || attach_error == EACCES)) {
            puts("[+] Kernel denied access to the non-dumpable cave");
            return EXIT_SUCCESS;
        }
        fprintf(stderr, "PTRACE_ATTACH: %s\n", strerror(attach_error));
        return attach_error == EPERM || attach_error == EACCES ? 77
                                                               : EXIT_FAILURE;
    }
    if (expects_denial != 0) {
        fprintf(stderr, "[-] Expected ptrace denial for non-dumpable victim\n");
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }

    int status = 0;
    if (waitpid(child, &status, 0) < 0 || !WIFSTOPPED(status)) {
        perror("waitpid attach stop");
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    if (ptrace(PTRACE_SETOPTIONS, child, NULL,
               (void *)(uintptr_t)PTRACE_O_EXITKILL) != 0) {
        perror("PTRACE_SETOPTIONS");
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }

    unsigned char backing[CAVE_DEMO_SIZE];
    unsigned char saved_cave[CAVE_DEMO_SIZE];
    uint64_t saved_marker = UINT64_MAX;
    struct user_regs_struct saved_registers;
    if (load_backing_bytes(child, ready.cave_address, sizeof(backing),
                           backing) != 0 ||
        read_remote(child, ready.cave_address, saved_cave,
                    sizeof(saved_cave)) != 0 ||
        read_remote(child, ready.marker_address, &saved_marker,
                    sizeof(saved_marker)) != 0 ||
        ptrace(PTRACE_GETREGS, child, NULL, &saved_registers) != 0) {
        perror("validate cave and save state");
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    unsigned char expected[CAVE_DEMO_SIZE];
    memset(expected, 0x90, sizeof(expected));
    if (saved_marker != 0 ||
        memcmp(saved_cave, expected, sizeof(saved_cave)) != 0 ||
        memcmp(saved_cave, backing, sizeof(saved_cave)) != 0) {
        fprintf(stderr, "[-] Published cave is not pristine backing-file data\n");
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    puts("[+] Verified a pristine cave in a file-backed r-x mapping");

    unsigned char staged[CAVE_DEMO_SIZE];
    memset(staged, 0x90, sizeof(staged));
    size_t stub_length = build_marker_stub(staged, ready.marker_address);
    if (stub_length > sizeof(staged) ||
        write_remote(child, ready.cave_address, staged, sizeof(staged)) != 0) {
        perror("stage cave stub");
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }

    unsigned char staged_check[CAVE_DEMO_SIZE];
    if (read_remote(child, ready.cave_address, staged_check,
                    sizeof(staged_check)) != 0 ||
        memcmp(staged_check, staged, sizeof(staged_check)) != 0 ||
        memcmp(staged_check, backing, sizeof(staged_check)) == 0) {
        fprintf(stderr, "[-] Temporary executable-byte divergence not observed\n");
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    puts("[+] Temporary cave bytes diverge from the backing ELF");

    struct user_regs_struct redirected = saved_registers;
    redirected.rip = ready.cave_address;
    redirected.orig_rax = UINT64_MAX;
    if (ptrace(PTRACE_SETREGS, child, NULL, &redirected) != 0 ||
        ptrace(PTRACE_CONT, child, NULL, NULL) != 0) {
        perror("execute cave stub");
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    if (waitpid(child, &status, 0) < 0 || !WIFSTOPPED(status) ||
        WSTOPSIG(status) != SIGTRAP) {
        struct user_regs_struct failed_registers;
        siginfo_t signal_info;
        memset(&failed_registers, 0, sizeof(failed_registers));
        memset(&signal_info, 0, sizeof(signal_info));
        (void)ptrace(PTRACE_GETREGS, child, NULL, &failed_registers);
        (void)ptrace(PTRACE_GETSIGINFO, child, NULL, &signal_info);
        fprintf(stderr, "[-] Tracee stopped unexpectedly (status %#x, signal %d)\n",
                status, WIFSTOPPED(status) ? WSTOPSIG(status) : 0);
        fprintf(stderr, "[-] RIP 0x%llx, signal code %d, address %p\n",
                (unsigned long long)failed_registers.rip,
                signal_info.si_code, signal_info.si_addr);
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }

    uint64_t observed_marker = 0;
    if (read_remote(child, ready.marker_address, &observed_marker,
                    sizeof(observed_marker)) != 0 ||
        observed_marker != CAVE_DEMO_MARKER) {
        fprintf(stderr, "[-] Benign cave stub did not execute\n");
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    puts("[+] Benign cave stub executed and returned through INT3");

    if (write_remote(child, ready.cave_address, saved_cave,
                     sizeof(saved_cave)) != 0 ||
        write_remote(child, ready.marker_address, &saved_marker,
                     sizeof(saved_marker)) != 0 ||
        ptrace(PTRACE_SETREGS, child, NULL, &saved_registers) != 0) {
        perror("restore cave state");
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }

    unsigned char restored_cave[CAVE_DEMO_SIZE];
    uint64_t restored_marker = UINT64_MAX;
    struct user_regs_struct restored_registers;
    if (read_remote(child, ready.cave_address, restored_cave,
                    sizeof(restored_cave)) != 0 ||
        read_remote(child, ready.marker_address, &restored_marker,
                    sizeof(restored_marker)) != 0 ||
        ptrace(PTRACE_GETREGS, child, NULL, &restored_registers) != 0 ||
        memcmp(restored_cave, backing, sizeof(restored_cave)) != 0 ||
        restored_marker != saved_marker ||
        !registers_match(&restored_registers, &saved_registers)) {
        fprintf(stderr, "[-] Cave reconciliation failed before detach\n");
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    puts("[+] Cave, marker, and registers match their original state");

    if (ptrace(PTRACE_DETACH, child, NULL, NULL) != 0) {
        perror("PTRACE_DETACH");
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    if (kill(child, SIGUSR1) != 0) {
        perror("signal restored victim");
        close(status_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    return wait_for_clean_exit(child, status_fd);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 3 ||
        (strcmp(argv[1], "--spawn") != 0 &&
         strcmp(argv[1], "--expect-denied") != 0)) {
        fprintf(stderr,
                "Usage: %s --spawn <victim> | --expect-denied <victim>\n",
                argv[0]);
        return EXIT_FAILURE;
    }
    return run_demo(argv[2], strcmp(argv[1], "--expect-denied") == 0);
}
