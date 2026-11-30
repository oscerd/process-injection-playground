#include "demo_protocol.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__x86_64__)
#error "The remote mmap execution lab currently supports x86_64 only"
#endif

#define STAGED_MAPPING_SIZE 4096U

static void terminate_child(pid_t child) {
    if (child <= 0) {
        return;
    }
    kill(child, SIGKILL);
    while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {
    }
}

static int set_fd_environment(const char *name, int fd) {
    char text[32];
    int length = snprintf(text, sizeof(text), "%d", fd);
    return length < 0 || (size_t)length >= sizeof(text) ||
                   setenv(name, text, 1) != 0
               ? -1
               : 0;
}

static int read_exact(int fd, void *buffer, size_t length) {
    unsigned char *cursor = buffer;
    while (length > 0) {
        ssize_t bytes_read = read(fd, cursor, length);
        if (bytes_read < 0 && errno == EINTR) {
            continue;
        }
        if (bytes_read <= 0) {
            return -1;
        }
        cursor += (size_t)bytes_read;
        length -= (size_t)bytes_read;
    }
    return 0;
}

static int wait_for_marker(int fd, unsigned char expected) {
    struct pollfd descriptor = {
        .fd = fd,
        .events = POLLIN,
    };
    int result;
    do {
        result = poll(&descriptor, 1, 3000);
    } while (result < 0 && errno == EINTR);

    unsigned char marker = 0;
    return result > 0 && read_exact(fd, &marker, sizeof(marker)) == 0 &&
                   marker == expected
               ? 0
               : -1;
}

static pid_t spawn_victim(const char *program, int *marker_read_fd,
                          struct mmap_demo_ready *ready) {
    int ready_pipe[2];
    int marker_pipe[2];
    if (pipe(ready_pipe) != 0) {
        perror("ready pipe");
        return -1;
    }
    if (pipe(marker_pipe) != 0) {
        perror("marker pipe");
        close(ready_pipe[0]);
        close(ready_pipe[1]);
        return -1;
    }

    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        close(ready_pipe[0]);
        close(ready_pipe[1]);
        close(marker_pipe[0]);
        close(marker_pipe[1]);
        return -1;
    }
    if (child == 0) {
        close(ready_pipe[0]);
        close(marker_pipe[0]);
        if (set_fd_environment(MMAP_DEMO_READY_FD, ready_pipe[1]) != 0 ||
            set_fd_environment(MMAP_DEMO_MARKER_FD, marker_pipe[1]) != 0) {
            _exit(127);
        }
        execl(program, program, (char *)NULL);
        _exit(127);
    }

    close(ready_pipe[1]);
    close(marker_pipe[1]);
    if (read_exact(ready_pipe[0], ready, sizeof(*ready)) != 0 ||
        ready->magic != MMAP_DEMO_MAGIC || ready->patch_address == 0 ||
        ready->marker_address == 0 ||
        ready->initial_marker != MMAP_DEMO_INITIAL_MARKER ||
        ready->executed_marker != MMAP_DEMO_EXECUTED_MARKER ||
        ready->expects_exec_denial > 1) {
        fprintf(stderr, "[-] Victim did not publish a valid protocol record\n");
        close(ready_pipe[0]);
        close(marker_pipe[0]);
        terminate_child(child);
        return -1;
    }
    close(ready_pipe[0]);
    *marker_read_fd = marker_pipe[0];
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

static int run_remote_syscall(pid_t child, uint64_t patch_address,
                              const struct user_regs_struct *saved_registers,
                              uint64_t syscall_number, uint64_t argument1,
                              uint64_t argument2, uint64_t argument3,
                              uint64_t argument4, uint64_t argument5,
                              uint64_t argument6, uint64_t *result) {
    struct user_regs_struct registers = *saved_registers;
    registers.rax = syscall_number;
    registers.orig_rax = (uint64_t)-1;
    registers.rdi = argument1;
    registers.rsi = argument2;
    registers.rdx = argument3;
    registers.r10 = argument4;
    registers.r8 = argument5;
    registers.r9 = argument6;
    registers.rip = patch_address;
    if (ptrace(PTRACE_SETREGS, child, NULL, &registers) != 0 ||
        ptrace(PTRACE_CONT, child, NULL, NULL) != 0) {
        return -1;
    }

    int status = 0;
    if (waitpid(child, &status, 0) < 0 || !WIFSTOPPED(status) ||
        WSTOPSIG(status) != SIGTRAP ||
        ptrace(PTRACE_GETREGS, child, NULL, &registers) != 0) {
        errno = EIO;
        return -1;
    }
    *result = registers.rax;
    return 0;
}

static int result_is_error(uint64_t result, int *error_number) {
    int64_t signed_result = (int64_t)result;
    if (signed_result < 0 && signed_result >= -4095) {
        *error_number = (int)-signed_result;
        return 1;
    }
    return 0;
}

static size_t build_marker_stub(unsigned char *stub, uint64_t marker_address,
                                uint64_t marker_value) {
    size_t cursor = 0;
    stub[cursor++] = 0x48;
    stub[cursor++] = 0xb8;
    memcpy(stub + cursor, &marker_address, sizeof(marker_address));
    cursor += sizeof(marker_address);
    stub[cursor++] = 0x48;
    stub[cursor++] = 0xba;
    memcpy(stub + cursor, &marker_value, sizeof(marker_value));
    cursor += sizeof(marker_value);
    stub[cursor++] = 0x48;
    stub[cursor++] = 0x89;
    stub[cursor++] = 0x10;
    stub[cursor++] = 0xcc;
    return cursor;
}

static int mapping_has_permissions(pid_t child, uint64_t address,
                                   const char *expected_permissions) {
    char maps_path[64];
    int length = snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", child);
    if (length < 0 || (size_t)length >= sizeof(maps_path)) {
        return 0;
    }
    FILE *maps = fopen(maps_path, "r");
    if (maps == NULL) {
        return 0;
    }

    int matched = 0;
    char line[PATH_MAX + 128];
    while (fgets(line, sizeof(line), maps) != NULL) {
        uint64_t start = 0;
        uint64_t end = 0;
        char permissions[5] = {0};
        if (sscanf(line, "%" SCNx64 "-%" SCNx64 " %4s", &start, &end,
                   permissions) == 3 &&
            address >= start && address < end) {
            matched = strcmp(permissions, expected_permissions) == 0;
            break;
        }
    }
    fclose(maps);
    return matched;
}

static int fail_after_spawn(pid_t child, int marker_fd) {
    close(marker_fd);
    terminate_child(child);
    return EXIT_FAILURE;
}

static int run_demo(const char *victim_program) {
    struct mmap_demo_ready ready;
    int marker_fd = -1;
    pid_t child = spawn_victim(victim_program, &marker_fd, &ready);
    if (child < 0) {
        return EXIT_FAILURE;
    }

    printf("[*] Attaching to controlled child PID %d\n", child);
    errno = 0;
    if (ptrace(PTRACE_ATTACH, child, NULL, NULL) != 0) {
        int attach_error = errno;
        fprintf(stderr, "PTRACE_ATTACH: %s\n", strerror(attach_error));
        fail_after_spawn(child, marker_fd);
        return attach_error == EPERM || attach_error == EACCES ? 77
                                                               : EXIT_FAILURE;
    }

    int status = 0;
    if (waitpid(child, &status, 0) < 0 || !WIFSTOPPED(status) ||
        ptrace(PTRACE_SETOPTIONS, child, NULL,
               (void *)(uintptr_t)PTRACE_O_EXITKILL) != 0) {
        perror("prepare tracee");
        return fail_after_spawn(child, marker_fd);
    }

    struct user_regs_struct saved_registers;
    unsigned char saved_patch[MMAP_DEMO_PATCH_SIZE];
    uint64_t saved_marker = 0;
    if (ptrace(PTRACE_GETREGS, child, NULL, &saved_registers) != 0 ||
        read_remote(child, ready.patch_address, saved_patch,
                    sizeof(saved_patch)) != 0 ||
        read_remote(child, ready.marker_address, &saved_marker,
                    sizeof(saved_marker)) != 0 ||
        saved_marker != ready.initial_marker) {
        perror("save remote state");
        return fail_after_spawn(child, marker_fd);
    }

    unsigned char syscall_stub[MMAP_DEMO_PATCH_SIZE];
    memset(syscall_stub, 0x90, sizeof(syscall_stub));
    syscall_stub[0] = 0x0f;
    syscall_stub[1] = 0x05;
    syscall_stub[2] = 0xcc;
    if (write_remote(child, ready.patch_address, syscall_stub,
                     sizeof(syscall_stub)) != 0) {
        perror("stage syscall stub");
        return fail_after_spawn(child, marker_fd);
    }

    uint64_t syscall_result = 0;
    if (run_remote_syscall(child, ready.patch_address, &saved_registers,
                           SYS_mmap, 0, STAGED_MAPPING_SIZE,
                           PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)-1, 0,
                           &syscall_result) != 0) {
        perror("remote mmap");
        return fail_after_spawn(child, marker_fd);
    }
    int syscall_error = 0;
    if (result_is_error(syscall_result, &syscall_error)) {
        fprintf(stderr, "remote mmap: %s\n", strerror(syscall_error));
        fail_after_spawn(child, marker_fd);
        return syscall_error == EPERM || syscall_error == EACCES ||
                       syscall_error == ENOSYS
                   ? 77
                   : EXIT_FAILURE;
    }
    uint64_t mapping_address = syscall_result;
    if (!mapping_has_permissions(child, mapping_address, "rw-p")) {
        fprintf(stderr, "[-] New mapping was not private read-write memory\n");
        return fail_after_spawn(child, marker_fd);
    }
    printf("[+] Created remote RW mapping at 0x%" PRIx64 "\n",
           mapping_address);

    unsigned char marker_stub[32];
    memset(marker_stub, 0x90, sizeof(marker_stub));
    size_t marker_stub_length = build_marker_stub(
        marker_stub, ready.marker_address, ready.executed_marker);
    if (marker_stub_length > sizeof(marker_stub) ||
        write_remote(child, mapping_address, marker_stub,
                     marker_stub_length) != 0) {
        perror("stage marker stub");
        return fail_after_spawn(child, marker_fd);
    }

    if (run_remote_syscall(child, ready.patch_address, &saved_registers,
                           SYS_mprotect, mapping_address, STAGED_MAPPING_SIZE,
                           PROT_READ | PROT_EXEC, 0, 0, 0,
                           &syscall_result) != 0) {
        perror("remote mprotect");
        return fail_after_spawn(child, marker_fd);
    }
    int mprotect_failed = result_is_error(syscall_result, &syscall_error);
    if (ready.expects_exec_denial != 0) {
        if (!mprotect_failed || syscall_error != EACCES ||
            !mapping_has_permissions(child, mapping_address, "rw-p")) {
            fprintf(stderr,
                    "[-] Seccomp case did not preserve the RW mapping with "
                    "EACCES\n");
            return fail_after_spawn(child, marker_fd);
        }
        puts("[+] Seccomp rejected the executable transition with EACCES");
    } else {
        if (mprotect_failed) {
            fprintf(stderr, "remote mprotect: %s\n", strerror(syscall_error));
            fail_after_spawn(child, marker_fd);
            return syscall_error == EPERM || syscall_error == EACCES
                       ? 77
                       : EXIT_FAILURE;
        }
        if (!mapping_has_permissions(child, mapping_address, "r-xp")) {
            fprintf(stderr, "[-] Mapping did not become private RX memory\n");
            return fail_after_spawn(child, marker_fd);
        }
        puts("[+] Changed the staged mapping from RW to RX");

        struct user_regs_struct execution_registers = saved_registers;
        execution_registers.rip = mapping_address;
        execution_registers.orig_rax = (uint64_t)-1;
        if (ptrace(PTRACE_SETREGS, child, NULL, &execution_registers) != 0 ||
            ptrace(PTRACE_CONT, child, NULL, NULL) != 0 ||
            waitpid(child, &status, 0) < 0 || !WIFSTOPPED(status) ||
            WSTOPSIG(status) != SIGTRAP) {
            fprintf(stderr, "[-] Staged marker did not trap as expected\n");
            return fail_after_spawn(child, marker_fd);
        }

        uint64_t observed_marker = 0;
        if (read_remote(child, ready.marker_address, &observed_marker,
                        sizeof(observed_marker)) != 0 ||
            observed_marker != ready.executed_marker) {
            fprintf(stderr, "[-] Staged marker did not execute\n");
            return fail_after_spawn(child, marker_fd);
        }
        puts("[+] Executed the benign marker stub and regained control");
    }

    if (run_remote_syscall(child, ready.patch_address, &saved_registers,
                           SYS_munmap, mapping_address, STAGED_MAPPING_SIZE,
                           0, 0, 0, 0, &syscall_result) != 0 ||
        result_is_error(syscall_result, &syscall_error) ||
        syscall_result != 0) {
        fprintf(stderr, "[-] Remote munmap failed\n");
        return fail_after_spawn(child, marker_fd);
    }

    if (write_remote(child, ready.patch_address, saved_patch,
                     sizeof(saved_patch)) != 0 ||
        write_remote(child, ready.marker_address, &saved_marker,
                     sizeof(saved_marker)) != 0 ||
        ptrace(PTRACE_SETREGS, child, NULL, &saved_registers) != 0) {
        perror("restore remote state");
        return fail_after_spawn(child, marker_fd);
    }

    unsigned char patch_check[MMAP_DEMO_PATCH_SIZE];
    uint64_t marker_check = 0;
    if (read_remote(child, ready.patch_address, patch_check,
                    sizeof(patch_check)) != 0 ||
        read_remote(child, ready.marker_address, &marker_check,
                    sizeof(marker_check)) != 0 ||
        memcmp(patch_check, saved_patch, sizeof(patch_check)) != 0 ||
        marker_check != saved_marker ||
        mapping_has_permissions(child, mapping_address, "r-xp") ||
        mapping_has_permissions(child, mapping_address, "rw-p")) {
        fprintf(stderr, "[-] State restoration verification failed\n");
        return fail_after_spawn(child, marker_fd);
    }

    if (ptrace(PTRACE_DETACH, child, NULL, NULL) != 0) {
        perror("PTRACE_DETACH");
        return fail_after_spawn(child, marker_fd);
    }
    puts("[+] Restored registers, patch bytes, and marker; removed mapping");

    if (kill(child, SIGUSR1) != 0 || wait_for_marker(marker_fd, 'A') != 0) {
        fprintf(stderr, "[-] Restored victim did not answer SIGUSR1\n");
        return fail_after_spawn(child, marker_fd);
    }
    close(marker_fd);

    if (kill(child, SIGTERM) != 0 || waitpid(child, &status, 0) < 0 ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "[-] Restored victim did not exit cleanly\n");
        terminate_child(child);
        return EXIT_FAILURE;
    }
    puts("[+] Victim resumed and exited with its original marker");
    return EXIT_SUCCESS;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 3 || strcmp(argv[1], "--spawn") != 0) {
        fprintf(stderr, "Usage: %s --spawn <victim-program>\n", argv[0]);
        return EXIT_FAILURE;
    }
    return run_demo(argv[2]);
}
