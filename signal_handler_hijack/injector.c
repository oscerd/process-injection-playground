#include "demo_protocol.h"

#include <errno.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__x86_64__)
#error "The signal-handler redirection lab currently supports x86_64 only"
#endif

#define KERNEL_SIGNAL_SET_SIZE 8U

struct kernel_signal_action {
    uint64_t handler;
    uint64_t flags;
    uint64_t restorer;
    uint64_t mask;
};

_Static_assert(sizeof(struct kernel_signal_action) == SIGNAL_DEMO_ACTION_SIZE,
               "Unexpected kernel signal-action layout");

struct saved_state {
    struct user_regs_struct registers;
    unsigned char patch[SIGNAL_DEMO_PATCH_SIZE];
    unsigned char scratch[SIGNAL_DEMO_ACTION_SIZE];
};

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
                          struct signal_demo_ready *ready) {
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
        if (set_fd_environment(SIGNAL_DEMO_READY_FD, ready_pipe[1]) != 0 ||
            set_fd_environment(SIGNAL_DEMO_MARKER_FD, marker_pipe[1]) != 0) {
            _exit(127);
        }
        execl(program, program, (char *)NULL);
        _exit(127);
    }

    close(ready_pipe[1]);
    close(marker_pipe[1]);
    if (read_exact(ready_pipe[0], ready, sizeof(*ready)) != 0 ||
        ready->magic != SIGNAL_DEMO_MAGIC || ready->patch_address == 0 ||
        ready->scratch_address == 0 || ready->original_handler == 0 ||
        ready->redirected_handler == 0 || ready->expects_denial > 1) {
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

static int attach_and_save(pid_t child, const struct signal_demo_ready *ready,
                           struct saved_state *state) {
    if (ptrace(PTRACE_ATTACH, child, NULL, NULL) != 0) {
        return -1;
    }

    int status = 0;
    if (waitpid(child, &status, 0) < 0 || !WIFSTOPPED(status) ||
        ptrace(PTRACE_SETOPTIONS, child, NULL,
               (void *)(uintptr_t)PTRACE_O_EXITKILL) != 0 ||
        ptrace(PTRACE_GETREGS, child, NULL, &state->registers) != 0 ||
        read_remote(child, ready->patch_address, state->patch,
                    sizeof(state->patch)) != 0 ||
        read_remote(child, ready->scratch_address, state->scratch,
                    sizeof(state->scratch)) != 0) {
        return -1;
    }
    return 0;
}

static int restore_and_detach(pid_t child,
                              const struct signal_demo_ready *ready,
                              const struct saved_state *state) {
    if (write_remote(child, ready->patch_address, state->patch,
                     sizeof(state->patch)) != 0 ||
        write_remote(child, ready->scratch_address, state->scratch,
                     sizeof(state->scratch)) != 0 ||
        ptrace(PTRACE_SETREGS, child, NULL, &state->registers) != 0) {
        return -1;
    }

    unsigned char patch_check[SIGNAL_DEMO_PATCH_SIZE];
    unsigned char scratch_check[SIGNAL_DEMO_ACTION_SIZE];
    if (read_remote(child, ready->patch_address, patch_check,
                    sizeof(patch_check)) != 0 ||
        read_remote(child, ready->scratch_address, scratch_check,
                    sizeof(scratch_check)) != 0 ||
        memcmp(patch_check, state->patch, sizeof(patch_check)) != 0 ||
        memcmp(scratch_check, state->scratch, sizeof(scratch_check)) != 0 ||
        ptrace(PTRACE_DETACH, child, NULL, NULL) != 0) {
        return -1;
    }
    return 0;
}

static int stage_syscall_stub(pid_t child,
                              const struct signal_demo_ready *ready) {
    unsigned char stub[SIGNAL_DEMO_PATCH_SIZE];
    memset(stub, 0x90, sizeof(stub));
    stub[0] = 0x0f;
    stub[1] = 0x05;
    stub[2] = 0xcc;
    return write_remote(child, ready->patch_address, stub, sizeof(stub));
}

static int run_rt_sigaction(pid_t child,
                            const struct signal_demo_ready *ready,
                            const struct user_regs_struct *saved_registers,
                            uint64_t action_address,
                            uint64_t old_action_address,
                            uint64_t *result) {
    struct user_regs_struct registers = *saved_registers;
    registers.rax = SYS_rt_sigaction;
    registers.orig_rax = (uint64_t)-1;
    registers.rdi = SIGUSR2;
    registers.rsi = action_address;
    registers.rdx = old_action_address;
    registers.r10 = KERNEL_SIGNAL_SET_SIZE;
    registers.rip = ready->patch_address;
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

static int fail_after_spawn(pid_t child, int marker_fd) {
    close(marker_fd);
    terminate_child(child);
    return EXIT_FAILURE;
}

static int finish_child(pid_t child, int marker_fd) {
    close(marker_fd);
    int status = 0;
    if (kill(child, SIGTERM) != 0 || waitpid(child, &status, 0) < 0 ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        terminate_child(child);
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

static int run_demo(const char *victim_program) {
    struct signal_demo_ready ready;
    int marker_fd = -1;
    pid_t child = spawn_victim(victim_program, &marker_fd, &ready);
    if (child < 0) {
        return EXIT_FAILURE;
    }

    printf("[*] Attaching to controlled child PID %d\n", child);
    struct saved_state initial_state;
    errno = 0;
    if (attach_and_save(child, &ready, &initial_state) != 0) {
        int attach_error = errno;
        fprintf(stderr, "attach and save: %s\n", strerror(attach_error));
        fail_after_spawn(child, marker_fd);
        return attach_error == EPERM || attach_error == EACCES ? 77
                                                               : EXIT_FAILURE;
    }
    if (stage_syscall_stub(child, &ready) != 0) {
        perror("stage syscall stub");
        return fail_after_spawn(child, marker_fd);
    }

    uint64_t syscall_result = 0;
    if (run_rt_sigaction(child, &ready, &initial_state.registers, 0,
                         ready.scratch_address, &syscall_result) != 0) {
        perror("query remote signal action");
        return fail_after_spawn(child, marker_fd);
    }

    int syscall_error = 0;
    int query_failed = result_is_error(syscall_result, &syscall_error);
    if (ready.expects_denial != 0) {
        if (!query_failed || syscall_error != EACCES) {
            fprintf(stderr, "[-] Seccomp did not reject rt_sigaction as expected\n");
            return fail_after_spawn(child, marker_fd);
        }
        if (restore_and_detach(child, &ready, &initial_state) != 0) {
            perror("restore denied case");
            return fail_after_spawn(child, marker_fd);
        }
        puts("[+] Seccomp rejected remote rt_sigaction with EACCES");
        if (kill(child, SIGUSR2) != 0 || wait_for_marker(marker_fd, 'O') != 0) {
            fprintf(stderr, "[-] Original signal handler was not preserved\n");
            return fail_after_spawn(child, marker_fd);
        }
        puts("[+] Original signal handler remained active");
        return finish_child(child, marker_fd);
    }

    if (query_failed) {
        fprintf(stderr, "remote rt_sigaction query: %s\n",
                strerror(syscall_error));
        fail_after_spawn(child, marker_fd);
        return syscall_error == EPERM || syscall_error == EACCES ||
                       syscall_error == ENOSYS
                   ? 77
                   : EXIT_FAILURE;
    }

    struct kernel_signal_action original_action;
    if (read_remote(child, ready.scratch_address, &original_action,
                    sizeof(original_action)) != 0 ||
        original_action.handler != ready.original_handler) {
        fprintf(stderr, "[-] Published and kernel signal handlers differ\n");
        return fail_after_spawn(child, marker_fd);
    }

    struct kernel_signal_action redirected_action = original_action;
    redirected_action.handler = ready.redirected_handler;
    if (write_remote(child, ready.scratch_address, &redirected_action,
                     sizeof(redirected_action)) != 0 ||
        run_rt_sigaction(child, &ready, &initial_state.registers,
                         ready.scratch_address, 0, &syscall_result) != 0 ||
        result_is_error(syscall_result, &syscall_error) ||
        syscall_result != 0) {
        fprintf(stderr, "[-] Could not install redirected signal handler\n");
        return fail_after_spawn(child, marker_fd);
    }

    if (restore_and_detach(child, &ready, &initial_state) != 0) {
        perror("restore after redirect");
        return fail_after_spawn(child, marker_fd);
    }
    puts("[+] Installed redirected handler and restored temporary trace state");

    if (kill(child, SIGUSR2) != 0 || wait_for_marker(marker_fd, 'R') != 0) {
        fprintf(stderr, "[-] Redirected signal handler did not run\n");
        return fail_after_spawn(child, marker_fd);
    }
    puts("[+] SIGUSR2 selected the existing redirected callback");

    struct saved_state restoration_state;
    if (attach_and_save(child, &ready, &restoration_state) != 0 ||
        stage_syscall_stub(child, &ready) != 0 ||
        write_remote(child, ready.scratch_address, &original_action,
                     sizeof(original_action)) != 0 ||
        run_rt_sigaction(child, &ready, &restoration_state.registers,
                         ready.scratch_address, 0, &syscall_result) != 0 ||
        result_is_error(syscall_result, &syscall_error) ||
        syscall_result != 0 ||
        run_rt_sigaction(child, &ready, &restoration_state.registers, 0,
                         ready.scratch_address, &syscall_result) != 0 ||
        result_is_error(syscall_result, &syscall_error) ||
        read_remote(child, ready.scratch_address, &redirected_action,
                    sizeof(redirected_action)) != 0 ||
        memcmp(&redirected_action, &original_action,
               sizeof(original_action)) != 0) {
        fprintf(stderr, "[-] Could not restore and verify original action\n");
        return fail_after_spawn(child, marker_fd);
    }

    if (restore_and_detach(child, &ready, &restoration_state) != 0) {
        perror("restore after action reset");
        return fail_after_spawn(child, marker_fd);
    }
    puts("[+] Restored and verified the original kernel signal action");

    if (kill(child, SIGUSR2) != 0 || wait_for_marker(marker_fd, 'O') != 0) {
        fprintf(stderr, "[-] Restored original signal handler did not run\n");
        return fail_after_spawn(child, marker_fd);
    }
    puts("[+] SIGUSR2 selected the original callback again");
    return finish_child(child, marker_fd);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 3 || strcmp(argv[1], "--spawn") != 0) {
        fprintf(stderr, "Usage: %s --spawn <victim-program>\n", argv[0]);
        return EXIT_FAILURE;
    }
    return run_demo(argv[2]);
}
