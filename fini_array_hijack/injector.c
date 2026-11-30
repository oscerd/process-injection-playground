#include "demo_protocol.h"

#include <errno.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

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

static int read_remote(pid_t child, uintptr_t address, uintptr_t *value) {
    struct iovec local = {
        .iov_base = value,
        .iov_len = sizeof(*value),
    };
    struct iovec remote = {
        .iov_base = (void *)address,
        .iov_len = sizeof(*value),
    };
    ssize_t amount = process_vm_readv(child, &local, 1, &remote, 1, 0);
    return amount == (ssize_t)sizeof(*value) ? 0 : -1;
}

static int write_remote(pid_t child, uintptr_t address, uintptr_t value) {
    struct iovec local = {
        .iov_base = &value,
        .iov_len = sizeof(value),
    };
    struct iovec remote = {
        .iov_base = (void *)address,
        .iov_len = sizeof(value),
    };
    ssize_t amount = process_vm_writev(child, &local, 1, &remote, 1, 0);
    if (amount == (ssize_t)sizeof(value)) {
        return 0;
    }
    if (amount >= 0) {
        errno = EIO;
    }
    return -1;
}

static void terminate_child(pid_t child) {
    if (child <= 0) {
        return;
    }
    kill(child, SIGKILL);
    while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {
    }
}

static int wait_for_marker(int fd, unsigned char *marker) {
    struct pollfd descriptor = {
        .fd = fd,
        .events = POLLIN,
    };
    int result;
    do {
        result = poll(&descriptor, 1, 3000);
    } while (result < 0 && errno == EINTR);
    return result > 0 && read_exact(fd, marker, sizeof(*marker)) == 0 ? 0 : -1;
}

static int run_demo(const char *victim_program) {
    int ready_pipe[2];
    int control_pipe[2];
    int status_pipe[2];
    if (pipe(ready_pipe) != 0) {
        perror("ready pipe");
        return EXIT_FAILURE;
    }
    if (pipe(control_pipe) != 0) {
        perror("control pipe");
        close(ready_pipe[0]);
        close(ready_pipe[1]);
        return EXIT_FAILURE;
    }
    if (pipe(status_pipe) != 0) {
        perror("status pipe");
        close(ready_pipe[0]);
        close(ready_pipe[1]);
        close(control_pipe[0]);
        close(control_pipe[1]);
        return EXIT_FAILURE;
    }

    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        close(ready_pipe[0]);
        close(ready_pipe[1]);
        close(control_pipe[0]);
        close(control_pipe[1]);
        close(status_pipe[0]);
        close(status_pipe[1]);
        return EXIT_FAILURE;
    }
    if (child == 0) {
        close(ready_pipe[0]);
        close(control_pipe[1]);
        close(status_pipe[0]);
        if (set_fd_environment(FINI_DEMO_READY_FD, ready_pipe[1]) != 0 ||
            set_fd_environment(FINI_DEMO_CONTROL_FD, control_pipe[0]) != 0 ||
            set_fd_environment(FINI_DEMO_STATUS_FD, status_pipe[1]) != 0) {
            _exit(127);
        }
        execl(victim_program, victim_program, (char *)NULL);
        _exit(127);
    }

    close(ready_pipe[1]);
    close(control_pipe[0]);
    close(status_pipe[1]);

    struct fini_demo_ready ready;
    if (read_exact(ready_pipe[0], &ready, sizeof(ready)) != 0 ||
        ready.magic != FINI_DEMO_MAGIC || ready.slot_address == 0 ||
        ready.original_target == 0 || ready.redirected_target == 0 ||
        ready.expects_denial > 1) {
        fprintf(stderr, "[-] Victim did not publish a valid protocol record\n");
        close(ready_pipe[0]);
        close(control_pipe[1]);
        close(status_pipe[0]);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    close(ready_pipe[0]);

    printf("[*] Controlled child PID %d, .fini_array slot 0x%" PRIxPTR "\n",
           child, ready.slot_address);
    uintptr_t observed = 0;
    errno = 0;
    if (read_remote(child, ready.slot_address, &observed) != 0) {
        int read_error = errno;
        fprintf(stderr, "process_vm_readv: %s\n", strerror(read_error));
        close(control_pipe[1]);
        close(status_pipe[0]);
        terminate_child(child);
        return read_error == EPERM || read_error == EACCES ? 77
                                                           : EXIT_FAILURE;
    }
    if (observed != ready.original_target) {
        fprintf(stderr, "[-] Initial .fini_array entry was unexpected\n");
        close(control_pipe[1]);
        close(status_pipe[0]);
        terminate_child(child);
        return EXIT_FAILURE;
    }

    errno = 0;
    int write_result = write_remote(child, ready.slot_address,
                                    ready.redirected_target);
    int write_error = errno;
    if (ready.expects_denial == 0 && write_result != 0) {
        fprintf(stderr, "process_vm_writev: %s\n", strerror(write_error));
        close(control_pipe[1]);
        close(status_pipe[0]);
        terminate_child(child);
        return write_error == EPERM || write_error == EACCES ? 77
                                                             : EXIT_FAILURE;
    }
    if (ready.expects_denial != 0) {
        if (write_result == 0) {
            fprintf(stderr, "[-] Full RELRO write unexpectedly succeeded\n");
            close(control_pipe[1]);
            close(status_pipe[0]);
            terminate_child(child);
            return EXIT_FAILURE;
        }
        if (write_error == EPERM || write_error == EACCES) {
            fprintf(stderr,
                    "[SKIP] Access policy masked the mapping-permission test\n");
            close(control_pipe[1]);
            close(status_pipe[0]);
            terminate_child(child);
            return 77;
        }
        if (write_error != EFAULT) {
            fprintf(stderr, "[-] Expected EFAULT, received %s\n",
                    strerror(write_error));
            close(control_pipe[1]);
            close(status_pipe[0]);
            terminate_child(child);
            return EXIT_FAILURE;
        }
    }

    observed = 0;
    if (read_remote(child, ready.slot_address, &observed) != 0 ||
        observed != (ready.expects_denial != 0 ? ready.original_target
                                              : ready.redirected_target)) {
        fprintf(stderr, "[-] .fini_array verification failed\n");
        close(control_pipe[1]);
        close(status_pipe[0]);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    puts(ready.expects_denial != 0
             ? "[+] Full RELRO rejected the write and preserved the entry"
             : "[+] Replaced the writable entry with an existing callback");

    unsigned char command = 'G';
    if (write(control_pipe[1], &command, sizeof(command)) !=
        (ssize_t)sizeof(command)) {
        perror("release victim");
        close(control_pipe[1]);
        close(status_pipe[0]);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    close(control_pipe[1]);

    unsigned char marker = 0;
    if (wait_for_marker(status_pipe[0], &marker) != 0) {
        fprintf(stderr, "[-] Timed out waiting for termination callback\n");
        close(status_pipe[0]);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    close(status_pipe[0]);

    int status = 0;
    if (waitpid(child, &status, 0) < 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        fprintf(stderr, "[-] Victim did not exit cleanly\n");
        terminate_child(child);
        return EXIT_FAILURE;
    }

    unsigned char expected_marker = ready.expects_denial != 0 ? 'N' : 'R';
    if (marker != expected_marker) {
        fprintf(stderr, "[-] Unexpected termination callback marker\n");
        return EXIT_FAILURE;
    }
    puts(ready.expects_denial != 0
             ? "[+] Normal termination callback ran"
             : "[+] Redirected termination callback ran");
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
