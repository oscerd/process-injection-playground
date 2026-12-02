#include "demo_protocol.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/memfd.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__x86_64__)
#error "The seccomp notification lab currently supports x86_64 only"
#endif

enum supervision_mode {
    SUPERVISE_INJECT,
    SUPERVISE_DENY,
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

static int pwrite_all(int fd, const void *buffer, size_t length,
                      off_t offset) {
    const unsigned char *cursor = buffer;
    while (length > 0) {
        ssize_t written = pwrite(fd, cursor, length, offset);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            return -1;
        }
        cursor += (size_t)written;
        length -= (size_t)written;
        offset += written;
    }
    return 0;
}

static int copy_to_memfd(const char *source_path) {
    int source_fd = open(source_path, O_RDONLY | O_CLOEXEC);
    if (source_fd < 0) {
        return -1;
    }
    int memory_fd = memfd_create("seccomp-notify-demo", MFD_CLOEXEC);
    if (memory_fd < 0) {
        int memory_error = errno;
        close(source_fd);
        errno = memory_error;
        return -1;
    }

    unsigned char buffer[16U * 1024U];
    off_t offset = 0;
    for (;;) {
        ssize_t bytes_read = read(source_fd, buffer, sizeof(buffer));
        if (bytes_read == 0) {
            break;
        }
        if (bytes_read < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(source_fd);
            close(memory_fd);
            return -1;
        }
        if (pwrite_all(memory_fd, buffer, (size_t)bytes_read, offset) != 0) {
            close(source_fd);
            close(memory_fd);
            return -1;
        }
        offset += bytes_read;
    }
    close(source_fd);
    return memory_fd;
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
    if (result <= 0) {
        return -1;
    }

    unsigned char marker = 0;
    ssize_t amount;
    do {
        amount = read(fd, &marker, sizeof(marker));
    } while (amount < 0 && errno == EINTR);
    return amount == (ssize_t)sizeof(marker) && marker == expected ? 0 : -1;
}

static int receive_listener(int socket_fd,
                            struct seccomp_demo_listener_record *record) {
    struct iovec payload = {
        .iov_base = record,
        .iov_len = sizeof(*record),
    };
    union {
        struct cmsghdr alignment;
        unsigned char bytes[CMSG_SPACE(sizeof(int))];
    } control;
    memset(&control, 0, sizeof(control));

    struct msghdr message;
    memset(&message, 0, sizeof(message));
    message.msg_iov = &payload;
    message.msg_iovlen = 1;
    message.msg_control = control.bytes;
    message.msg_controllen = sizeof(control.bytes);

    ssize_t received;
    do {
        received = recvmsg(socket_fd, &message, 0);
    } while (received < 0 && errno == EINTR);
    if (received == 0) {
        errno = ENOTCONN;
        return -2;
    }
    if (received != (ssize_t)sizeof(*record) ||
        (message.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) != 0) {
        errno = EPROTO;
        return -1;
    }

    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    if (header == NULL || header->cmsg_level != SOL_SOCKET ||
        header->cmsg_type != SCM_RIGHTS ||
        header->cmsg_len != CMSG_LEN(sizeof(int))) {
        errno = EPROTO;
        return -1;
    }
    int listener_fd = -1;
    memcpy(&listener_fd, CMSG_DATA(header), sizeof(listener_fd));
    return listener_fd;
}

static pid_t spawn_victim(const char *program, enum supervision_mode mode,
                          int *socket_fd, int *marker_fd) {
    int sockets[2];
    int marker_pipe[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sockets) != 0) {
        perror("socketpair");
        return -1;
    }
    if (pipe(marker_pipe) != 0) {
        perror("marker pipe");
        close(sockets[0]);
        close(sockets[1]);
        return -1;
    }

    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        close(sockets[0]);
        close(sockets[1]);
        close(marker_pipe[0]);
        close(marker_pipe[1]);
        return -1;
    }
    if (child == 0) {
        close(sockets[0]);
        close(marker_pipe[0]);
        if (set_fd_environment(SECCOMP_DEMO_SOCKET_FD, sockets[1]) != 0 ||
            set_fd_environment(SECCOMP_DEMO_MARKER_FD, marker_pipe[1]) != 0 ||
            (mode == SUPERVISE_DENY &&
             setenv(SECCOMP_DEMO_EXPECT_DENY, "1", 1) != 0)) {
            _exit(127);
        }
        execl(program, program, (char *)NULL);
        _exit(127);
    }

    close(sockets[1]);
    close(marker_pipe[1]);
    *socket_fd = sockets[0];
    *marker_fd = marker_pipe[0];
    return child;
}

static int wait_for_child(pid_t child) {
    int status = 0;
    if (waitpid(child, &status, 0) < 0) {
        return EXIT_FAILURE;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 77) {
        return 77;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? EXIT_SUCCESS
                                                        : EXIT_FAILURE;
}

static int send_denial(int listener_fd, uint64_t notification_id) {
    struct seccomp_notif_resp response;
    memset(&response, 0, sizeof(response));
    response.id = notification_id;
    response.error = -EACCES;
    return ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &response);
}

static int run_demo(enum supervision_mode mode, const char *library,
                    const char *victim_program) {
    char library_path[PATH_MAX];
    if (realpath(library, library_path) == NULL) {
        perror("realpath shared object");
        return EXIT_FAILURE;
    }

    int memory_fd = -1;
    if (mode == SUPERVISE_INJECT) {
        memory_fd = copy_to_memfd(library_path);
        if (memory_fd < 0) {
            int memory_error = errno;
            fprintf(stderr, "memfd staging: %s\n", strerror(memory_error));
            return memory_error == ENOSYS || memory_error == EPERM ||
                           memory_error == EACCES
                       ? 77
                       : EXIT_FAILURE;
        }
    }

    int socket_fd = -1;
    int marker_fd = -1;
    pid_t child = spawn_victim(victim_program, mode, &socket_fd, &marker_fd);
    if (child < 0) {
        if (memory_fd >= 0) {
            close(memory_fd);
        }
        return EXIT_FAILURE;
    }

    struct seccomp_demo_listener_record record;
    int listener_fd = receive_listener(socket_fd, &record);
    close(socket_fd);
    if (listener_fd < 0) {
        int child_result = EXIT_FAILURE;
        if (listener_fd == -2) {
            child_result = wait_for_child(child);
        } else {
            terminate_child(child);
        }
        close(marker_fd);
        if (memory_fd >= 0) {
            close(memory_fd);
        }
        return child_result == 77 ? 77 : EXIT_FAILURE;
    }
    if (record.magic != SECCOMP_DEMO_MAGIC || record.target_pid != child) {
        fprintf(stderr, "[-] Invalid listener protocol record\n");
        close(listener_fd);
        close(marker_fd);
        if (memory_fd >= 0) {
            close(memory_fd);
        }
        terminate_child(child);
        return EXIT_FAILURE;
    }

    struct seccomp_notif_sizes sizes;
    memset(&sizes, 0, sizeof(sizes));
    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes) != 0) {
        int sizes_error = errno;
        fprintf(stderr, "SECCOMP_GET_NOTIF_SIZES: %s\n",
                strerror(sizes_error));
        close(listener_fd);
        close(marker_fd);
        if (memory_fd >= 0) {
            close(memory_fd);
        }
        terminate_child(child);
        return sizes_error == ENOSYS || sizes_error == EINVAL ? 77
                                                              : EXIT_FAILURE;
    }

    struct seccomp_notif *request = calloc(1, sizes.seccomp_notif);
    if (request == NULL) {
        close(listener_fd);
        close(marker_fd);
        if (memory_fd >= 0) {
            close(memory_fd);
        }
        terminate_child(child);
        return EXIT_FAILURE;
    }
    int receive_result;
    do {
        receive_result = ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_RECV, request);
    } while (receive_result < 0 && errno == EINTR);
    if (receive_result != 0 || request->pid != (uint32_t)child ||
        request->data.arch != AUDIT_ARCH_X86_64 ||
        request->data.nr != SYS_memfd_create ||
        request->data.args[1] != MFD_CLOEXEC ||
        ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &request->id) != 0) {
        fprintf(stderr, "[-] Invalid or stale seccomp notification\n");
        free(request);
        close(listener_fd);
        close(marker_fd);
        if (memory_fd >= 0) {
            close(memory_fd);
        }
        terminate_child(child);
        return EXIT_FAILURE;
    }

    int mediation_result = 0;
    if (mode == SUPERVISE_DENY) {
        mediation_result = send_denial(listener_fd, request->id);
        if (mediation_result == 0) {
            puts("[+] Returned EACCES for the supervised memfd request");
        }
    } else {
        struct seccomp_notif_addfd addition;
        memset(&addition, 0, sizeof(addition));
        addition.id = request->id;
        addition.flags = SECCOMP_ADDFD_FLAG_SEND;
        addition.srcfd = (uint32_t)memory_fd;
        addition.newfd_flags = O_CLOEXEC;
        mediation_result =
            ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_ADDFD, &addition);
        if (mediation_result >= 0) {
            printf("[+] Atomically installed memfd as target descriptor %d\n",
                   mediation_result);
            mediation_result = 0;
        }
    }
    int mediation_error = errno;
    free(request);
    close(listener_fd);
    if (memory_fd >= 0) {
        close(memory_fd);
    }
    if (mediation_result != 0) {
        fprintf(stderr, "seccomp notification response: %s\n",
                strerror(mediation_error));
        close(marker_fd);
        terminate_child(child);
        return mediation_error == ENOSYS || mediation_error == ENOTTY ||
                       mediation_error == EINVAL || mediation_error == EPERM ||
                       mediation_error == EACCES
                   ? 77
                   : EXIT_FAILURE;
    }

    if (mode == SUPERVISE_INJECT && wait_for_marker(marker_fd, 'L') != 0) {
        fprintf(stderr, "[-] Supplied library constructor did not run\n");
        close(marker_fd);
        terminate_child(child);
        return EXIT_FAILURE;
    }
    close(marker_fd);

    int child_result = wait_for_child(child);
    if (child_result != EXIT_SUCCESS) {
        fprintf(stderr, "[-] Supervised victim did not exit cleanly\n");
        return child_result;
    }
    puts(mode == SUPERVISE_INJECT
             ? "[+] Victim loaded and executed the supplied benign object"
             : "[+] Victim confirmed the supervised denial");
    return EXIT_SUCCESS;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 7 || strcmp(argv[1], "--mode") != 0 ||
        strcmp(argv[3], "--library") != 0 ||
        strcmp(argv[5], "--spawn") != 0) {
        fprintf(stderr,
                "Usage: %s --mode inject|deny --library <library.so> "
                "--spawn <victim>\n",
                argv[0]);
        return EXIT_FAILURE;
    }

    enum supervision_mode mode;
    if (strcmp(argv[2], "inject") == 0) {
        mode = SUPERVISE_INJECT;
    } else if (strcmp(argv[2], "deny") == 0) {
        mode = SUPERVISE_DENY;
    } else {
        fprintf(stderr, "Mode must be inject or deny\n");
        return EXIT_FAILURE;
    }
    return run_demo(mode, argv[4], argv[6]);
}
