#include "../demo_protocol.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/memfd.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#if !defined(__x86_64__)
#error "The seccomp notification lab currently supports x86_64 only"
#endif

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

static int install_listener(void) {
    struct sock_filter instructions[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_memfd_create, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {
        .len = (unsigned short)(sizeof(instructions) / sizeof(instructions[0])),
        .filter = instructions,
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -1;
    }
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                        SECCOMP_FILTER_FLAG_NEW_LISTENER, &program);
}

static int send_listener(int socket_fd, int listener_fd) {
    struct seccomp_demo_listener_record record = {
        .magic = SECCOMP_DEMO_MAGIC,
        .target_pid = getpid(),
        .reserved = 0,
    };
    struct iovec payload = {
        .iov_base = &record,
        .iov_len = sizeof(record),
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

    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    if (header == NULL) {
        errno = EIO;
        return -1;
    }
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &listener_fd, sizeof(listener_fd));

    ssize_t sent;
    do {
        sent = sendmsg(socket_fd, &message, 0);
    } while (sent < 0 && errno == EINTR);
    return sent == (ssize_t)sizeof(record) ? 0 : -1;
}

static int load_injected_descriptor(int descriptor) {
    char path[64];
    int length = snprintf(path, sizeof(path), "/proc/self/fd/%d", descriptor);
    if (length < 0 || (size_t)length >= sizeof(path)) {
        return -1;
    }

    dlerror();
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        return -1;
    }
    dlerror();
    void *symbol = dlsym(handle, "demo_entry");
    const char *symbol_error = dlerror();
    if (symbol_error != NULL || symbol == NULL) {
        fprintf(stderr, "dlsym: %s\n",
                symbol_error == NULL ? "not found" : symbol_error);
        dlclose(handle);
        return -1;
    }

    int (*entry)(void) = NULL;
    _Static_assert(sizeof(entry) == sizeof(symbol),
                   "This lab requires pointer-sized function symbols");
    memcpy(&entry, &symbol, sizeof(entry));
    int result = entry();
    dlclose(handle);
    return result == 42 ? 0 : -1;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int socket_fd = parse_fd(SECCOMP_DEMO_SOCKET_FD);
    if (socket_fd < 0) {
        fprintf(stderr, "Missing controlled-lab socket\n");
        return EXIT_FAILURE;
    }
    int expects_denial = getenv(SECCOMP_DEMO_EXPECT_DENY) != NULL;

    int listener_fd = install_listener();
    if (listener_fd < 0) {
        int listener_error = errno;
        fprintf(stderr, "seccomp listener: %s\n", strerror(listener_error));
        return listener_error == ENOSYS || listener_error == EINVAL ||
                       listener_error == EACCES
                   ? 77
                   : EXIT_FAILURE;
    }
    if (send_listener(socket_fd, listener_fd) != 0) {
        perror("send listener");
        close(listener_fd);
        return EXIT_FAILURE;
    }
    close(listener_fd);
    close(socket_fd);

    errno = 0;
    long result = syscall(SYS_memfd_create, "seccomp-notify-request",
                          MFD_CLOEXEC);
    if (expects_denial != 0) {
        if (result != -1 || errno != EACCES) {
            fprintf(stderr, "Expected EACCES from supervised request\n");
            if (result >= 0) {
                close((int)result);
            }
            return EXIT_FAILURE;
        }
        puts("[VICTIM] Supervisor denied the memfd request with EACCES");
        return EXIT_SUCCESS;
    }

    if (result < 0 || result > INT32_MAX) {
        perror("supervised memfd request");
        return EXIT_FAILURE;
    }
    int injected_fd = (int)result;
    printf("[VICTIM] Supervisor installed descriptor %d\n", injected_fd);
    int load_result = load_injected_descriptor(injected_fd);
    close(injected_fd);
    if (load_result != 0) {
        return EXIT_FAILURE;
    }
    puts("[VICTIM] Loaded the supplied benign object and received marker 42");
    return EXIT_SUCCESS;
}
