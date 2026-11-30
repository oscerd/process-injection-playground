#include "../demo_protocol.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef void (*fini_callback)(void);

static int status_fd = -1;

static void write_marker(unsigned char marker) {
    if (status_fd >= 0) {
        ssize_t result;
        do {
            result = write(status_fd, &marker, sizeof(marker));
        } while (result < 0 && errno == EINTR);
    }
}

static void normal_fini(void) {
    write_marker('N');
}

static void redirected_fini(void) {
    write_marker('R');
}

__attribute__((section(".fini_array"), used))
static fini_callback demo_fini_entry = normal_fini;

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

static uintptr_t function_address(fini_callback callback) {
    uintptr_t address = 0;
    _Static_assert(sizeof(address) == sizeof(callback),
                   "This lab requires pointer-sized function addresses");
    memcpy(&address, &callback, sizeof(address));
    return address;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);

    int ready_fd = parse_fd(FINI_DEMO_READY_FD);
    int control_fd = parse_fd(FINI_DEMO_CONTROL_FD);
    status_fd = parse_fd(FINI_DEMO_STATUS_FD);
    if (ready_fd < 0 || control_fd < 0 || status_fd < 0) {
        fprintf(stderr, "Missing controlled-lab file descriptors\n");
        return EXIT_FAILURE;
    }

    struct fini_demo_ready ready = {
        .magic = FINI_DEMO_MAGIC,
        .slot_address = (uintptr_t)&demo_fini_entry,
        .original_target = function_address(normal_fini),
        .redirected_target = function_address(redirected_fini),
#ifdef FULL_RELRO
        .expects_denial = 1,
#else
        .expects_denial = 0,
#endif
        .reserved = 0,
    };
    if (write_all(ready_fd, &ready, sizeof(ready)) != 0) {
        perror("publish .fini_array slot");
        return EXIT_FAILURE;
    }
    close(ready_fd);

    printf("Victim PID %d published .fini_array slot 0x%lx\n", getpid(),
           (unsigned long)ready.slot_address);
    unsigned char command = 0;
    ssize_t bytes_read;
    do {
        bytes_read = read(control_fd, &command, sizeof(command));
    } while (bytes_read < 0 && errno == EINTR);
    close(control_fd);
    if (bytes_read != (ssize_t)sizeof(command) || command != 'G') {
        fprintf(stderr, "Invalid exit command\n");
        return EXIT_FAILURE;
    }

    puts("Victim is exiting normally; the runtime will consume .fini_array");
    return EXIT_SUCCESS;
}
